// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Helm chart repository proxy (maestra): classic `index.yaml` + `.tgz` repositories,
//! one per `[helm.proxies]` entry, pull-through only.
//!
//!   GET /helm/{repo}/index.yaml                   — the upstream index, filtered
//!   GET /helm/{repo}/charts/{name}/{name}-{version}.tgz — a chart archive
//!
//! The index is fetched under `metadata_ttl` and kept as JSON (`helm/index/{repo}.json`,
//! upstream URLs untouched). On serve, internal-namespace charts and versions whose
//! digest the quarantine holds (enforce, already seen and not yet mature) are left out,
//! and so are versions younger than `min_release_age` by the index's `created`, for the
//! repos in `[helm] trust_created` only (others re-stamp `created` on every rebuild). A
//! re-digested version NORA holds a cached copy of is dated by that copy's digest.
//! Every chart URL becomes the relative `charts/{name}/{name}-{version}.tgz`, so clients
//! download through NORA whatever host the upstream names. The answer is JSON, which is
//! YAML: Helm, Flux and Renovate read it as `index.yaml`.
//!
//! A chart is fetched from the URL the cached index names for that name and version
//! (never from client input), checked against the index `digest`, cached under
//! `helm/charts/{name}/{repo}/` and held by the digest quarantine like any proxy
//! artifact: first seen by NORA, seeded from `created` only with
//! `server.trust_upstream_dates` and the repo in `trust_created`.
//!
//! Client:
//!   helm repo add jetstack https://nora.example.com/helm/jetstack

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::cache_ttl::is_within_ttl;
use crate::circuit_breaker::BreakerScope;
use crate::config::{RepoProxyEntry, UpstreamAuth};
use crate::registry::{circuit_open_response, proxy_error_response, ProxyError};
use crate::registry_type::RegistryType;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Chart archives, one directory per chart name: the repo index counts charts by name.
pub const INDEX_PATTERN: (&str, &str) = ("helm/charts/", ".tgz");

/// Largest upstream `index.yaml` parsed (prometheus-community's is ~7 MiB).
const MAX_INDEX_BYTES: usize = 128 * 1024 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/helm/{repo}/index.yaml", get(index))
        .route("/helm/{repo}/charts/{name}/{file}", get(chart))
}

/// A chart repository index. Helm's own fields are typed as strings, so a scalar such
/// as `version: 1.10` keeps its spelling; everything else passes through as is. A null
/// entry or field is skipped as Helm skips it, not a reason to refuse the whole index.
#[derive(Debug, Serialize, Deserialize)]
struct IndexFile {
    #[serde(rename = "apiVersion", default)]
    api_version: String,
    #[serde(default, deserialize_with = "entries_without_nulls")]
    entries: BTreeMap<String, Vec<ChartVersion>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generated: Option<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChartVersion {
    #[serde(default, deserialize_with = "null_as_default")]
    name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    version: String,
    #[serde(
        rename = "appVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    app_version: Option<String>,
    #[serde(
        rename = "kubeVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    kube_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    urls: Vec<String>,
    #[serde(flatten)]
    extra: Map<String, Value>,
    /// `digest` is NORA's cached copy's, not the index's: `created` describes other bytes and
    /// dates nothing, only the ledger does ([`serve_cached`]).
    #[serde(skip)]
    cached_other: bool,
}

fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

fn entries_without_nulls<'de, D>(d: D) -> Result<BTreeMap<String, Vec<ChartVersion>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, Option<Vec<Option<ChartVersion>>>>::deserialize(d)?;
    Ok(raw
        .into_iter()
        .map(|(name, versions)| (name, versions.into_iter().flatten().flatten().collect()))
        .collect())
}

impl ChartVersion {
    /// The index digest as hex sha256 (`helm repo index` writes it bare; `sha256:`
    /// accepted), if the entry has one.
    fn sha256(&self) -> Option<&str> {
        let d = self.digest.as_deref()?;
        let d = d.strip_prefix("sha256:").unwrap_or(d);
        (!d.is_empty()).then_some(d)
    }

    fn created_unix(&self) -> Option<i64> {
        self.created
            .as_deref()
            .and_then(crate::curation::parse_iso8601_to_unix)
    }
}

/// When NORA first saw a version of a `trust_created` repo with this digest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Sighting {
    /// [`ledger_digest`] form.
    digest: String,
    /// First sight; for a `kept` row, when it was kept (pruning only).
    seen: i64,
    /// The release date the digest had when the index stopped naming it (re-digested, or
    /// the version left the index): it keeps that date, for a cached copy of those bytes
    /// (R51) and when the version comes back (R52).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kept: Option<i64>,
    /// Kept with no date: the digest was undated when the index stopped naming it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    undated: bool,
    /// Written by a NORA that keeps replaced digests; a row without it is checked once
    /// against the cached copy ([`keep_cached_rows`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    checked: bool,
    /// The rows a re-digest replaced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<Sighting>,
    /// The digest of NORA's cached copy of a re-digested version, read at the last refresh
    /// ([`record_copies`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    copy: Option<String>,
    /// Kept, and listed again since: its next departure starts its retention over (R70).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    back: bool,
}

impl Sighting {
    fn new(digest: String, seen: i64, kept: Option<i64>) -> Self {
        Sighting {
            digest,
            seen,
            kept,
            undated: false,
            checked: true,
            earlier: Vec::new(),
            copy: None,
            back: false,
        }
    }

    fn is_kept(&self) -> bool {
        self.kept.is_some() || self.undated
    }

    /// The row (this one, or one it replaced) recording `digest`.
    fn of(&self, digest: &str) -> Option<&Sighting> {
        std::iter::once(self)
            .chain(&self.earlier)
            .find(|row| row.digest == digest)
    }

    fn of_mut(&mut self, digest: &str) -> Option<&mut Sighting> {
        if self.digest == digest {
            return Some(self);
        }
        self.earlier.iter_mut().find(|row| row.digest == digest)
    }
}

/// `name/version` → its first sighting: the repo's first-seen ledger.
type FirstSeen = BTreeMap<String, Sighting>;

fn sighting_key(name: &str, version: &str) -> String {
    format!("{name}/{version}")
}

/// `.nora-first-seen/helm/index/{repo}.json`: an internal key, carried by backup and
/// migrate, outside every listing of the helm key space.
fn first_seen_key(repo: &str) -> String {
    super::npm::first_seen_key(&index_key(repo))
}

/// The release date of version `v` of chart `name` with the bytes of its `digest`: its
/// `created`, but never earlier than NORA's first sight of that digest, as the publisher
/// writes `created` (A068); a digest the index stopped naming keeps the date it had then.
fn effective_date(seen: &FirstSeen, name: &str, v: &ChartVersion) -> Option<i64> {
    let created = v.created_unix().filter(|_| !v.cached_other);
    let row = seen
        .get(&sighting_key(name, &v.version))
        .zip(v.sha256())
        .and_then(|(row, d)| row.of(&ledger_digest(d)));
    match row {
        Some(row) if row.undated => None,
        Some(Sighting {
            kept: Some(date), ..
        }) => Some(*date),
        Some(row) => Some(created.map_or(row.seen, |c| c.max(row.seen))),
        None => created,
    }
}

/// Each `name/version` of `index` that has a digest, with its chart name and entry, as
/// [`chart`] looks it up (first entry).
fn listed(index: &IndexFile) -> BTreeMap<String, (&str, &ChartVersion)> {
    let mut out = BTreeMap::new();
    for (name, versions) in &index.entries {
        for v in versions.iter().filter(|v| v.sha256().is_some()) {
            out.entry(sighting_key(name, &v.version))
                .or_insert((name.as_str(), v));
        }
    }
    out
}

/// The [`ledger_digest`] of a [`listed`] entry.
fn listed_digest(v: &ChartVersion) -> String {
    ledger_digest(v.sha256().unwrap_or_default())
}

/// Record `now` for every version `refreshed` lists with a digest `previous` did not:
/// new, or re-pushed with other bytes. A digest already recorded keeps its earlier time.
/// A digest `previous` names and `refreshed` does not (re-digested, or the version left
/// the index) is kept with the date it had, so a cached copy of it keeps its date (R51)
/// and one refresh without a version does not make it new (R52). Rows past the
/// quarantine ledger's prune age go. Whether `seen` changed.
fn record_sightings(
    seen: &mut FirstSeen,
    previous: &IndexFile,
    refreshed: &IndexFile,
    now: i64,
) -> bool {
    let before = listed(previous);
    let after: BTreeMap<String, String> = listed(refreshed)
        .into_iter()
        .map(|(key, (_, v))| (key, listed_digest(v)))
        .collect();
    let mut changed = false;
    for (key, (name, v)) in &before {
        let digest = listed_digest(v);
        if after.get(key) == Some(&digest) {
            continue;
        }
        let date = effective_date(seen, name, v);
        match seen.get_mut(key).and_then(|row| row.of_mut(&digest)) {
            // Kept with its date already: its retention counts from its latest departure (R70).
            Some(row) if row.is_kept() => {
                if std::mem::take(&mut row.back) {
                    row.seen = now;
                    changed = true;
                }
            }
            Some(row) => {
                row.kept = date;
                row.seen = now;
                changed = true;
            }
            None => {
                let mut row = Sighting::new(digest, now, date);
                row.undated = date.is_none();
                match seen.get_mut(key) {
                    Some(current) => current.earlier.push(row),
                    None => {
                        seen.insert(key.clone(), row);
                    }
                }
                changed = true;
            }
        }
    }
    // After the departures read their dates, before the arrivals: an expired row never
    // stands for a digest that comes back (it is recorded anew).
    let pruned = prune(seen, now - crate::digest_quarantine::PRUNE_TTL_SECS);
    for (key, digest) in after {
        if before
            .get(&key)
            .is_some_and(|(_, v)| listed_digest(v) == digest)
        {
            continue;
        }
        if let Some(row) = seen.get_mut(&key).and_then(|row| row.of_mut(&digest)) {
            // Back with its date: its retention starts over, so its next departure keeps it.
            if row.is_kept() {
                row.seen = now;
                row.back = true;
                changed = true;
            }
            continue;
        }
        let mut row = Sighting::new(digest, now, None);
        if let Some(mut replaced) = seen.remove(&key) {
            row.earlier = std::mem::take(&mut replaced.earlier);
            row.earlier.push(replaced);
        }
        seen.insert(key, row);
        changed = true;
    }
    changed || pruned
}

/// Drop every row (a kept or replaced one included) last seen before `cutoff`; the latest
/// one left of a version becomes its current row. Whether any went.
fn prune(seen: &mut FirstSeen, cutoff: i64) -> bool {
    let mut pruned = false;
    seen.retain(|_, row| {
        let mut current = std::mem::replace(row, Sighting::new(String::new(), 0, None));
        let mut rows = std::mem::take(&mut current.earlier);
        rows.push(current);
        let all = rows.len();
        rows.retain(|r| r.seen >= cutoff);
        pruned |= rows.len() != all;
        let Some(last) = rows.pop() else {
            return false;
        };
        *row = Sighting {
            earlier: rows,
            ..last
        };
        true
    });
    pruned
}

/// Parse an upstream `index.yaml` under a budget sized for large repositories; aliases
/// and anchors keep the parser's default limits (alias bombs).
fn parse_index_yaml(bytes: &[u8]) -> Result<IndexFile, String> {
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(format!("index is {} bytes", bytes.len()));
    }
    let mut budget = serde_saphyr::Budget::default();
    budget.max_events = 50_000_000;
    budget.max_nodes = 25_000_000;
    budget.max_total_scalar_bytes = MAX_INDEX_BYTES;
    let mut options = serde_saphyr::Options::default();
    options.budget = Some(budget);
    let index: IndexFile =
        serde_saphyr::from_slice_with_options(bytes, options).map_err(|e| e.to_string())?;
    if index.api_version.is_empty() {
        return Err("no apiVersion".to_string());
    }
    Ok(index)
}

/// Chart names as Helm writes them: letters, digits, `-`, `_`, `.`, not starting with `.`.
fn is_valid_chart_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 250
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// SemVer characters (`+` build metadata included), not starting with `.`.
fn is_valid_chart_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && !version.starts_with('.')
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
}

fn chart_file(name: &str, version: &str) -> String {
    format!("{name}-{version}.tgz")
}

/// Where a chart of `repo` is cached.
fn chart_key(repo: &str, name: &str, file: &str) -> String {
    format!("helm/charts/{name}/{repo}/{file}")
}

/// Whether `row` records other bytes than the index digest of `v` (a re-digest in the
/// prune window).
fn redigested(row: &Sighting, v: &ChartVersion) -> bool {
    !row.earlier.is_empty() || v.sha256().map(ledger_digest).as_ref() != Some(&row.digest)
}

/// Every [`redigested`] version takes the digest of NORA's cached copy, if it holds one:
/// that copy, dated by its own digest, is what [`chart`] serves (R51). The ledger holds
/// that digest: an index read does not ask the store (R75).
fn list_cached_copies(index: &mut IndexFile, seen: &FirstSeen) {
    for (name, versions) in index.entries.iter_mut() {
        for v in versions.iter_mut() {
            let Some(row) = seen.get(&sighting_key(name, &v.version)) else {
                continue;
            };
            if let Some(copy) = row.copy.clone().filter(|_| redigested(row, v)) {
                serve_cached(v, copy);
            }
        }
    }
}

/// At a refresh, record in each ledger row of a [`redigested`] version of `index` the digest
/// of NORA's cached copy (none for the others); a store that does not answer keeps the one
/// recorded. Whether `seen` changed.
// ponytail: one sequential HEAD per re-digested version per refresh; buffer_unordered if
// a refresh of a large re-digested repo gets slow.
async fn record_copies(
    state: &AppState,
    repo: &str,
    index: &IndexFile,
    seen: &mut FirstSeen,
) -> bool {
    let asked: BTreeSet<String> = (index.entries.iter())
        .flat_map(|(name, versions)| versions.iter().map(move |v| (name, v)))
        .map(|(name, v)| (sighting_key(name, &v.version), v))
        .filter(|(key, v)| seen.get(key).is_some_and(|row| redigested(row, v)))
        .map(|(key, _)| key)
        .collect();
    let mut changed = false;
    for (key, row) in seen.iter_mut() {
        let mut copy = None;
        if let Some((name, version)) = key.split_once('/').filter(|_| asked.contains(key)) {
            let file = chart_key(repo, name, &chart_file(name, version));
            match state.storage.try_pin(&file).await {
                Ok(pin) => copy = pin,
                Err(_) => continue,
            }
        }
        changed |= row.copy != copy;
        row.copy = copy;
    }
    changed
}

/// `v` as NORA serves it from a cached copy with `digest` (hex sha256, `sha256:` accepted).
fn serve_cached(v: &mut ChartVersion, digest: String) {
    let own = |d: &str| ledger_digest(d.strip_prefix("sha256:").unwrap_or(d));
    v.cached_other = v.sha256().map(own) != Some(own(&digest));
    v.digest = Some(digest);
}

/// Hide internal-namespace charts, versions whose digest is `held`, and (when the
/// repo's `created` is `dated`) versions younger than `min_release_age` by their
/// [`effective_date`]; point every
/// chart URL back at NORA. A version NORA could not serve (a name or version it does
/// not route, or no digest to check the archive against) is left out.
fn render_index(
    engine: &crate::curation::CurationEngine,
    index: &mut IndexFile,
    dated: bool,
    seen: &FirstSeen,
    held: impl Fn(&str) -> bool,
) {
    index.entries.retain(|name, versions| {
        if !is_valid_chart_name(name)
            || crate::curation::is_internal_namespace(engine, RegistryType::Helm, name)
        {
            return false;
        }
        versions.retain(|v| {
            is_valid_chart_version(&v.version)
                && v.sha256().is_some_and(|d| !held(d))
                && !(dated
                    && engine.hides_from_metadata(
                        RegistryType::Helm,
                        name,
                        &v.version,
                        effective_date(seen, name, v),
                    ))
        });
        for v in versions.iter_mut() {
            v.urls = vec![format!("charts/{name}/{}", chart_file(name, &v.version))];
        }
        !versions.is_empty()
    });
}

/// The URL of a chart `url` from the index of the upstream at `base`: relative URLs
/// resolve against the repository URL as Helm resolves them. Only https is fetched,
/// or plain http from an upstream configured as plain http.
fn resolve_chart_url(base: &str, url: &str) -> Option<String> {
    let base = reqwest::Url::parse(&format!("{}/", base.trim_end_matches('/'))).ok()?;
    let resolved = base.join(url).ok()?;
    (resolved.scheme() == "https" || (resolved.scheme() == "http" && base.scheme() == "http"))
        .then(|| resolved.to_string())
}

fn upstream<'a>(state: &'a AppState, repo: &str) -> Option<&'a RepoProxyEntry> {
    state.config.helm.proxies.get(repo)
}

/// Whether `repo`'s index `created` is a release date (`[helm] trust_created`).
fn dated(state: &AppState, repo: &str) -> bool {
    state.config.helm.trust_created.iter().any(|r| r == repo)
}

/// The effective `(mode, ttl_secs)` of the helm quarantine.
fn quarantine(state: &AppState) -> (crate::digest_quarantine::QuarantineMode, i64) {
    let curation = &state.config.curation;
    crate::digest_quarantine::resolve_global(
        curation
            .helm
            .quarantine
            .as_ref()
            .or(curation.quarantine.as_ref()),
        curation
            .helm
            .quarantine_ttl
            .as_deref()
            .or(curation.quarantine_ttl.as_deref()),
    )
}

/// The ledger key of an index digest (hex sha256).
fn ledger_digest(sha256: &str) -> String {
    format!("sha256:{}", sha256.to_lowercase())
}

fn index_key(repo: &str) -> String {
    format!("helm/index/{repo}.json")
}

/// Parse the cached JSON form of an index off the async runtime (several MB for the
/// largest repositories).
async fn parse_cached_index(data: Bytes) -> Option<IndexFile> {
    tokio::task::spawn_blocking(move || serde_json::from_slice(&data).ok())
        .await
        .ok()
        .flatten()
}

/// The cached index of `key` if it is younger than `metadata_ttl`.
async fn fresh_index(state: &AppState, key: &str) -> Option<IndexFile> {
    let meta = state.storage.stat(key).await?;
    if !is_within_ttl(meta.modified, state.config.helm.metadata_ttl) {
        return None;
    }
    parse_cached_index(state.storage.get(key).await.ok()?).await
}

/// The last cached index of `key` whatever its age, when `serve_stale` allows it.
async fn stale_index(state: &AppState, key: &str) -> Option<IndexFile> {
    if !state.config.helm.serve_stale {
        return None;
    }
    parse_cached_index(state.storage.get(key).await.ok()?).await
}

/// The first-seen ledger of `repo`. A missing one is empty, and so is one that cannot
/// be parsed or fails its pin (rewritten on the next change); a storage fault is an
/// error, never an empty ledger.
async fn read_first_seen(state: &AppState, repo: &str) -> Result<FirstSeen, String> {
    let key = first_seen_key(repo);
    match state.storage.get(&key).await {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            tracing::warn!(key = %key, error = %e, "helm: unreadable first-seen ledger");
            FirstSeen::new()
        })),
        Err(crate::storage::StorageError::NotFound) => Ok(FirstSeen::new()),
        Err(crate::storage::StorageError::IntegrityViolation) => {
            tracing::warn!(key = %key, "helm: first-seen ledger failed its pin");
            Ok(FirstSeen::new())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Before the refreshed index of a `trust_created` repo replaces the cached one at
/// `key`, record what it adds or re-digests (A068). The caller holds the refresh lock of
/// `key`, which serializes this read-modify-write. The ledger is written before the
/// index, so whoever reads the new index finds its ledger; on an error the index must
/// not be cached. A repo's first fetch records nothing: adding a repo holds no history.
async fn record_first_sight(
    state: &AppState,
    repo: &str,
    key: &str,
    refreshed: &IndexFile,
) -> Result<FirstSeen, String> {
    let previous = match state.storage.get(key).await {
        Ok(bytes) => parse_cached_index(bytes).await,
        Err(crate::storage::StorageError::NotFound) => None,
        Err(e) => return Err(e.to_string()),
    };
    let mut seen = read_first_seen(state, repo).await?;
    let Some(previous) = previous else {
        return Ok(seen);
    };
    let now = crate::datetime::now_unix();
    let held = keep_cached_rows(state, repo, &mut seen, now).await;
    let recorded = record_sightings(&mut seen, &previous, refreshed, now);
    if record_copies(state, repo, refreshed, &mut seen).await || recorded || held {
        let bytes = serde_json::to_vec(&seen).map_err(|e| e.to_string())?;
        state
            .storage
            .put(&first_seen_key(repo), &bytes)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(seen)
}

/// The ledger rows of NORA's cached copies (R51): a kept row about to pass the prune age,
/// while NORA still holds a copy of its bytes, is kept another prune age, so the index
/// keeps naming the copy [`chart`] serves and the copy its date. A row written before
/// replaced digests were kept is checked once: a cached copy of other bytes is recorded
/// as an earlier, undated digest of that version. Only versions with such a row ask the
/// store. Whether `seen` changed.
async fn keep_cached_rows(state: &AppState, repo: &str, seen: &mut FirstSeen, now: i64) -> bool {
    let cutoff = now - crate::digest_quarantine::PRUNE_TTL_SECS;
    let mut kept = false;
    for (key, row) in seen.iter_mut() {
        // A row not kept yet is the one this refresh replaces (or the current one):
        // [`record_sightings`] keeps it with the date it had.
        let expiring = |r: &Sighting| r.seen < cutoff && r.is_kept();
        let legacy = !row.checked;
        if !legacy && !std::iter::once(&*row).chain(&row.earlier).any(expiring) {
            continue;
        }
        let Some((name, version)) = key.split_once('/') else {
            continue;
        };
        let file = chart_file(name, version);
        // A store that does not answer keeps every expiring row for this refresh.
        let pin = match state.storage.try_pin(&chart_key(repo, name, &file)).await {
            Ok(Some(pin)) => Some(ledger_digest(&pin)),
            Ok(None) => {
                row.checked = true;
                kept |= legacy;
                continue;
            }
            Err(_) => None,
        };
        if let Some(pin) = pin.as_ref().filter(|_| legacy) {
            row.checked = true;
            kept = true;
            if row.of(pin).is_none() {
                let mut copy = Sighting::new(pin.clone(), now, None);
                copy.undated = true;
                row.earlier.push(copy);
            }
        }
        let mut renew = |r: &mut Sighting| {
            if expiring(r) && pin.as_ref().is_none_or(|pin| *pin == r.digest) {
                r.seen = now;
                kept = true;
            }
        };
        renew(row);
        row.earlier.iter_mut().for_each(&mut renew);
    }
    kept
}

/// The upstream index of `repo` (JSON form), its first-seen ledger (empty unless the
/// repo is `dated`) and whether it is a stale copy, or the response to give when there
/// is none.
async fn load_index(
    state: &AppState,
    repo: &str,
    up: &RepoProxyEntry,
) -> Result<(IndexFile, FirstSeen, bool), Response> {
    let (index, seen, stale) = load_index_file(state, repo, up).await?;
    let seen = match seen {
        Some(seen) => seen,
        // Read after the index: the ledger is written first, so it covers this copy.
        None if dated(state, repo) => read_first_seen(state, repo).await.map_err(|e| {
            tracing::warn!(repo, error = %e, "helm: first-seen ledger unreadable");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        })?,
        None => FirstSeen::new(),
    };
    Ok((index, seen, stale))
}

/// [`load_index`] without the ledger, unless a refresh recorded it. One refresh per repo
/// runs at a time: a request arriving meanwhile gets the stale copy at once, or (with
/// none) waits for the refresh and reads what it cached.
async fn load_index_file(
    state: &AppState,
    repo: &str,
    up: &RepoProxyEntry,
) -> Result<(IndexFile, Option<FirstSeen>, bool), Response> {
    let key = index_key(repo);
    if let Some(index) = fresh_index(state, &key).await {
        return Ok((index, None, false));
    }
    // LOCK-SAFE: tokio mutex of the index key; held for the refresh, which takes no
    // other lock. It also serializes the first-seen ledger's read-modify-write.
    let lock = state.publish_lock(&key);
    let _refresh = match lock.try_lock() {
        Ok(guard) => guard,
        Err(_) => {
            if let Some(index) = stale_index(state, &key).await {
                return Ok((index, None, true));
            }
            lock.lock().await
        }
    };
    if let Some(index) = fresh_index(state, &key).await {
        return Ok((index, None, false));
    }

    let base = up.url().trim_end_matches('/');
    let url = format!("{base}/index.yaml");
    let fetched = crate::registry::proxy_fetch_capped(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.helm.proxy_timeout),
        up.auth().map(UpstreamAuth::Basic),
        &state.circuit_breaker,
        BreakerScope::upstream(RegistryType::Helm, up.url()),
        MAX_INDEX_BYTES as u64,
    )
    .await;
    let err = match fetched {
        Ok(body) => match tokio::task::spawn_blocking(move || {
            let index = parse_index_yaml(&body)?;
            let json = serde_json::to_vec(&index).map_err(|e| e.to_string())?;
            Ok::<_, String>((index, json))
        })
        .await
        {
            Ok(Ok((index, json))) => {
                let seen = if dated(state, repo) {
                    match record_first_sight(state, repo, &key, &index).await {
                        Ok(seen) => Some(seen),
                        // The cached index stays in service until its ledger is written.
                        Err(e) => {
                            tracing::warn!(repo, error = %e, "helm: first-seen ledger not written, keeping the cached index");
                            if let Some(index) = stale_index(state, &key).await {
                                return Ok((index, None, true));
                            }
                            return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
                        }
                    }
                } else {
                    None
                };
                if let Err(e) = state.storage.put(&key, &json).await {
                    tracing::warn!(key = %key, error = %e, "helm: failed to cache index");
                }
                return Ok((index, seen, false));
            }
            Ok(Err(e)) => {
                tracing::warn!(repo, url = %url, error = %e, "helm: upstream index unreadable");
                ProxyError::Upstream(502)
            }
            Err(e) => ProxyError::Network(e.to_string()),
        },
        Err(e) => e,
    };
    // Any failure, a 404 included (a static host mid-deploy), falls back to the last copy.
    if let Some(index) = stale_index(state, &key).await {
        tracing::warn!(registry = "helm", repo, error = ?err, "Helm upstream error, serving stale index");
        return Ok((index, None, true));
    }
    Err(match err {
        ProxyError::NotFound => StatusCode::NOT_FOUND.into_response(),
        ProxyError::CircuitOpen(reg) => circuit_open_response(&reg),
        e => proxy_error_response("helm", &url, &e),
    })
}

async fn index(State(state): State<AppState>, Path(repo): Path<String>) -> Response {
    let Some(up) = upstream(&state, &repo) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (mut index, seen, stale) = match load_index(&state, &repo, up).await {
        Ok(loaded) => loaded,
        Err(response) => return response,
    };
    let dated = dated(&state, &repo);
    if dated {
        list_cached_copies(&mut index, &seen);
    }
    let (q_mode, q_secs) = quarantine(&state);
    let enforce = matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce);
    // Only a digest already seen and still young is held: an unseen one must stay
    // visible, or nothing would ever fetch it and start its clock.
    let held = |sha256: &str| {
        enforce
            && matches!(
                state
                    .digest_store
                    .check("helm", &ledger_digest(sha256), q_secs),
                crate::digest_quarantine::QuarantineStatus::Pending { .. }
            )
    };
    render_index(
        &state.curation().curation_engine,
        &mut index,
        dated,
        &seen,
        held,
    );
    let body = match tokio::task::spawn_blocking(move || serde_json::to_vec(&index)).await {
        Ok(Ok(body)) => body,
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut response = (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-yaml"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=0, must-revalidate"),
            ),
        ],
        body,
    )
        .into_response();
    if stale {
        response.headers_mut().insert(
            HeaderName::from_static("x-nora-stale"),
            HeaderValue::from_static("true"),
        );
    }
    response
}

async fn chart(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
    Path((repo, name, file)): Path<(String, String, String)>,
) -> Response {
    let Some(up) = upstream(&state, &repo) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let version = file
        .strip_prefix(&format!("{name}-"))
        .and_then(|rest| rest.strip_suffix(".tgz"));
    let Some(version) = version.filter(|v| is_valid_chart_version(v)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_valid_chart_name(&name) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let engine = &state.curation().curation_engine;

    // An internal chart name is never fetched from an upstream (dependency confusion).
    if let Some(response) =
        crate::curation::check_namespace_isolation(engine, RegistryType::Helm, &name)
    {
        return response;
    }

    // The index names the chart's date, digest and upstream URL. A cached chart needs
    // it only for its date, which only a `trust_created` repo has: there the index (a
    // stale copy will do) is required, as serving without the date would skip the
    // release age; elsewhere a cached chart is served without asking the upstream.
    let lookup = |index: IndexFile| {
        index.entries.get(&name).and_then(|versions| {
            // The entry [`listed`] and the index name: the first with a digest.
            versions
                .iter()
                .filter(|v| v.version == version)
                .min_by_key(|v| v.sha256().is_none())
                .cloned()
        })
    };
    let dated = dated(&state, &repo);
    let mut entry = None;
    let mut seen = FirstSeen::new();
    if dated {
        match load_index(&state, &repo, up).await {
            Ok((index, ledger, _)) => {
                entry = Some(lookup(index));
                seen = ledger;
            }
            Err(response) => return response,
        }
    }
    let (q_mode, q_secs) = quarantine(&state);
    let key = chart_key(&repo, &name, &file);
    let label = format!("{repo}/{file}");

    // Integrity-gated: a copy failing its pin is dropped and refetched, a storage
    // fault answers 503. Read before the download policy only where the date needs the
    // copy's digest (`trust_created`).
    let read = || crate::registry::read_cached_artifact(&state, "helm", &key, false);
    let mut cached = None;
    if dated {
        cached = match read().await {
            Ok(cached) => cached,
            Err(response) => return response,
        };
    }
    // A cached copy is dated by its own digest, not by the bytes a re-digest names (R51).
    // One the loaded entry and ledger know nothing of (filled meanwhile from a newer index)
    // has them read again first when a release age reads the date: never another digest's.
    if let Some(cached) = &cached {
        let digest = cached.digest();
        let unknown = |entry: &Option<Option<ChartVersion>>, seen: &FirstSeen| {
            let unrecorded = seen
                .get(&sighting_key(&name, version))
                .is_none_or(|row| row.of(&digest).is_none());
            match entry {
                Some(Some(v)) => {
                    unrecorded && v.sha256().map(ledger_digest).as_ref() != Some(&digest)
                }
                Some(None) => unrecorded,
                None => false,
            }
        };
        if engine.reads_release_date(RegistryType::Helm) && unknown(&entry, &seen) {
            match load_index(&state, &repo, up).await {
                Ok((index, ledger, _)) => {
                    entry = Some(lookup(index));
                    seen = ledger;
                }
                Err(response) => return response,
            }
        }
        match &mut entry {
            Some(Some(v)) => serve_cached(v, digest),
            // Gone from the index: a date the ledger kept for these bytes still dates them.
            Some(None) => {
                let gone = serde_json::json!({"name": name, "version": version, "digest": digest});
                entry = serde_json::from_value(gone)
                    .ok()
                    .map(|mut v: ChartVersion| {
                        v.cached_other = true;
                        Some(v)
                    });
            }
            None => {}
        }
    }

    // `created` dates a chart only in a repo that does not re-stamp it: there it is the
    // release age, and with `trust_upstream_dates` also the quarantine's first seen.
    // Never earlier than NORA first saw that version's digest (A068).
    let created = entry
        .as_ref()
        .and_then(Option::as_ref)
        .and_then(|v| effective_date(&seen, &name, v));
    let publish_date = created.filter(|_| state.config.server.trust_upstream_dates);

    if let Some(response) = crate::curation::check_download(
        engine,
        state.bypass_token().as_deref(),
        &headers,
        RegistryType::Helm,
        &name,
        crate::curation::RequestVersion::Known(version.to_string()),
        created,
    ) {
        return response;
    }

    if !dated {
        cached = match read().await {
            Ok(cached) => cached,
            Err(response) => return response,
        };
    }
    if let Some(cached) = cached {
        let digest = cached.digest();
        if let Some(response) = crate::curation::verify_integrity_by_hash(
            engine,
            RegistryType::Helm,
            &name,
            Some(version),
            &digest,
        ) {
            return response;
        }
        state.metrics.record_download("helm");
        state.metrics.record_cache_hit("helm");
        state.activity.push(ActivityEntry::new(
            ActionType::CacheHit,
            label,
            RegistryType::Helm,
            "CACHE",
        ));
        state
            .audit
            .log(AuditEntry::new("cache_hit", "proxy", "", "helm", ""));
        // A digest with no record counts from when its copy was cached (R4-C05).
        if let Some(resp) = crate::digest_quarantine::cache_gate_digest(
            &state.digest_store,
            &state.storage,
            &key,
            "helm",
            &digest,
            &q_mode,
            q_secs,
            publish_date,
        )
        .await
        {
            return resp;
        }
        let len = cached.len();
        return chart_response(Some(len), cached.into_body(&state, "helm", &key, false));
    }

    let entry = match entry {
        Some(entry) => entry,
        // No index and no copy: the upstream's failure, not a 404 Helm would read as
        // "no such version".
        None => match load_index(&state, &repo, up).await {
            Ok((index, _, _)) => lookup(index),
            Err(response) => return response,
        },
    };
    let Some(entry) = entry else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // Without a digest nothing vouches for the archive (and the index leaves it out).
    let Some(expected) = entry.sha256() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(url) = entry
        .urls
        .first()
        .and_then(|u| resolve_chart_url(up.url(), u))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // The upstream's credential goes to its own origin only, never to a host its index
    // names. Every chart, the upstream's own included, is fetched through the SSRF
    // guard: an own-origin URL may still redirect to a private address.
    let auth = super::same_origin(&url, up.url())
        .then(|| up.auth().map(UpstreamAuth::Basic))
        .flatten();
    let client = match super::content_url_client(
        &state,
        "helm",
        &url,
        state.config.helm.allow_private_chart_hosts,
        state.config.helm.proxy_timeout,
    ) {
        Ok(client) => client,
        Err(status) => return status.into_response(),
    };
    // The index publishes the digest the chart must have: curation and the quarantine
    // decide on it before the fetch, so a GET can stream the chart as it downloads
    // (R4-P03) and only the digest check waits for the end.
    let Some(expected) = super::github::hex_sha256(expected) else {
        tracing::warn!(repo, chart = %name, version, digest = %expected, "Helm index digest is not a sha256, refusing the chart");
        return StatusCode::BAD_GATEWAY.into_response();
    };
    let digest = format!("sha256:{expected}");
    if let Some(response) = crate::curation::verify_integrity_by_hash(
        engine,
        RegistryType::Helm,
        &name,
        Some(version),
        &digest,
    ) {
        return response;
    }
    if let Some(resp) = crate::digest_quarantine::proxy_gate_digest(
        &state.digest_store,
        "helm",
        &digest,
        &q_mode,
        q_secs,
        &url,
        publish_date,
    )
    .await
    {
        return resp;
    }
    let record_miss = || {
        state.metrics.record_download("helm");
        state.metrics.record_cache_miss("helm");
        state.activity.push(ActivityEntry::new(
            ActionType::ProxyFetch,
            label,
            RegistryType::Helm,
            "PROXY",
        ));
        state
            .audit
            .log(AuditEntry::new("proxy_fetch", "proxy", "", "helm", ""));
    };
    let scope = BreakerScope::upstream(RegistryType::Helm, up.url());
    let timeout = state.config.helm.proxy_timeout;
    let served = if method == Method::GET {
        let want = expected.clone();
        crate::registry::proxy_stream_artifact(
            &state,
            &client,
            &key,
            "helm",
            &url,
            timeout,
            auth,
            scope,
            move |body| {
                let sha256 = body.sha256();
                std::future::ready(if sha256 == want {
                    Ok(())
                } else {
                    Err(format!("chart sha256 {sha256}, the index digest is {want}"))
                })
            },
        )
        .await
    } else {
        crate::registry::proxy_fetch_artifact_with(
            &state, &client, &key, "helm", &url, timeout, auth, scope,
        )
        .await
        .map(|(body, cache)| crate::registry::Served::Whole(body, cache))
    };
    let (data, fetched) = match served {
        Ok(crate::registry::Served::Live(live)) => {
            record_miss();
            let len = live.len;
            return chart_response(len, live.into_body(Bytes::new(), Some(expected), &key));
        }
        Ok(crate::registry::Served::Whole(data, duty)) => (data, duty.settle()),
        Err(e) => return proxy_error_response("helm", &url, &e),
    };
    // A body that does not match the index digest (truncated, corrupted, swapped) is
    // neither served nor cached.
    let sha256 = data.sha256();
    if sha256 != expected {
        tracing::warn!(repo, chart = %name, version, url = %url, %expected, actual = %sha256, "Helm chart does not match the index digest, refusing it");
        return StatusCode::BAD_GATEWAY.into_response();
    }
    record_miss();
    // Only the caller whose fetch ran caches; coalesced followers share its body.
    if fetched {
        crate::registry::spawn_cache_body(&state, "helm", key.clone(), data.clone());
    }
    let len = data.len();
    match data.into_body(&key).await {
        Ok(body) => chart_response(Some(len), body),
        Err(e) => {
            tracing::warn!(key = %key, error = %e, "helm: spooled chart unreadable");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `len`: the body's length, when known (a streamed chart whose upstream declared
/// none goes chunked).
fn chart_response(len: Option<u64>, body: axum::body::Body) -> Response {
    let mut response = (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/gzip"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            ),
        ],
        body,
    )
        .into_response();
    if let Some(len) = len {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    }
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::{Config, CurationMode};
    use sha2::Digest;

    const INDEX: &str = r#"apiVersion: v1
entries:
  cert-manager:
  - apiVersion: v2
    appVersion: "1.10"
    created: 2020-01-01T00:00:00.123456789Z
    digest: abc
    name: cert-manager
    urls:
    - charts/cert-manager-v1.10.0.tgz
    version: v1.10.0
    annotations:
      artifacthub.io/license: Apache-2.0
  - created: "2999-01-01T00:00:00Z"
    digest: def
    name: cert-manager
    urls:
    - https://example.com/cert-manager-v1.11.0.tgz
    version: 1.10
  - name: cert-manager
    urls:
    - cert-manager-0.1.0.tgz
    version: 0.1.0
  - null
  empty: null
generated: "2024-01-01T00:00:00Z"
serverInfo:
  contextPath: /x
"#;

    fn engine(cfg: impl FnOnce(&mut Config)) -> crate::curation::CurationEngine {
        let mut config = Config::default();
        config.curation.mode = CurationMode::Enforce;
        config.curation.min_release_age = Some("3d".to_string());
        config.curation.internal_namespaces = vec!["corp-*".to_string()];
        cfg(&mut config);
        crate::build_curation_engine(&config).unwrap()
    }

    #[test]
    fn parses_an_index_keeping_scalar_spelling_and_unknown_fields() {
        let index = parse_index_yaml(INDEX.as_bytes()).unwrap();
        let versions = &index.entries["cert-manager"];
        assert_eq!(versions[0].app_version.as_deref(), Some("1.10"));
        assert_eq!(
            versions[0].created.as_deref(),
            Some("2020-01-01T00:00:00.123456789Z")
        );
        // An unquoted number stays as written in a string field.
        assert_eq!(versions[1].version, "1.10");
        assert_eq!(versions[0].extra["apiVersion"], "v2");
        assert_eq!(
            versions[0].extra["annotations"]["artifacthub.io/license"],
            "Apache-2.0"
        );
        assert_eq!(index.extra["serverInfo"]["contextPath"], "/x");
        // A null item or list is skipped, as Helm skips it.
        assert_eq!(versions.len(), 3);
        assert!(index.entries["empty"].is_empty());
        let lenient = parse_index_yaml(b"apiVersion: v1\nentries:\n  a:\n  - name: a\n    version: 1.0.0\n    urls: null\n    digest: null\n").unwrap();
        assert!(lenient.entries["a"][0].urls.is_empty());
        assert_eq!(lenient.entries["a"][0].sha256(), None);
        // The JSON form reads back as the same index (what is cached and served).
        let json = serde_json::to_vec(&index).unwrap();
        let back: IndexFile = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.entries["cert-manager"][1].version, "1.10");
        assert!(parse_index_yaml(b"entries: {}\n").is_err(), "no apiVersion");
        assert!(parse_index_yaml(b"apiVersion: [").is_err());
    }

    #[test]
    fn renders_urls_back_to_nora_and_hides_young_versions_of_dated_repos() {
        let e = engine(|_| {});
        let mut index = parse_index_yaml(INDEX.as_bytes()).unwrap();
        render_index(&e, &mut index, false, &FirstSeen::new(), |_| false);
        assert!(!index.entries.contains_key("empty"));
        let v = &index.entries["cert-manager"];
        assert_eq!(
            v.len(),
            2,
            "an undated repo's created hides nothing; no digest, not served"
        );
        assert_eq!(v[0].urls, ["charts/cert-manager/cert-manager-v1.10.0.tgz"]);
        assert_eq!(v[1].urls, ["charts/cert-manager/cert-manager-1.10.tgz"]);

        let mut index = parse_index_yaml(INDEX.as_bytes()).unwrap();
        render_index(&e, &mut index, true, &FirstSeen::new(), |_| false);
        let v = &index.entries["cert-manager"];
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].version, "v1.10.0");
    }

    #[test]
    fn renders_without_held_digests_internal_names_and_unroutable_versions() {
        let e = engine(|_| {});
        let mut index = parse_index_yaml(INDEX.as_bytes()).unwrap();
        index
            .entries
            .insert("corp-lib".into(), index.entries["cert-manager"].clone());
        let mut bad = index.entries["cert-manager"][0].clone();
        bad.version = "1.0/../x".into();
        index.entries.get_mut("cert-manager").unwrap().push(bad);
        render_index(&e, &mut index, false, &FirstSeen::new(), |d| d == "abc");
        assert!(!index.entries.contains_key("corp-lib"), "internal name");
        let v = &index.entries["cert-manager"];
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(v[0].version, "1.10");

        // Nothing left of a chart: the chart is gone.
        let mut index = parse_index_yaml(INDEX.as_bytes()).unwrap();
        render_index(&e, &mut index, true, &FirstSeen::new(), |d| d == "abc");
        assert!(index.entries.is_empty());
    }

    #[test]
    fn resolves_chart_urls_like_helm() {
        let base = "https://charts.example.com/stable";
        assert_eq!(
            resolve_chart_url(base, "charts/a-1.0.0.tgz").unwrap(),
            "https://charts.example.com/stable/charts/a-1.0.0.tgz"
        );
        assert_eq!(
            resolve_chart_url(&format!("{base}/"), "a-1.0.0.tgz").unwrap(),
            "https://charts.example.com/stable/a-1.0.0.tgz"
        );
        assert_eq!(
            resolve_chart_url(base, "https://github.com/o/r/releases/download/a/a.tgz").unwrap(),
            "https://github.com/o/r/releases/download/a/a.tgz"
        );
        assert_eq!(resolve_chart_url(base, "file:///etc/passwd"), None);
        assert_eq!(resolve_chart_url(base, "ftp://x/a.tgz"), None);
        // Plain http only from an upstream configured as plain http.
        assert_eq!(resolve_chart_url(base, "http://x/a.tgz"), None);
        assert_eq!(
            resolve_chart_url("http://charts.lan", "http://x/a.tgz").unwrap(),
            "http://x/a.tgz"
        );
    }

    #[test]
    fn reads_the_index_digest() {
        let sha = hex::encode(sha2::Sha256::digest(b"chart"));
        let mut v = parse_index_yaml(INDEX.as_bytes()).unwrap().entries["cert-manager"][0].clone();
        for (digest, read) in [
            (Some(sha.clone()), Some(sha.as_str())),
            (Some(format!("sha256:{sha}")), Some(sha.as_str())),
            (Some(String::new()), None),
            (Some("sha256:".to_string()), None),
            (None, None),
        ] {
            v.digest = digest;
            assert_eq!(v.sha256(), read);
        }
        assert_eq!(
            ledger_digest(&sha.to_uppercase()),
            format!("sha256:{sha}"),
            "the ledger key of an index digest"
        );
    }

    /// A068: what a refresh records, and the date it gives a version.
    #[test]
    fn first_sight_records_new_and_re_digested_versions_and_bounds_created() {
        let index = |rows: &[(&str, Option<&str>, &str)]| {
            let mut s = String::from("apiVersion: v1\nentries:\n  a:\n");
            for (version, created, digest) in rows {
                let created = created.map_or(String::new(), |c| format!("    created: {c}\n"));
                s.push_str(&format!(
                    "  - version: {version}\n{created}    digest: {digest}\n"
                ));
            }
            parse_index_yaml(s.as_bytes()).unwrap()
        };
        let old = "2019-01-01T00:00:00Z";
        let old_unix = crate::curation::parse_iso8601_to_unix(old).unwrap();
        let previous = index(&[("1.0.0", Some(old), "aa"), ("1.1.0", Some(old), "bb")]);
        let refreshed = index(&[
            ("1.0.0", Some(old), "cc"),
            ("1.1.0", Some(old), "BB"),
            ("2.0.0", Some(old), "dd"),
            ("3.0.0", None, "ee"),
            ("4.0.0", None, ""),
        ]);
        let now = 2_000_000_000;
        let mut seen = FirstSeen::new();
        assert!(record_sightings(&mut seen, &previous, &refreshed, now));
        let keys: Vec<&str> = seen.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["a/1.0.0", "a/2.0.0", "a/3.0.0"],
            "unchanged (case aside) and digest-less versions record nothing"
        );
        let v = &refreshed.entries["a"];
        assert_eq!(effective_date(&seen, "a", &v[0]), Some(now), "re-digested");
        assert_eq!(
            effective_date(&seen, "a", &v[1]),
            Some(old_unix),
            "unchanged"
        );
        assert_eq!(effective_date(&seen, "a", &v[2]), Some(now), "backdated");
        assert_eq!(effective_date(&seen, "a", &v[3]), Some(now), "undated");
        assert_eq!(
            effective_date(&seen, "b", &v[2]),
            Some(old_unix),
            "other chart"
        );
        // A row for other bytes than the index now names does not date this digest.
        assert_eq!(
            effective_date(&seen, "a", &previous.entries["a"][0]),
            Some(old_unix)
        );
        // A created later than the sighting wins.
        let mut late = v[2].clone();
        late.created = Some("2040-01-01T00:00:00Z".into());
        assert_eq!(
            effective_date(&seen, "a", &late),
            crate::curation::parse_iso8601_to_unix("2040-01-01T00:00:00Z")
        );

        // The same refresh again, later: the earlier time stays, nothing to write.
        assert!(!record_sightings(
            &mut seen,
            &previous,
            &refreshed,
            now + 60
        ));
        assert_eq!(seen["a/2.0.0"].seen, now);
        // Rows past the prune age go.
        let later = now + crate::digest_quarantine::PRUNE_TTL_SECS + 1;
        assert!(record_sightings(&mut seen, &refreshed, &refreshed, later));
        assert!(seen.is_empty());
    }

    /// R51/R52: a digest the index stops naming (re-digested, or its version gone) keeps
    /// the date it had, whatever `created` the index names later; rows written before these
    /// fields read as they are.
    #[test]
    fn the_ledger_keeps_replaced_and_departed_digests() {
        let index = |rows: &[(&str, &str, &str)]| {
            let mut s = String::from("apiVersion: v1\nentries:\n  a:\n");
            for (version, created, digest) in rows {
                s.push_str(&format!(
                    "  - version: {version}\n    created: {created}\n    digest: {digest}\n"
                ));
            }
            parse_index_yaml(s.as_bytes()).unwrap()
        };
        const OLD: &str = "2019-01-01T00:00:00Z";
        const NEW: &str = "2033-05-18T03:33:20Z";
        let old = crate::curation::parse_iso8601_to_unix(OLD);
        let now = 2_000_000_000;
        let base = index(&[("1.0.0", OLD, "aa"), ("2.0.0", OLD, "bb")]);
        // 1.0.0 re-pushed with other bytes and a new `created`; 2.0.0 left out.
        let redigested = index(&[("1.0.0", NEW, "cc")]);
        let mut seen = FirstSeen::new();
        assert!(record_sightings(&mut seen, &base, &redigested, now));
        let date = |seen: &FirstSeen, i: &IndexFile, n: usize| {
            effective_date(seen, "a", &i.entries["a"][n])
        };
        assert_eq!(date(&seen, &redigested, 0), Some(now), "new bytes");
        assert_eq!(date(&seen, &base, 0), old, "the bytes it replaced");
        // As NORA dates its cached copy of them: the digest, under today's entry.
        let mut cached = redigested.entries["a"][0].clone();
        cached.digest = Some("aa".into());
        assert_eq!(effective_date(&seen, "a", &cached), old);
        assert_eq!(date(&seen, &base, 1), old, "departed");
        // Back to the earlier bytes, and 2.0.0 back: nothing new, both keep their date.
        let back = index(&[("1.0.0", NEW, "aa"), ("2.0.0", NEW, "bb")]);
        assert!(record_sightings(&mut seen, &redigested, &back, now + 60));
        assert_eq!(date(&seen, &back, 0), old);
        assert_eq!(date(&seen, &back, 1), old);
        // Their retention starts over, so a later departure keeps them again.
        assert_eq!(seen["a/1.0.0"].of("sha256:aa").unwrap().seen, now + 60);
        assert_eq!(seen["a/2.0.0"].seen, now + 60);
        assert!(!record_sightings(&mut seen, &back, &back, now + 90));
        // A recorded digest re-digested keeps the date it had (its first sight).
        let again = index(&[("1.0.0", OLD, "dd")]);
        assert!(record_sightings(&mut seen, &redigested, &again, now + 120));
        assert_eq!(date(&seen, &redigested, 0), Some(now));
        assert_eq!(date(&seen, &again, 0), Some(now + 120));
        // A version undated while listed is kept undated: re-pushed with a `created`, its
        // earlier bytes still take no date from it.
        let undated = parse_index_yaml(
            b"apiVersion: v1\nentries:\n  a:\n  - version: 3.0.0\n    digest: ee\n",
        )
        .unwrap();
        let mut fresh = FirstSeen::new();
        assert!(record_sightings(
            &mut fresh,
            &undated,
            &index(&[("3.0.0", NEW, "ff")]),
            now
        ));
        let mut copy = index(&[("3.0.0", NEW, "ff")]).entries["a"][0].clone();
        serve_cached(&mut copy, "ee".into());
        assert_eq!(effective_date(&fresh, "a", &copy), None);
        assert!(!record_sightings(
            &mut fresh,
            &undated,
            &index(&[("3.0.0", NEW, "ff")]),
            now + 1
        ));
        // A row past the prune age never stands for its digest: one coming back is new.
        let gone = index(&[]);
        let mut expired = FirstSeen::new();
        expired.insert(
            "a/1.0.0".into(),
            Sighting::new("sha256:aa".into(), 5, Some(1)),
        );
        assert!(record_sightings(&mut expired, &gone, &base, now));
        assert_eq!(
            expired["a/1.0.0"],
            Sighting::new("sha256:aa".into(), now, None)
        );
        // Every row, kept ones included, goes past the prune age.
        let later = now + 120 + crate::digest_quarantine::PRUNE_TTL_SECS + 1;
        assert!(record_sightings(&mut seen, &again, &again, later));
        assert!(seen.is_empty());

        let written: FirstSeen =
            serde_json::from_str(r#"{"a/1.0.0":{"digest":"sha256:cc","seen":5}}"#).unwrap();
        assert_eq!(
            written["a/1.0.0"],
            Sighting {
                checked: false,
                ..Sighting::new("sha256:cc".into(), 5, None)
            }
        );
        let json = serde_json::to_string(&written).unwrap();
        assert_eq!(json, r#"{"a/1.0.0":{"digest":"sha256:cc","seen":5}}"#);
    }

    /// R51 review: a digest leaving the index past its first sight's prune age keeps the date
    /// it had then (its first sight, or a later `created`), not the bare `created`.
    #[test]
    fn a_departing_digest_past_the_prune_age_keeps_its_date() {
        let index = |rows: &[(&str, &str, &str)]| {
            let mut s = String::from("apiVersion: v1\nentries:\n  a:\n");
            for (version, created, digest) in rows {
                s.push_str(&format!(
                    "  - version: {version}\n    created: {created}\n    digest: {digest}\n"
                ));
            }
            parse_index_yaml(s.as_bytes()).unwrap()
        };
        const OLD: &str = "2019-01-01T00:00:00Z";
        const LATE: &str = "2099-01-01T00:00:00Z";
        let now = 2_000_000_000;
        let first_sight = now - crate::digest_quarantine::PRUNE_TTL_SECS - 1;
        let previous = index(&[("1.0.0", OLD, "aa"), ("2.0.0", LATE, "cc")]);
        let refreshed = index(&[("1.0.0", OLD, "bb"), ("2.0.0", OLD, "dd")]);
        let mut seen = FirstSeen::new();
        for (key, digest) in [("a/1.0.0", "sha256:aa"), ("a/2.0.0", "sha256:cc")] {
            seen.insert(key.into(), Sighting::new(digest.into(), first_sight, None));
        }
        assert!(record_sightings(&mut seen, &previous, &refreshed, now));
        let date = |n: usize, digest: &str| {
            let mut copy = refreshed.entries["a"][n].clone();
            serve_cached(&mut copy, digest.into());
            effective_date(&seen, "a", &copy)
        };
        assert_eq!(date(0, "aa"), Some(first_sight));
        assert_eq!(date(1, "cc"), crate::curation::parse_iso8601_to_unix(LATE));
    }

    /// R70: a kept digest that comes back and leaves again counts its retention from that
    /// latest departure, so it keeps its date when it returns past the prune age of the
    /// earlier return.
    #[test]
    fn a_kept_digest_leaving_again_counts_retention_from_that_departure() {
        let listed =
            parse_index_yaml(b"apiVersion: v1\nentries:\n  a:\n  - version: 1.0.0\n    created: 2019-01-01T00:00:00Z\n    digest: aa\n")
                .unwrap();
        let gone = parse_index_yaml(b"apiVersion: v1\nentries: {}\n").unwrap();
        let old = crate::curation::parse_iso8601_to_unix("2019-01-01T00:00:00Z");
        let day = 86_400;
        let t0 = 2_000_000_000;
        let mut seen = FirstSeen::new();
        assert!(record_sightings(&mut seen, &listed, &gone, t0));
        assert!(record_sightings(&mut seen, &gone, &listed, t0 + 3600));
        assert!(record_sightings(&mut seen, &listed, &gone, t0 + 89 * day));
        assert_eq!(seen["a/1.0.0"].seen, t0 + 89 * day);
        record_sightings(&mut seen, &gone, &listed, t0 + 90 * day + 7200);
        assert_eq!(effective_date(&seen, "a", &listed.entries["a"][0]), old);
    }

    #[test]
    fn chart_names_and_versions() {
        assert!(is_valid_chart_name("kube-prometheus-stack"));
        assert!(is_valid_chart_name("my_chart.v2"));
        assert!(!is_valid_chart_name(""));
        assert!(!is_valid_chart_name(".."));
        assert!(!is_valid_chart_name("a/b"));
        assert!(is_valid_chart_version("v1.21.2"));
        assert!(is_valid_chart_version("1.0.0-rc.1+build.5"));
        assert!(!is_valid_chart_version(".."));
        assert!(!is_valid_chart_version("1.0/x"));
        assert!(!is_valid_chart_version(""));
    }

    /// The first-seen ledger keeps the bytes NORA wrote before its dates left chrono (1.4.6
    /// sync head): whole unix seconds, read back to the same instants.
    #[test]
    fn the_first_seen_ledger_keeps_its_stored_spelling() {
        let mut row = Sighting::new("sha256:new".into(), 1_700_000_000, None);
        let mut earlier = Sighting::new("sha256:old".into(), 1_600_000_000, Some(1_650_000_000));
        earlier.checked = false;
        row.earlier.push(earlier);
        let ledger: FirstSeen = BTreeMap::from([("a/1.0.0".to_string(), row)]);
        let stored = r#"{"a/1.0.0":{"digest":"sha256:new","seen":1700000000,"checked":true,"earlier":[{"digest":"sha256:old","seen":1600000000,"kept":1650000000}]}}"#;
        assert_eq!(serde_json::to_string(&ledger).unwrap(), stored);
        assert_eq!(serde_json::from_str::<FirstSeen>(stored).unwrap(), ledger);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::config::{CurationMode, RepoProxy, RepoProxyEntry};
    use crate::digest_quarantine::QuarantineMode;
    use crate::test_helpers::*;
    use axum::http::{Method, StatusCode};
    use sha2::Digest;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const OLD: &str = "2020-01-01T00:00:00Z";

    fn now_iso() -> String {
        crate::datetime::UtcTime::now().rfc3339_secs()
    }

    fn index_yaml(versions: &[(&str, &str, &str, &[u8])]) -> String {
        let mut s = String::from("apiVersion: v1\nentries:\n  demo:\n");
        for (version, created, url, body) in versions {
            let digest = hex::encode(sha2::Sha256::digest(body));
            s.push_str(&format!(
                "  - name: demo\n    version: {version}\n    created: \"{created}\"\n    digest: {digest}\n    urls:\n    - {url}\n"
            ));
        }
        s
    }

    async fn upstream(index: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repo/index.yaml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(index))
            .mount(&server)
            .await;
        server
    }

    fn proxy(server: &MockServer) -> RepoProxyEntry {
        RepoProxyEntry::Simple(format!("{}/repo", server.uri()))
    }

    async fn index_json(ctx: &TestContext) -> serde_json::Value {
        let resp = send(&ctx.app, Method::GET, "/helm/demo/index.yaml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        serde_json::from_slice(&body_bytes(resp).await).unwrap()
    }

    #[tokio::test]
    async fn serves_a_rewritten_index_and_charts_from_any_host_it_names() {
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/dl/demo-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"one".to_vec()))
            .expect(1)
            .mount(&files)
            .await;
        let index = index_yaml(&[
            (
                "1.0.0",
                OLD,
                &format!("{}/dl/demo-1.0.0.tgz", files.uri()),
                b"one",
            ),
            ("2.0.0", OLD, "charts/demo-2.0.0.tgz", b"two"),
        ]);
        let up = upstream(&index).await;
        Mock::given(method("GET"))
            .and(path("/repo/charts/demo-2.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"two".to_vec()))
            .mount(&up)
            .await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            // The file host is another local mock server.
            cfg.helm.allow_private_chart_hosts = true;
        });

        let holders = ctx.state.storage.holders();
        let doc = index_json(&ctx).await;
        assert_eq!(doc["apiVersion"], "v1");
        let urls: Vec<&str> = doc["entries"]["demo"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["urls"][0].as_str().unwrap())
            .collect();
        assert_eq!(
            urls,
            ["charts/demo/demo-1.0.0.tgz", "charts/demo/demo-2.0.0.tgz"]
        );

        for (file, body) in [("demo-1.0.0.tgz", "one"), ("demo-2.0.0.tgz", "two")] {
            let uri = format!("/helm/demo/charts/demo/{file}");
            let resp = send(&ctx.app, Method::GET, &uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            assert_eq!(body_bytes(resp).await, body.as_bytes());
        }
        // Cached: the second read never reaches the file host (`expect(1)`).
        crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = send(
            &ctx.app,
            Method::HEAD,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        for uri in [
            "/helm/other/index.yaml",
            "/helm/demo/charts/demo/demo-9.9.9.tgz",
            "/helm/demo/charts/demo/other-1.0.0.tgz",
        ] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }

    #[tokio::test]
    async fn a_chart_that_does_not_match_the_index_digest_is_refused_and_not_cached() {
        let index = index_yaml(&[("1.0.0", OLD, "demo-1.0.0.tgz", b"published")]);
        let up = upstream(&index).await;
        Mock::given(method("GET"))
            .and(path("/repo/demo-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"swapped".to_vec()))
            .mount(&up)
            .await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            // mock upstreams listen on loopback
            cfg.helm.allow_private_chart_hosts = true;
        });
        let holders = ctx.state.storage.holders();
        // A GET streams, so the mismatch found at the end breaks the body off (R4-P03); a
        // HEAD fetches the whole chart first and answers 502.
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(http_body_util::BodyExt::collect(resp.into_body())
            .await
            .is_err());
        let resp = send(
            &ctx.app,
            Method::HEAD,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx
            .state
            .storage
            .stat("helm/charts/demo/demo/demo-1.0.0.tgz")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn the_credential_goes_to_the_upstream_origin_only() {
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/demo-1.0.0.tgz"))
            .and(header_exists("authorization"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&files)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"one".to_vec()))
            .mount(&files)
            .await;
        let index = index_yaml(&[(
            "1.0.0",
            OLD,
            &format!("{}/demo-1.0.0.tgz", files.uri()),
            b"one",
        )]);
        let up = upstream(&index).await;
        let entry = RepoProxyEntry::Full(RepoProxy {
            url: format!("{}/repo", up.uri()),
            auth: Some("user:pass".into()),
        });
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            cfg.helm.allow_private_chart_hosts = true;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "the other host got no credential"
        );
    }

    #[tokio::test]
    async fn an_index_cannot_aim_nora_at_a_private_address() {
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"one".to_vec()))
            .expect(0)
            .mount(&files)
            .await;
        let index = index_yaml(&[(
            "1.0.0",
            OLD,
            &format!("{}/demo-1.0.0.tgz", files.uri()),
            b"one",
        )]);
        let up = upstream(&index).await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn an_own_origin_chart_cannot_redirect_nora_to_a_private_address() {
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"one".to_vec()))
            .expect(0)
            .mount(&files)
            .await;
        let up = upstream(&index_yaml(&[("1.0.0", OLD, "demo-1.0.0.tgz", b"one")])).await;
        Mock::given(method("GET"))
            .and(path("/repo/demo-1.0.0.tgz"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/demo-1.0.0.tgz", files.uri())),
            )
            .mount(&up)
            .await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
        });
        // The upstream's own chart goes through the guard as well (here it already
        // refuses the loopback upstream; per-hop redirect checks: import::http).
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn the_quarantine_holds_a_new_chart_and_hides_it_from_the_index() {
        let index = index_yaml(&[
            ("1.0.0", OLD, "demo-1.0.0.tgz", b"one"),
            ("2.0.0", OLD, "demo-2.0.0.tgz", b"two"),
        ]);
        let up = upstream(&index).await;
        Mock::given(method("GET"))
            .and(path("/repo/demo-2.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"two".to_vec()))
            .mount(&up)
            .await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            // mock upstreams listen on loopback
            cfg.helm.allow_private_chart_hosts = true;
            cfg.curation.helm.quarantine = Some(QuarantineMode::Enforce);
            cfg.curation.helm.quarantine_ttl = Some("3d".into());
        });
        // Unseen: listed, so a client can ask for it and start its clock.
        assert_eq!(
            index_json(&ctx).await["entries"]["demo"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-2.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().contains_key("x-nora-quarantine"));
        // Seen and held: gone from the index until it matures, and still refused.
        let doc = index_json(&ctx).await;
        let versions = doc["entries"]["demo"].as_array().unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0]["version"], "1.0.0");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-2.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "cached copy still held"
        );
    }

    #[tokio::test]
    async fn min_release_age_applies_by_created_only_to_trusted_repos() {
        let young = now_iso();
        let index = index_yaml(&[
            ("1.0.0", OLD, "demo-1.0.0.tgz", b"one"),
            ("2.0.0", &young, "demo-2.0.0.tgz", b"two"),
        ]);
        let up = upstream(&index).await;
        Mock::given(method("GET"))
            .and(path("/repo/demo-2.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"two".to_vec()))
            .mount(&up)
            .await;
        for trusted in [false, true] {
            let entry = proxy(&up);
            let ctx = create_test_context_with_config(|cfg| {
                cfg.helm.enabled = true;
                cfg.helm.proxies.insert("demo".into(), entry);
                // mock upstreams listen on loopback
                cfg.helm.allow_private_chart_hosts = true;
                if trusted {
                    cfg.helm.trust_created = vec!["demo".into()];
                }
                cfg.curation.mode = CurationMode::Enforce;
                cfg.curation.helm.min_release_age = Some("3d".into());
                // The age comes from `created` itself, not the quarantine seeding.
                cfg.server.trust_upstream_dates = false;
            });
            let listed = index_json(&ctx).await["entries"]["demo"]
                .as_array()
                .unwrap()
                .len();
            let resp = send(
                &ctx.app,
                Method::GET,
                "/helm/demo/charts/demo/demo-2.0.0.tgz",
                "",
            )
            .await;
            if trusted {
                assert_eq!(listed, 1);
                assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            } else {
                assert_eq!(listed, 2, "a re-stamped created must not hide anything");
                assert_eq!(resp.status(), StatusCode::OK);
            }
        }
    }

    /// An index of chart `demo`: (version, created, bytes); the chart is `demo-{version}.tgz`.
    fn dated_index(versions: &[(&str, Option<&str>, &[u8])]) -> String {
        let mut s = String::from("apiVersion: v1\nentries:\n  demo:\n");
        for (version, created, body) in versions {
            let created = created.map_or(String::new(), |c| format!("    created: \"{c}\"\n"));
            s.push_str(&format!(
                "  - name: demo\n    version: {version}\n{created}    digest: {}\n    urls:\n    - demo-{version}.tgz\n",
                hex::encode(sha2::Sha256::digest(body))
            ));
        }
        s
    }

    /// An upstream serving `first` once, then `then`, and every chart of `then`.
    async fn changing_upstream(first: &str, then: &[(&str, Option<&str>, &[u8])]) -> MockServer {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repo/index.yaml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(first))
            .up_to_n_times(1)
            .mount(&up)
            .await;
        Mock::given(method("GET"))
            .and(path("/repo/index.yaml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(dated_index(then)))
            .mount(&up)
            .await;
        for (version, _, body) in then {
            Mock::given(method("GET"))
                .and(path(format!("/repo/demo-{version}.tgz")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
                .mount(&up)
                .await;
        }
        up
    }

    /// The live shape: a `trust_created` repo, dates trusted, quarantine observing.
    fn dated_context(up: &MockServer, storage: crate::storage::Storage) -> TestContext {
        let entry = proxy(up);
        create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.helm.enabled = true;
            cfg.helm.metadata_ttl = 0;
            cfg.helm.proxies.insert("demo".into(), entry);
            cfg.helm.allow_private_chart_hosts = true;
            cfg.helm.trust_created = vec!["demo".into()];
            cfg.server.trust_upstream_dates = true;
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.helm.min_release_age = Some("3d".into());
            cfg.curation.helm.quarantine = Some(QuarantineMode::Observe);
            cfg.curation.helm.quarantine_ttl = Some("3d".into());
        })
    }

    fn listed(doc: &serde_json::Value) -> Vec<String> {
        doc["entries"]["demo"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|v| v["version"].as_str().unwrap().into())
                    .collect()
            })
            .unwrap_or_default()
    }

    async fn get_chart(ctx: &TestContext, version: &str) -> (StatusCode, String) {
        let uri = format!("/helm/demo/charts/demo/demo-{version}.tgz");
        let resp = send(&ctx.app, Method::GET, &uri, "").await;
        let status = resp.status();
        (
            status,
            String::from_utf8_lossy(&body_bytes(resp).await).into(),
        )
    }

    /// Both storage backends: a directory and an object store.
    fn backends() -> Vec<(tempfile::TempDir, crate::storage::Storage)> {
        let dir = tempfile::tempdir().unwrap();
        let local = crate::storage::Storage::new_local(dir.path().to_str().unwrap());
        let object = crate::storage::Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        vec![(dir, local), (tempfile::tempdir().unwrap(), object)]
    }

    /// A068: a version a `trust_created` repo adds after NORA first read it, with a
    /// backdated or no `created`, or an old version whose digest changed, is dated from
    /// NORA's first sight of that digest: left out of the index, refused by the release
    /// age, and not seeded into the quarantine as mature. An unchanged version is not.
    #[tokio::test]
    async fn a_version_first_seen_after_the_baseline_is_dated_by_its_first_sight() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        for (_dir, storage) in backends() {
            let first = dated_index(&[
                ("1.0.0", Some(OLD), b"one"),
                ("1.1.0", Some(OLD), b"eleven"),
            ]);
            let then: &[(&str, Option<&str>, &[u8])] = &[
                ("1.0.0", Some(OLD), b"one, re-pushed"),
                ("1.1.0", Some(OLD), b"eleven"),
                ("2.0.0", Some(OLD), b"two"),
                ("3.0.0", None, b"three"),
            ];
            let up = changing_upstream(&first, then).await;
            let ctx = dated_context(&up, storage.clone());

            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0", "1.1.0"]);
            assert_eq!(listed(&index_json(&ctx).await), ["1.1.0"]);
            for version in ["1.0.0", "2.0.0", "3.0.0"] {
                let (status, body) = get_chart(&ctx, version).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{version}: {body}");
                assert!(body.contains("min-release-age"), "{version}: {body}");
            }
            for body in [&b"one, re-pushed"[..], b"two", b"three"] {
                let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(body)));
                assert!(!matches!(
                    ctx.state.digest_store.check("helm", &digest, 3 * 86400),
                    crate::digest_quarantine::QuarantineStatus::Mature
                ));
            }
            let (status, body) = get_chart(&ctx, "1.1.0").await;
            assert_eq!(status, StatusCode::OK, "unchanged: {body}");
            assert_eq!(body, "eleven");
            // Internal, so backup and migrate carry it.
            assert!(storage
                .list_internal(crate::registry::npm::FIRST_SEEN_PREFIX)
                .await
                .unwrap()
                .contains(&super::first_seen_key("demo")));
        }
    }

    /// A068: a repo's first fetch records nothing, so adding a repo holds none of the
    /// history its index already lists, a backdated or undated version included.
    #[tokio::test]
    async fn a_repo_first_fetch_holds_no_history() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        for (_dir, storage) in backends() {
            let versions: &[(&str, Option<&str>, &[u8])] =
                &[("2.0.0", Some(OLD), b"two"), ("3.0.0", None, b"three")];
            let up = changing_upstream(&dated_index(versions), versions).await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["2.0.0", "3.0.0"]);
            for (version, bytes) in [("2.0.0", "two"), ("3.0.0", "three")] {
                assert_eq!(
                    get_chart(&ctx, version).await,
                    (StatusCode::OK, bytes.into())
                );
            }
        }
    }

    /// An upstream serving each of `indexes` once in turn (the last one from then on), and
    /// the chart `demo-{version}.tgz` of every `charts` entry.
    async fn staged_upstream(indexes: &[String], charts: &[(&str, &[u8])]) -> MockServer {
        let up = MockServer::start().await;
        for (n, index) in indexes.iter().enumerate() {
            let mock = Mock::given(method("GET"))
                .and(path("/repo/index.yaml"))
                .respond_with(ResponseTemplate::new(200).set_body_string(index.as_str()));
            let mock = if n + 1 < indexes.len() {
                mock.up_to_n_times(1)
            } else {
                mock
            };
            mock.mount(&up).await;
        }
        for (version, body) in charts {
            Mock::given(method("GET"))
                .and(path(format!("/repo/demo-{version}.tgz")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
                .mount(&up)
                .await;
        }
        up
    }

    /// The digests the served index lists for `demo`, by version.
    fn listed_digests(doc: &serde_json::Value) -> Vec<(String, String)> {
        doc["entries"]["demo"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| {
                let field = |f: &str| v[f].as_str().unwrap().to_string();
                (field("version"), field("digest"))
            })
            .collect()
    }

    /// A version listed twice, first with no digest: the chart served is the entry the
    /// index lists (the one with a digest), not a 404 for the one it leaves out.
    #[tokio::test]
    async fn a_duplicate_version_serves_the_listed_entry() {
        let undigested = "  - name: demo\n    version: 1.0.0\n    urls:\n    - demo-1.0.0.tgz\n";
        let index = dated_index(&[("1.0.0", Some("2019-06-01T00:00:00Z"), b"one")]).replacen(
            "entries:\n  demo:\n",
            &format!("entries:\n  demo:\n{undigested}"),
            1,
        );
        let up = staged_upstream(&[index], &[("1.0.0", b"one")]).await;
        let (_dir, storage) = backends().remove(0);
        let ctx = dated_context(&up, storage);
        assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
        assert_eq!(
            get_chart(&ctx, "1.0.0").await,
            (StatusCode::OK, "one".into())
        );
    }

    /// R51: an old version re-pushed with other bytes stays listed and served while NORA
    /// holds a copy of the bytes it had: the index names that copy's digest, also once the
    /// new bytes are old enough, and the copy keeps its date, also when the re-push names a
    /// new `created`. A cached copy of the new bytes is still held by their first sight.
    #[tokio::test]
    async fn a_cached_copy_of_the_bytes_before_a_re_digest_stays_served() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        let sha = |body: &[u8]| hex::encode(sha2::Sha256::digest(body));
        for (_dir, storage) in backends() {
            let first = dated_index(&[
                ("1.0.0", Some(OLD), b"one"),
                ("1.1.0", Some(OLD), b"eleven"),
                ("1.2.0", Some(OLD), b"twelve"),
            ]);
            let today = now_iso();
            let then = dated_index(&[
                ("1.0.0", Some(&today), b"one, re-pushed"),
                ("1.1.0", Some(OLD), b"eleven, re-pushed"),
                ("1.2.0", Some(OLD), b"twelve, re-pushed"),
            ]);
            let up = staged_upstream(&[first, then], &[]).await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0", "1.1.0", "1.2.0"]);
            // NORA holds the bytes 1.0.0 and 1.2.0 had, and the new bytes of 1.1.0.
            for (version, body) in [
                ("1.0.0", &b"one"[..]),
                ("1.1.0", b"eleven, re-pushed"),
                ("1.2.0", b"twelve"),
            ] {
                let key = super::chart_key("demo", "demo", &format!("demo-{version}.tgz"));
                storage.put(&key, body).await.unwrap();
            }

            let row = |version: &str, body: &[u8]| (version.to_string(), sha(body));
            assert_eq!(
                listed_digests(&index_json(&ctx).await),
                [row("1.0.0", b"one"), row("1.2.0", b"twelve")]
            );
            for (version, body) in [("1.0.0", "one"), ("1.2.0", "twelve")] {
                assert_eq!(
                    get_chart(&ctx, version).await,
                    (StatusCode::OK, body.into())
                );
            }
            let (status, body) = get_chart(&ctx, "1.1.0").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body.contains("min-release-age"), "{body}");

            // Ten days on, the new bytes are old enough: the index still names the copies
            // NORA serves.
            let ledger = super::first_seen_key("demo");
            let mut seen: super::FirstSeen =
                serde_json::from_slice(&storage.get(&ledger).await.unwrap()).unwrap();
            for row in seen.values_mut() {
                row.seen -= 10 * 86_400;
            }
            storage
                .put(&ledger, &serde_json::to_vec(&seen).unwrap())
                .await
                .unwrap();
            let all = [
                row("1.0.0", b"one"),
                row("1.1.0", b"eleven, re-pushed"),
                row("1.2.0", b"twelve"),
            ];
            assert_eq!(listed_digests(&index_json(&ctx).await), all);
            // Past the ledger's prune age, the rows of the cached copies stay.
            let mut seen: super::FirstSeen =
                serde_json::from_slice(&storage.get(&ledger).await.unwrap()).unwrap();
            let past = crate::digest_quarantine::PRUNE_TTL_SECS + 86_400;
            for row in seen.values_mut() {
                row.seen -= past;
                for earlier in &mut row.earlier {
                    earlier.seen -= past;
                }
            }
            storage
                .put(&ledger, &serde_json::to_vec(&seen).unwrap())
                .await
                .unwrap();
            assert_eq!(listed_digests(&index_json(&ctx).await), all);
        }
    }

    /// R75: the digest of a cached copy of a re-digested version is read from the store at
    /// a refresh and kept in the ledger; a read of the cached index does not ask the store.
    #[tokio::test]
    async fn an_index_read_takes_the_cached_copy_digest_from_the_ledger() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        let first = dated_index(&[("1.0.0", Some(OLD), b"one")]);
        let then = dated_index(&[("1.0.0", Some(OLD), b"one, re-pushed")]);
        let up = staged_upstream(&[first, then], &[]).await;
        let (storage, outage) = outage_storage();
        let entry = proxy(&up);
        let ctx = create_test_context_with_storage_and_config(storage.clone(), |cfg| {
            cfg.helm.enabled = true;
            cfg.helm.metadata_ttl = 60;
            cfg.helm.proxies.insert("demo".into(), entry);
            cfg.helm.allow_private_chart_hosts = true;
            cfg.helm.trust_created = vec!["demo".into()];
            cfg.server.trust_upstream_dates = true;
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.helm.min_release_age = Some("3d".into());
        });
        assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
        let key = super::chart_key("demo", "demo", "demo-1.0.0.tgz");
        storage.put(&key, b"one").await.unwrap();
        // The cached index is past its TTL: the refresh re-digests 1.0.0.
        outage.age_all(120);
        let one = vec![(
            "1.0.0".to_string(),
            hex::encode(sha2::Sha256::digest(b"one")),
        )];
        assert_eq!(listed_digests(&index_json(&ctx).await), one);
        outage.age_all(0);
        outage.fail_pins_of(".tgz");
        assert_eq!(listed_digests(&index_json(&ctx).await), one);
    }

    /// R51 review: a cached copy whose digest neither the loaded index entry nor the ledger
    /// knows (filled meanwhile from a newer index) is never dated by that entry: the index
    /// is read again, and new bytes are held by their first sight.
    #[tokio::test]
    async fn a_cached_copy_the_loaded_index_does_not_know_is_dated_by_a_fresh_read() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        for (_dir, storage) in backends() {
            let first = dated_index(&[("1.0.0", Some(OLD), b"one")]);
            let then = dated_index(&[("1.0.0", Some(OLD), b"one, re-pushed")]);
            let up = staged_upstream(&[first.clone(), first, then], &[]).await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
            let key = super::chart_key("demo", "demo", "demo-1.0.0.tgz");
            storage.put(&key, b"one, re-pushed").await.unwrap();
            let (status, body) = get_chart(&ctx, "1.0.0").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body.contains("min-release-age"), "{body}");
        }
    }

    /// R51 review: a cached copy keeps the date of its own digest. Undated bytes take no date
    /// from the `created` of the bytes that replaced them, and stay listed and served; a
    /// version gone from the index is dated by the date the ledger kept for its cached bytes.
    #[tokio::test]
    async fn a_cached_copy_keeps_the_date_of_its_own_digest() {
        let sha = |body: &[u8]| hex::encode(sha2::Sha256::digest(body));
        for (_dir, storage) in backends() {
            let today = now_iso();
            let first = dated_index(&[
                ("1.0.0", None, b"one"),
                ("2.0.0", Some("2019-06-01T00:00:00Z"), b"two"),
            ]);
            let future = dated_index(&[
                ("1.0.0", None, b"one"),
                ("2.0.0", Some("2099-01-01T00:00:00Z"), b"two"),
            ]);
            let then = dated_index(&[("1.0.0", Some(&today), b"one, re-pushed")]);
            let up = staged_upstream(&[first, future, then], &[]).await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0", "2.0.0"]);
            for (version, body) in [("1.0.0", &b"one"[..]), ("2.0.0", b"two")] {
                let key = super::chart_key("demo", "demo", &format!("demo-{version}.tgz"));
                storage.put(&key, body).await.unwrap();
            }
            // 2.0.0 re-dated to a future `created` (same bytes), then gone with 1.0.0 re-pushed.
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
            assert_eq!(
                listed_digests(&index_json(&ctx).await),
                [("1.0.0".to_string(), sha(b"one"))]
            );
            assert_eq!(
                get_chart(&ctx, "1.0.0").await,
                (StatusCode::OK, "one".into())
            );
            let (status, body) = get_chart(&ctx, "2.0.0").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body.contains("min-release-age"), "{body}");
        }
    }

    /// R51 review: a cached copy of a version the loaded index does not list, with no ledger
    /// row, has the index read again before it is dated: a newer index dates it.
    #[tokio::test]
    async fn a_cached_copy_of_an_unlisted_version_is_dated_by_a_fresh_read() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        for (_dir, storage) in backends() {
            let first = dated_index(&[("1.0.0", Some(OLD), b"one")]);
            let then = dated_index(&[("1.0.0", Some(OLD), b"one"), ("2.0.0", Some(OLD), b"two")]);
            let up = staged_upstream(&[first.clone(), first, then], &[]).await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
            let key = super::chart_key("demo", "demo", "demo-2.0.0.tgz");
            storage.put(&key, b"two").await.unwrap();
            let (status, body) = get_chart(&ctx, "2.0.0").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body.contains("min-release-age"), "{body}");
        }
    }

    /// R51 review: a ledger row written before replaced digests were kept is checked once
    /// against the cached copy: other bytes NORA holds are listed with their own digest and
    /// served.
    #[tokio::test]
    async fn a_ledger_row_from_before_is_checked_against_the_cached_copy() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        let sha = |body: &[u8]| hex::encode(sha2::Sha256::digest(body));
        for (_dir, storage) in backends() {
            let index = dated_index(&[("1.0.0", Some(OLD), b"one, re-pushed")]);
            let up = staged_upstream(&[index], &[]).await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
            let seen = crate::datetime::now_unix() - 10 * 86_400;
            let ledger = format!(
                r#"{{"demo/1.0.0":{{"digest":"sha256:{}","seen":{seen}}}}}"#,
                sha(b"one, re-pushed")
            );
            storage
                .put(&super::first_seen_key("demo"), ledger.as_bytes())
                .await
                .unwrap();
            let key = super::chart_key("demo", "demo", "demo-1.0.0.tgz");
            storage.put(&key, b"one").await.unwrap();
            assert_eq!(
                listed_digests(&index_json(&ctx).await),
                [("1.0.0".to_string(), sha(b"one"))]
            );
            assert_eq!(
                get_chart(&ctx, "1.0.0").await,
                (StatusCode::OK, "one".into())
            );
        }
    }

    /// R52: a version one refresh leaves out is not new when the next one lists it again
    /// with the same digest: it keeps its `created` date, listed and served.
    #[tokio::test]
    async fn a_version_back_after_one_refresh_without_it_keeps_its_date() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        for (_dir, storage) in backends() {
            let full = dated_index(&[
                ("1.0.0", Some(OLD), b"one"),
                ("1.1.0", Some(OLD), b"eleven"),
            ]);
            let without = dated_index(&[("1.1.0", Some(OLD), b"eleven")]);
            let up = staged_upstream(
                &[full.clone(), without, full],
                &[("1.0.0", b"one"), ("1.1.0", b"eleven")],
            )
            .await;
            let ctx = dated_context(&up, storage.clone());
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0", "1.1.0"]);
            assert_eq!(listed(&index_json(&ctx).await), ["1.1.0"]);
            assert_eq!(listed(&index_json(&ctx).await), ["1.0.0", "1.1.0"]);
            assert_eq!(
                get_chart(&ctx, "1.0.0").await,
                (StatusCode::OK, "one".into())
            );
        }
    }

    /// A068: the ledger is written before the index; when it cannot be, the cached index
    /// stays in service (stale) and in storage, and nothing new is listed until it is.
    #[tokio::test]
    async fn an_unwritten_ledger_keeps_the_cached_index() {
        const OLD: &str = "2019-06-01T00:00:00Z";
        let first = dated_index(&[("1.0.0", Some(OLD), b"one")]);
        let then: &[(&str, Option<&str>, &[u8])] =
            &[("1.0.0", Some(OLD), b"one"), ("2.0.0", Some(OLD), b"two")];
        let up = changing_upstream(&first, then).await;
        let (storage, ops) = op_counting_storage();
        let ctx = dated_context(&up, storage.clone());
        let ledger = super::first_seen_key("demo");
        let index_key = super::index_key("demo");

        assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"]);
        ops.fail_puts_ending(Some(&ledger));
        let resp = send(&ctx.app, Method::GET, "/helm/demo/index.yaml", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()["x-nora-stale"], "true");
        let doc: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(listed(&doc), ["1.0.0"]);
        let cached: serde_json::Value =
            serde_json::from_slice(&storage.get(&index_key).await.unwrap()).unwrap();
        assert_eq!(
            listed(&cached),
            ["1.0.0"],
            "the cached index was not replaced"
        );
        assert_eq!(get_chart(&ctx, "2.0.0").await.0, StatusCode::NOT_FOUND);

        ops.fail_puts_ending(None);
        ops.reset();
        assert_eq!(listed(&index_json(&ctx).await), ["1.0.0"], "2.0.0 is young");
        assert!(
            ops.position("put", &ledger).unwrap() < ops.position("put", &index_key).unwrap(),
            "the ledger is written first"
        );
        assert_eq!(get_chart(&ctx, "2.0.0").await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_stale_index_is_served_when_the_upstream_fails() {
        for failure in [500, 404] {
            let index = index_yaml(&[("1.0.0", OLD, "demo-1.0.0.tgz", b"one")]);
            let up = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/repo/index.yaml"))
                .respond_with(ResponseTemplate::new(200).set_body_string(index))
                .up_to_n_times(1)
                .mount(&up)
                .await;
            Mock::given(method("GET"))
                .and(path("/repo/index.yaml"))
                .respond_with(ResponseTemplate::new(failure))
                .mount(&up)
                .await;
            let entry = proxy(&up);
            let ctx = create_test_context_with_config(|cfg| {
                cfg.helm.enabled = true;
                cfg.helm.metadata_ttl = 0;
                cfg.helm.proxies.insert("demo".into(), entry);
                // mock upstreams listen on loopback
                cfg.helm.allow_private_chart_hosts = true;
            });
            index_json(&ctx).await;
            let resp = send(&ctx.app, Method::GET, "/helm/demo/index.yaml", "").await;
            assert_eq!(resp.status(), StatusCode::OK, "upstream {failure}");
            assert_eq!(resp.headers()["x-nora-stale"], "true");
        }
    }

    #[tokio::test]
    async fn an_upstream_outage_is_not_a_missing_chart() {
        let up = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repo/index.yaml"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&up)
            .await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            // mock upstreams listen on loopback
            cfg.helm.allow_private_chart_hosts = true;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        // No index and no cached copy: the upstream's error, never a 404 that Helm
        // and Flux read as "no such version".
        assert_ne!(resp.status(), StatusCode::NOT_FOUND);
        assert!(resp.status().is_server_error(), "{}", resp.status());
    }

    #[tokio::test]
    async fn an_internal_chart_name_is_never_proxied() {
        let index = index_yaml(&[("1.0.0", OLD, "demo-1.0.0.tgz", b"one")]);
        let up = upstream(&index).await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            // mock upstreams listen on loopback
            cfg.helm.allow_private_chart_hosts = true;
            cfg.curation.internal_namespaces = vec!["demo".into()];
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/helm/demo/charts/demo/demo-1.0.0.tgz",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(index_json(&ctx).await["entries"]
            .as_object()
            .unwrap()
            .is_empty());
    }

    const CHART: &str = "/helm/demo/charts/demo/demo-1.0.0.tgz";
    const CHART_KEY: &str = "helm/charts/demo/demo/demo-1.0.0.tgz";
    const MIB: usize = 1024 * 1024;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// A repo whose index names `url` for demo 1.0.0 with the digest of `published`.
    async fn chart_at(url: &str, published: &[u8]) -> (MockServer, TestContext) {
        let up = upstream(&index_yaml(&[("1.0.0", OLD, url, published)])).await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            // the chart host is a local socket
            cfg.helm.allow_private_chart_hosts = true;
        });
        (up, ctx)
    }

    /// R4-P03: a cold chart reaches the client while the upstream still holds the rest of
    /// it, and is cached once whole. Before, nothing went out until the download ended.
    #[tokio::test]
    async fn a_cold_chart_streams_before_the_upstream_finished_and_is_cached() {
        use futures::StreamExt;
        let body = pattern(3 * MIB);
        let (files, gate, hits) =
            gated_body_upstream(body[..MIB].to_vec(), body[MIB..].to_vec(), vec![]).await;
        let (_up, ctx) = chart_at(&format!("{files}/demo-1.0.0.tgz"), &body).await;
        let holders = ctx.state.storage.holders();

        let resp = send(&ctx.app, Method::GET, CHART, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()[axum::http::header::CONTENT_LENGTH],
            body.len().to_string().as_str()
        );
        let mut frames = resp.into_body().into_data_stream();
        // The gate is shut: these bytes went out before the upstream sent the rest.
        let first = frames.next().await.unwrap().unwrap();
        assert!(!first.is_empty() && first.len() < MIB);
        assert!(ctx.state.storage.stat(CHART_KEY).await.is_none());

        gate.send(true).unwrap();
        let mut got = first.to_vec();
        while let Some(frame) = frames.next().await {
            got.extend_from_slice(&frame.unwrap());
        }
        assert!(got == body, "the streamed chart is the chart");
        background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx.state.storage.stat(CHART_KEY).await.is_some());
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// R4-P03: a streamed chart whose last byte differs from the index digest breaks off
    /// on the wire (a client sees a failed transfer, never a clean 200) and is not cached.
    /// A HEAD still fetches the whole chart first and answers 502.
    #[tokio::test]
    async fn a_streamed_chart_off_its_digest_breaks_off_and_is_not_cached() {
        let published = pattern(3 * MIB);
        let mut served = published.clone();
        *served.last_mut().unwrap() ^= 1;
        let (files, gate, _) =
            gated_body_upstream(served[..MIB].to_vec(), served[MIB..].to_vec(), vec![]).await;
        let (_up, ctx) = chart_at(&format!("{files}/demo-1.0.0.tgz"), &published).await;
        // A real connection: what a client sees.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = ctx
            .app
            .clone()
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // After the server's own hold on the store.
        let holders = ctx.state.storage.holders();

        let mut resp = reqwest::get(format!("http://{addr}{CHART}")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut got = resp.chunk().await.unwrap().unwrap().len();
        gate.send(true).unwrap();
        let broke = loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => got += chunk.len(),
                Ok(None) => break false,
                Err(_) => break true,
            }
        };
        assert!(broke, "a chart off its digest ended as a clean response");
        assert!(got < served.len(), "the client got the whole wrong chart");
        drop(resp);
        background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx.state.storage.stat(CHART_KEY).await.is_none());

        let resp = send(&ctx.app, Method::HEAD, CHART, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(ctx.state.storage.stat(CHART_KEY).await.is_none());
    }

    /// R4-P03: a request joining a streamed fill is served the whole chart from that
    /// same download once it ends.
    #[tokio::test]
    async fn a_follower_of_a_streamed_fill_shares_its_download() {
        let body = pattern(2 * MIB);
        let (files, gate, hits) =
            gated_body_upstream(body[..MIB].to_vec(), body[MIB..].to_vec(), vec![]).await;
        let (_up, ctx) = chart_at(&format!("{files}/demo-1.0.0.tgz"), &body).await;

        let leader = send(&ctx.app, Method::GET, CHART, "").await;
        assert_eq!(leader.status(), StatusCode::OK);
        // The leader's flight runs (its upstream is gated): a follower attaching to it
        // adds one holder to its slot.
        let flight = format!("fetch:{CHART_KEY}");
        let alone = ctx.state.artifact_flights.slot_holders(&flight);
        assert!(alone > 0);
        let follower = tokio::spawn({
            let app = ctx.app.clone();
            async move { send(&app, Method::GET, CHART, "").await }
        });
        while ctx.state.artifact_flights.slot_holders(&flight) <= alone {
            tokio::task::yield_now().await;
        }
        gate.send(true).unwrap();
        assert!(body_bytes(leader).await == body);
        let follower = follower.await.unwrap();
        assert_eq!(follower.status(), StatusCode::OK);
        assert!(body_bytes(follower).await == body);
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// R4-P03: a small chart is served whole from memory while other downloads hold the
    /// whole spool budget, as before streaming, not refused with a 503.
    #[tokio::test]
    async fn a_small_chart_is_served_whole_while_the_spool_budget_is_busy() {
        let body = pattern(64 * 1024);
        let index = index_yaml(&[("1.0.0", OLD, "demo-1.0.0.tgz", &body)]);
        let up = upstream(&index).await;
        Mock::given(method("GET"))
            .and(path("/repo/demo-1.0.0.tgz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(&up)
            .await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            cfg.helm.allow_private_chart_hosts = true;
            cfg.server.stream_threshold_mb = 1;
            cfg.server.spool_max_mb = 2;
        });
        let _busy = ctx.state.spool.reserve(2 * MIB as u64).unwrap();
        assert!(ctx.state.spool.reserve(1).is_err(), "the budget is held");
        let holders = ctx.state.storage.holders();

        let resp = send(&ctx.app, Method::GET, CHART, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_bytes(resp).await == body);
        background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx.state.storage.stat(CHART_KEY).await.is_some());
    }

    /// A071: a streamed cold chart keeps its spool, and its share of `spool_max_mb`,
    /// until its response ends, not only until it is cached: while one sits unread a
    /// second large cold chart is a 503, and once it is dropped the second is served.
    #[tokio::test]
    async fn a_streamed_chart_holds_the_spool_budget_until_its_response_ends() {
        use futures::StreamExt;
        let body = pattern(2 * MIB);
        let (files, gate, _) =
            gated_body_upstream(body[..MIB].to_vec(), body[MIB..].to_vec(), vec![]).await;
        let index = index_yaml(&[
            ("1.0.0", OLD, &format!("{files}/demo-1.0.0.tgz"), &body),
            ("2.0.0", OLD, &format!("{files}/demo-2.0.0.tgz"), &body),
        ]);
        let up = upstream(&index).await;
        let entry = proxy(&up);
        let ctx = create_test_context_with_config(|cfg| {
            cfg.helm.enabled = true;
            cfg.helm.proxies.insert("demo".into(), entry);
            cfg.helm.allow_private_chart_hosts = true;
            cfg.server.stream_threshold_mb = 1;
            cfg.server.spool_max_mb = 3;
        });
        let holders = ctx.state.storage.holders();
        const SECOND: &str = "/helm/demo/charts/demo/demo-2.0.0.tgz";

        let resp = send(&ctx.app, Method::GET, CHART, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut frames = resp.into_body().into_data_stream();
        assert!(!frames.next().await.unwrap().unwrap().is_empty());
        gate.send(true).unwrap();
        background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx.state.storage.stat(CHART_KEY).await.is_some());

        let busy = send(&ctx.app, Method::GET, SECOND, "").await;
        assert_eq!(
            busy.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "an unread streamed chart no longer counts against the budget"
        );
        drop(frames);
        let resp = send(&ctx.app, Method::GET, SECOND, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_bytes(resp).await == body);
    }

    /// Time to the first byte and to the end of a cold 64 MiB chart whose upstream sends
    /// 1 MiB every 20 ms, as a client on a socket sees it (the PR's numbers).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "measurement: cargo test -p nora-registry --bin nora measure_cold_chart_ttfb -- --ignored --nocapture"]
    async fn measure_cold_chart_ttfb() {
        use futures::StreamExt;
        let body = std::sync::Arc::new(pattern(64 * MIB));
        let files = {
            let body = std::sync::Arc::clone(&body);
            let app = axum::Router::new().route(
                "/demo-1.0.0.tgz",
                axum::routing::get(move || {
                    let body = std::sync::Arc::clone(&body);
                    async move {
                        let len = body.len();
                        let chunks = futures::stream::iter(0..len / MIB).then(move |i| {
                            let body = std::sync::Arc::clone(&body);
                            async move {
                                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                                Ok::<_, std::io::Error>(axum::body::Bytes::copy_from_slice(
                                    &body[i * MIB..(i + 1) * MIB],
                                ))
                            }
                        });
                        axum::http::Response::builder()
                            .header("content-length", len)
                            .body(axum::body::Body::from_stream(chunks))
                            .unwrap()
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            format!("http://{addr}")
        };
        let (_up, ctx) = chart_at(&format!("{files}/demo-1.0.0.tgz"), &body).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = ctx
            .app
            .clone()
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let started = std::time::Instant::now();
        let mut resp = reqwest::get(format!("http://{addr}{CHART}")).await.unwrap();
        let headers = started.elapsed();
        let mut got = resp.chunk().await.unwrap().unwrap().len();
        let first = started.elapsed();
        while let Some(chunk) = resp.chunk().await.unwrap() {
            got += chunk.len();
        }
        assert_eq!(got, body.len());
        println!(
            "cold 64 MiB chart: headers {headers:?}, first byte {first:?}, last byte {:?}",
            started.elapsed()
        );
    }
}
