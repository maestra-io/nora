// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Maven registry — Maven 2 repository layout with checksums, immutability,
//! and automatic `maven-metadata.xml` generation.
//!
//! Implements:
//!   GET  /maven2/{*path}  — download artifact, checksum, or metadata
//!   PUT  /maven2/{*path}  — upload artifact (with auto-checksum + metadata update)

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::auth::{enforce_namespace_scope, NamespaceAuthority};
use crate::circuit_breaker::BreakerScope;
use crate::config::UpstreamAuth;
use crate::registry::{
    method_not_allowed, proxy_fetch_artifact_on_429, proxy_fetch_on_429, CacheDuty, On429,
    ProxyBody, UpstreamMiss,
};
use crate::registry_type::RegistryType;
use crate::storage::StorageError;
use crate::validation::ends_with_ci;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Router,
};
use nora_registry::maven_paths::{
    classify_path, compare_maven_versions, is_checksum_file, is_snapshot, xml_escape, MavenPathKind,
};
use quick_xml::{events::Event, Reader};
use sha2::Digest;
use std::collections::BTreeSet;
use std::time::Duration;

/// Build the storage key for a Maven artifact at repo-relative `path`.
///
/// Single source of truth for the `maven/<path>` layout so that anything writing
/// Maven objects (the handlers here, and `nora import` — review R7, contract
/// `import-key-format-equals-handler-key-format`) produces byte-identical keys
/// that GC/retention/UI browse walk as strings.
pub(crate) fn storage_key(path: &str) -> String {
    format!("maven/{path}")
}

/// Whether a request path (as decoded) holds only what a Maven coordinate and its file name
/// hold, as the same string in the upstream URL. Maven's version rule bans `\ / : " < > | ? *`
/// and nothing else (`maven-model-builder` `DefaultModelValidator`, `ILLEGAL_VERSION_CHARS`), so
/// every other printable ASCII byte is a version byte (`1.0@vendor`, `1.0~rc1`), with four
/// exceptions the upstream would read as another coordinate than the one curation checked:
/// space and `#` (trimmed, cut at), `%` (decoded again upstream: `%2e%2e` is `..`) and `;` (a path
/// parameter a Java upstream strips). Control bytes, `?` and `\` (a `/` to the URL parser) are
/// out with the Maven-illegal bytes.
fn is_maven_path(path: &str) -> bool {
    path.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'-'
                    | b'_'
                    | b'+'
                    | b'~'
                    | b'/'
                    | b'@'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b','
                    | b'='
                    | b'['
                    | b']'
                    | b'^'
                    | b'{'
                    | b'}'
                    | b'`'
            )
    })
}

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/maven2/{*path}",
        get(download)
            .put(upload)
            .fallback(|| async { method_not_allowed("GET, PUT") }),
    )
}

// ============================================================================
// Path parsing
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
enum MavenMetadataLevel {
    Group,
    Artifact,
    Version,
}

fn classify_metadata_level(data: &[u8]) -> Option<MavenMetadataLevel> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);

    let mut depth = 0;
    let mut root_seen = false;
    let mut root_closed = false;
    let mut has_artifact_id = false;
    let mut has_version = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                let name = element.local_name();
                if depth == 0 {
                    if root_seen || name.as_ref() != b"metadata" {
                        return None;
                    }
                    root_seen = true;
                } else if depth == 1 {
                    has_artifact_id |= name.as_ref() == b"artifactId";
                    has_version |= name.as_ref() == b"version";
                }
                depth += 1;
            }
            Ok(Event::Empty(element)) => {
                let name = element.local_name();
                if depth == 0 {
                    if root_seen || name.as_ref() != b"metadata" {
                        return None;
                    }
                    root_seen = true;
                    root_closed = true;
                } else if depth == 1 {
                    has_artifact_id |= name.as_ref() == b"artifactId";
                    has_version |= name.as_ref() == b"version";
                }
            }
            Ok(Event::End(element)) => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    if element.local_name().as_ref() != b"metadata" {
                        return None;
                    }
                    root_closed = true;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    if !root_seen || !root_closed || depth != 0 {
        return None;
    }

    if has_version {
        Some(MavenMetadataLevel::Version)
    } else if has_artifact_id {
        Some(MavenMetadataLevel::Artifact)
    } else {
        Some(MavenMetadataLevel::Group)
    }
}

fn metadata_document_key(checksum_key: &str) -> Option<&str> {
    [".md5", ".sha1", ".sha256", ".sha512"]
        .into_iter()
        .find_map(|suffix| checksum_key.strip_suffix(suffix))
}

fn checksum_suffix(path: &str) -> Option<&'static str> {
    [".md5", ".sha1", ".sha256", ".sha512"]
        .into_iter()
        .find(|suffix| path.ends_with(suffix))
        .map(|suffix| &suffix[1..])
}

/// A stored file of one Maven version, read from its storage key
/// `maven/<group path>/<artifact>/<version>/<file>` (#1291).
///
/// The key is split from its end: the file is the last segment, the version and the artifact
/// the two before it, the group everything else. So `com/example/lib/1.0-SNAPSHOT/2.0/x.jar` is
/// a file of version `2.0` of `com.example.lib:1.0-SNAPSHOT` and never one of version
/// `1.0-SNAPSHOT` of `com.example:lib`. A `maven-metadata.xml` document is no version's file: its
/// path alone does not tell whose document it is (a SNAPSHOT version's, or an artifact's that
/// shares the directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MavenVersionFile<'k> {
    pub(crate) group_path: &'k str,
    pub(crate) artifact_id: &'k str,
    pub(crate) version: &'k str,
    pub(crate) file: &'k str,
}

impl<'k> MavenVersionFile<'k> {
    pub(crate) fn parse(key: &'k str) -> Option<Self> {
        let mut segments = key.strip_prefix("maven/")?.rsplitn(4, '/');
        let file = segments.next()?;
        let version = segments.next()?;
        let artifact_id = segments.next()?;
        let group_path = segments.next()?;
        if [group_path, artifact_id, version, file]
            .iter()
            .any(|segment| segment.is_empty())
            || is_metadata_document(file)
        {
            return None;
        }
        Some(Self {
            group_path,
            artifact_id,
            version,
            file,
        })
    }

    /// Whether this is a file of `artifact_id` in group `group_path`.
    pub(crate) fn of_artifact(&self, group_path: &str, artifact_id: &str) -> bool {
        self.group_path == group_path && self.artifact_id == artifact_id
    }
}

/// A `maven-metadata.xml` document or one of its checksums. An artifact whose id starts with
/// `maven-metadata` (`maven-metadata-tools-1.0.jar`) is an artifact like any other.
fn is_metadata_document(file: &str) -> bool {
    file == "maven-metadata.xml" || file.starts_with("maven-metadata.xml.")
}

/// The artifacts a `maven-metadata.xml` path can belong to. maven-resolver writes metadata at
/// three levels (`Maven2RepositoryLayoutFactory`): an artifact's (`group/artifact/`), a snapshot
/// version's (`group/artifact/1.0-SNAPSHOT/`) and a group's plugin list (`group/`), and the path
/// alone does not tell an artifact's from a group's. So the path reads as the artifact
/// `group:artifact`; as the artifact of a snapshot version, when its last directory is one; and
/// as the group, every artifact of which a `group.name:` namespace covers.
fn metadata_names(group_path: &str, artifact_id: &str) -> Vec<String> {
    let group = group_path.replace('/', ".");
    let mut names = vec![format!("{group}:{artifact_id}")];
    if is_snapshot(artifact_id) {
        if let Some((parent, artifact)) = group_path.rsplit_once('/') {
            names.push(format!("{}:{artifact}", parent.replace('/', ".")));
        }
    }
    if group.is_empty() {
        names.push(format!("{artifact_id}:"));
    } else {
        names.push(format!("{group}.{artifact_id}:"));
    }
    names
}

/// Whether a Maven path points at a MUTABLE resource that must be revalidated when proxied:
/// `maven-metadata.xml` (and its checksums) is rewritten as versions are deployed, and SNAPSHOT
/// version files are republished in place. Release artifacts are immutable.
fn is_mutable_maven_path(path: &str) -> bool {
    if ends_with_ci(path, "maven-metadata.xml")
        || ends_with_ci(path, "maven-metadata.xml.sha1")
        || ends_with_ci(path, "maven-metadata.xml.md5")
        || ends_with_ci(path, "maven-metadata.xml.sha256")
        || ends_with_ci(path, "maven-metadata.xml.sha512")
    {
        return true;
    }
    matches!(classify_path(path), MavenPathKind::VersionFile(c) if is_snapshot(&c.version))
}

/// True when a URL points at Maven Central (one of its canonical hosts): dated by the file's
/// `Last-Modified`, else Central's search API. A private mirror (Nexus/Artifactory) returns
/// false, so its coordinates are never sent to the public search.maven.org (#68/#733).
fn url_is_maven_central(u: &str) -> bool {
    u.contains("repo1.maven.org")
        || u.contains("repo.maven.apache.org")
        || u.contains("search.maven.org")
        || u.contains("central.sonatype")
}

/// True when a URL points at Google's Maven repository, whose `Last-Modified` is the publish
/// date (measured 23.11.2026: within minutes of `lastUpdated` in `maven-metadata.xml`; files
/// older than 2019 carry the day they were moved).
fn url_is_google_maven(u: &str) -> bool {
    u.contains("maven.google.com") || u.contains("dl.google.com/dl/android/maven2")
}

/// True for an upstream NORA reads a per-artifact date from.
fn url_is_dated(u: &str) -> bool {
    url_is_maven_central(u) || url_is_google_maven(u)
}

/// Central's search API: the fallback date source when the file's own `Last-Modified` is
/// not available.
const MAVEN_CENTRAL_SEARCH: &str = "https://search.maven.org";

/// Why a date lookup gave no date: the `outcome` label of `nora_maven_date_lookup_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DateMiss {
    Timeout,
    Transport,
    Status(u16),
    /// The upstream has no such file / GAV: not a failure, the artifact is not there.
    NotFound,
    /// Answered without a date (no `Last-Modified`, no `timestamp`).
    Missing,
    Parse,
    /// The `#dates` breaker of the host is open: not asked.
    BreakerOpen,
}

impl DateMiss {
    fn outcome(self) -> &'static str {
        match self {
            DateMiss::Timeout => "timeout",
            DateMiss::Transport => "transport",
            DateMiss::Status(_) => "status",
            DateMiss::NotFound => "not_found",
            DateMiss::Missing => "missing",
            DateMiss::Parse => "parse",
            DateMiss::BreakerOpen => "breaker_open",
        }
    }

    fn from_send(e: &reqwest::Error) -> Self {
        if e.is_timeout() {
            DateMiss::Timeout
        } else {
            DateMiss::Transport
        }
    }

    fn from_status(status: reqwest::StatusCode) -> Self {
        if status == reqwest::StatusCode::NOT_FOUND {
            DateMiss::NotFound
        } else {
            DateMiss::Status(status.as_u16())
        }
    }
}

/// `Last-Modified` of the file on a dated upstream (a HEAD): its files are immutable, so it is
/// the upload date. Reported to the `<upstream>#dates` breaker, never the download one.
async fn last_modified(
    state: &AppState,
    upstream: &str,
    file_url: &str,
    auth: Option<&str>,
    timeout: Duration,
) -> Result<i64, DateMiss> {
    let mut request = state.http_client.head(file_url).timeout(timeout);
    if let Some(credentials) = auth {
        let value = UpstreamAuth::Basic(credentials)
            .header_value()
            .map_err(|_| DateMiss::Transport)?;
        request = request.header(header::AUTHORIZATION, value);
    }
    let cb = &state.circuit_breaker;
    let key = super::upstream_dates::breaker_key(RegistryType::Maven, upstream);
    let probe = cb.check(&key).map_err(|_| {
        super::upstream_dates::count(RegistryType::Maven, "breaker_open");
        DateMiss::BreakerOpen
    })?;
    let resp = match request.send().await {
        Ok(resp) => resp,
        Err(e) => {
            cb.record_failure(&key, probe);
            return Err(DateMiss::from_send(&e));
        }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        cb.record_failure(&key, probe);
    } else if status.is_success() {
        cb.record_success(&key, probe);
    } else {
        // Answered: alive, but no proof a failure tally is over (as `proxy_fetch`).
        cb.record_alive(&key, probe);
    }
    if !status.is_success() {
        return Err(DateMiss::from_status(status));
    }
    let lm = resp
        .headers()
        .get(header::LAST_MODIFIED)
        .ok_or(DateMiss::Missing)?;
    let lm = lm.to_str().map_err(|_| DateMiss::Parse)?;
    crate::datetime::parse_rfc2822_to_unix(lm).ok_or(DateMiss::Parse)
}

/// Upload timestamp of a GAV from the Central search API, read through
/// [`super::upstream_dates::get`] (capped, on the `<search>#dates` breaker).
async fn central_search_date(
    state: &AppState,
    search_base: &str,
    (group, artifact, version): (&str, &str, &str),
    timeout: Duration,
) -> Result<i64, DateMiss> {
    // A070: each value is a Solr phrase, encoded as one query value: a `"`, `&` or `+` in a
    // coordinate stays inside its own term.
    let term = |v: &str| {
        let phrase = format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""));
        percent_encoding::utf8_percent_encode(&phrase, percent_encoding::NON_ALPHANUMERIC)
            .to_string()
    };
    let url = format!(
        "{}/solrsearch/select?q=g:{}+AND+a:{}+AND+v:{}&core=gav&rows=1&wt=json",
        search_base,
        term(group),
        term(artifact),
        term(version)
    );
    let body = super::upstream_dates::get(state, RegistryType::Maven, search_base, &url, timeout)
        .await
        .map_err(|e| match e {
            super::ProxyError::NotFound => DateMiss::NotFound,
            super::ProxyError::Timeout(_) => DateMiss::Timeout,
            super::ProxyError::Throttled(_) => DateMiss::Status(429),
            super::ProxyError::Upstream(status) | super::ProxyError::Denied(status, _) => {
                DateMiss::Status(status)
            }
            super::ProxyError::CircuitOpen(_) => DateMiss::BreakerOpen,
            // Over the cap: an answer no GAV search gives.
            super::ProxyError::Spool(_) => DateMiss::Parse,
            _ => DateMiss::Transport,
        })?;
    let json: serde_json::Value = serde_json::from_slice(&body).map_err(|_| DateMiss::Parse)?;
    let docs = json["response"]["docs"].as_array().ok_or(DateMiss::Parse)?;
    let doc = docs.first().ok_or(DateMiss::NotFound)?;
    let ts_ms = doc["timestamp"].as_i64().ok_or(DateMiss::Missing)?;
    Ok(ts_ms / 1000)
}

fn record_date_lookup(source: &str, result: Result<i64, DateMiss>, path: &str) {
    let outcome = result.map_or_else(DateMiss::outcome, |_| "ok");
    crate::metrics::MAVEN_DATE_LOOKUP_TOTAL
        .with_label_values(&[source, outcome])
        .inc();
    match result {
        Ok(_) => {}
        // Not on this upstream (a maven.google.com artifact on Central): expected.
        Err(DateMiss::NotFound) => {
            tracing::debug!(source, path, "the Maven upstream has no such artifact")
        }
        Err(miss) => tracing::warn!(
            source,
            path,
            reason = outcome,
            status = ?match miss { DateMiss::Status(code) => Some(code), _ => None },
            "Maven date lookup failed; the quarantine falls back to first_seen"
        ),
    }
}

/// Upload date of a Maven Central file: its `Last-Modified`, else the search API's GAV
/// `timestamp`, both within one `budget` (a slow or throttled lookup must not hold the
/// download). A miss leaves the quarantine on NORA's first-seen clock; every failure is
/// logged at WARN with its reason and counted in `nora_maven_date_lookup_total`. Only the
/// HEAD's 404 is [`DateMiss::NotFound`] (not on Central): an empty search after a failed
/// HEAD proves no absence and is [`DateMiss::Missing`].
#[allow(clippy::too_many_arguments)]
async fn maven_central_publish_date(
    state: &AppState,
    central: &str,
    file_url: &str,
    auth: Option<&str>,
    search_base: &str,
    gav: (&str, &str, &str),
    budget: Duration,
) -> Result<i64, DateMiss> {
    let started = std::time::Instant::now();
    let head = last_modified(state, central, file_url, auth, budget).await;
    record_date_lookup("last_modified", head, file_url);
    match head {
        // Not on Central / out of budget: the search cannot answer either.
        Ok(_) | Err(DateMiss::NotFound | DateMiss::Timeout) => return head,
        // Central is throttling or down: the search is Central's too, asked no further.
        Err(DateMiss::Status(429 | 503) | DateMiss::BreakerOpen) => return head,
        Err(_) => {}
    }
    let remaining = budget.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        record_date_lookup("search", Err(DateMiss::Timeout), file_url);
        return Err(DateMiss::Timeout);
    }
    let search = tokio::time::timeout(
        remaining,
        central_search_date(state, search_base, gav, remaining),
    )
    .await
    .unwrap_or(Err(DateMiss::Timeout))
    .map_err(|miss| match miss {
        DateMiss::NotFound => DateMiss::Missing,
        miss => miss,
    });
    record_date_lookup("search", search, file_url);
    search
}

/// What the dated upstreams say about a file.
#[derive(Default)]
struct PublishDate {
    at: Option<i64>,
    /// The proxy that gave `at`: the date names the bytes of that upstream only.
    by: Option<String>,
    /// Proxies whose kept "not found" was reused without asking, so the file may be newer
    /// than the answer (R01).
    unasked: Vec<String>,
}

/// Publish date of `path` on the first dated proxy that has the file, in configured order:
/// Maven Central ([`maven_central_publish_date`]), maven.google.com (`Last-Modified`). Only a
/// "not found" passes to the next one: a proxy whose lookup failed may still be the one that
/// serves (or served the cached copy of) the file. Empty with neither configured, so a private mirror's coordinates never reach a public host
/// (#68/#733). All lookups share `maven.date_lookup_timeout`.
async fn publish_date(
    state: &AppState,
    path: &str,
    maven_name: &str,
    version: &str,
) -> PublishDate {
    let mut answer = PublishDate::default();
    let Some((group, artifact)) = maven_name.split_once(':') else {
        return answer;
    };
    let started = std::time::Instant::now();
    let budget = Duration::from_secs(state.config.maven.date_lookup_timeout);
    let dated = |p: &&crate::config::MavenProxyEntry| url_is_dated(p.url());
    for proxy in state.config.maven.proxies.iter().filter(dated) {
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            break;
        }
        let (found, unasked) =
            proxy_publish_date(state, proxy, path, (group, artifact, version), remaining).await;
        if unasked {
            answer.unasked.push(proxy.url().to_owned());
        }
        match found {
            Err(DateMiss::NotFound) => {}
            Ok(at) => {
                answer.at = Some(at);
                answer.by = Some(proxy.url().to_owned());
                break;
            }
            Err(_) => break,
        }
    }
    answer
}

/// The date of `path` on one dated proxy, one lookup per file for `maven.metadata_ttl`, a miss
/// for a minute (`upstream_dates`). [`DateMiss::NotFound`] = not on this proxy; any other miss
/// is [`DateMiss::Missing`]. The flag: a kept "not found" was reused without asking.
async fn proxy_publish_date(
    state: &AppState,
    proxy: &crate::config::MavenProxyEntry,
    path: &str,
    (group, artifact, version): (&str, &str, &str),
    budget: Duration,
) -> (Result<i64, DateMiss>, bool) {
    let base = proxy.url().trim_end_matches('/').to_owned();
    let central = url_is_maven_central(&base);
    let file_url = format!("{base}/{path}");
    let auth = proxy.auth().map(str::to_owned);
    let (group, artifact, version) = (group.to_owned(), artifact.to_owned(), version.to_owned());
    let ttl = Duration::from_secs(state.config.maven.metadata_ttl.max(0) as u64);
    let fetching = state.clone();
    let key = file_url.clone();
    let wanted = version.clone();
    let answer = super::upstream_dates::dates(
        state,
        RegistryType::Maven,
        &key,
        ttl,
        &[&wanted],
        move || async move {
            let at = if central {
                maven_central_publish_date(
                    &fetching,
                    &base,
                    &file_url,
                    auth.as_deref(),
                    MAVEN_CENTRAL_SEARCH,
                    (&group, &artifact, &version),
                    budget,
                )
                .await
            } else {
                let at = last_modified(&fetching, &base, &file_url, auth.as_deref(), budget).await;
                record_date_lookup("google", at, &file_url);
                at
            };
            match at {
                Ok(at) => Some(std::collections::HashMap::from([(version, at)])),
                // Not on this upstream: an answer without the version.
                Err(DateMiss::NotFound) => Some(Default::default()),
                Err(_) => None,
            }
        },
    )
    .await;
    let date = match answer.dates {
        Some(dates) => dates.get(&wanted).copied().ok_or(DateMiss::NotFound),
        None => Err(DateMiss::Missing),
    };
    (date, answer.unasked)
}

/// A held digest is dated again at most once per this many seconds.
const REDATE_RETRY_SECS: i64 = 3600;

/// When each held digest was last dated again (unix seconds).
// ponytail: process-local; a restart retries every held digest once, which is the point.
static REDATE_TRIED: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, i64>>,
> = std::sync::LazyLock::new(Default::default);

/// A cached artifact the quarantine holds, or has no entry for, is dated before it is served:
/// a cache hit asks no upstream, so a lookup that failed on the miss (a throttled search, the
/// 30 s misses of 11.11.2026) would hold a years-old artifact for the whole TTL. No entry is
/// the common case after a restart: an artifact dated past the prune line on its miss is not
/// persisted (`DigestStore::record`), so the next hit would start its clock at now (216
/// first hits held on 11.11.2026 after the .16 rollout). `lookup` runs once per digest per
/// [`REDATE_RETRY_SECS`]; its date only moves the clock back (`backdate`, persisted), never
/// forward, and no date keeps first_seen.
async fn redate_held<F, Fut>(
    store: &crate::digest_quarantine::DigestStore,
    digest: &str,
    quarantine_secs: i64,
    lookup: F,
) where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<i64>>,
{
    let was = store.check("maven", digest, quarantine_secs);
    if was == crate::digest_quarantine::QuarantineStatus::Mature {
        return;
    }
    let now = crate::cache_ttl::now_unix() as i64;
    {
        let mut tried = REDATE_TRIED.lock();
        if tried
            .get(digest)
            .is_some_and(|at| now - at < REDATE_RETRY_SECS)
        {
            return;
        }
        tried.retain(|_, at| now - *at < REDATE_RETRY_SECS);
        // While the ledger loads, its merge prunes an entry dated past the prune line, so
        // the next hit must be free to date it again.
        if store.loaded() {
            tried.insert(digest.to_string(), now);
        }
    }
    let Some(at) = lookup().await else {
        return;
    };
    // Creates a missing entry at the date; an existing one keeps its own until backdated.
    store.record("maven", digest, "cache", Some(at));
    if let Some(entry) = store.backdate("maven", digest, at, true) {
        if entry.first_seen == at {
            tracing::info!(
                digest,
                first_seen = at,
                ?was,
                "Quarantine: held Maven artifact dated by its upstream"
            );
        }
    }
}

// ============================================================================
// Download
// ============================================================================

async fn download(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(path): Path<String>,
) -> Response {
    let key = storage_key(&path);
    // A path with an empty segment names another artifact's file and must not reach
    // curation, storage or an upstream (which may normalise it to that artifact). Nor may one
    // with a byte the upstream URL drops or cuts at (`%09`, `%3F`): see `is_maven_path`.
    if !is_maven_path(&path) || crate::validation::validate_storage_key(&key).is_err() {
        tracing::debug!(path = %path.escape_debug(), "Maven: invalid path");
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }

    let artifact_name = path
        .split('/')
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("/");

    // Classify path for curation (used in both pre-download and integrity checks)
    let curation_coords = if let MavenPathKind::VersionFile(coords) = classify_path(&path) {
        let maven_name = format!(
            "{}:{}",
            coords.group_path.replace('/', "."),
            coords.artifact_id
        );
        Some((maven_name, coords.version))
    } else {
        None
    };

    // #733 serve-local: an internal-namespace artifact is operator-owned — skip curation and
    // serve any local copy (fresh below, or stale before the proxy loop); the upstream branch is
    // blocked separately (never proxy an internal name).
    let internal = curation_coords
        .as_ref()
        .map(|(n, _)| {
            crate::curation::is_internal_namespace(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                n,
            )
        })
        .unwrap_or(false);

    // Release date for the digest-quarantine first-seen clock (#748/#750), hoisted
    // to function scope so the serve gate below can use it. For a Maven Central or
    // maven.google.com upstream it is the file's `Last-Modified` there (Central: else its
    // search API), within `maven.date_lookup_timeout` (gated to those proxies to avoid
    // leaking coordinates); other proxies have no date (None → NORA's own clock).
    // Hosted-only uses mtime.
    // The search used to run on `proxy_timeout` and fail silently: a throttled search
    // added 30 s to every cold miss and held years-old artifacts by first_seen.
    //
    // #754: the upstream query only happens on a cache MISS. On a cache hit the digest
    // is already recorded (quarantine `record` is idempotent → the date is ignored),
    // so a cheap local stat skips the upstream round-trip — a cache hit never pays it.
    let cached_meta = state.storage.stat(&key).await;
    let already_cached = cached_meta.is_some();
    let mut dates_asked = false;
    let mut dated = PublishDate::default();
    let publish_date: Option<i64> =
        if let Some((ref maven_name, ref maven_version)) = curation_coords {
            if state.config.maven.proxies.is_empty() {
                crate::curation::extract_mtime_as_publish_date(&state.storage, &key).await
            } else if !already_cached && !internal && state.config.server.trust_upstream_dates {
                // #68/#733: never send an internal-namespace GAV to a public upstream — that
                // would leak operator-internal coordinates.
                dates_asked = true;
                dated = self::publish_date(&state, &path, maven_name, maven_version).await;
                dated.at
            } else {
                None
            }
        } else {
            None
        };

    // Curation check — only for versioned artifact files, not metadata
    if let Some((ref maven_name, ref maven_version)) = curation_coords {
        if !internal {
            if let Some(response) = crate::curation::check_download(
                &state.curation().curation_engine,
                state.bypass_token().as_deref(),
                &headers,
                crate::curation::RegistryType::Maven,
                maven_name,
                crate::curation::RequestVersion::Known(maven_version.to_string()),
                publish_date,
            ) {
                return response;
            }
        }
    }

    // Resolved here, not at the serve site, so the range branch below can see it.
    let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
        state.config.curation.maven.quarantine.as_ref().or(state
            .config
            .curation
            .quarantine
            .as_ref()),
        state
            .config
            .curation
            .maven
            .quarantine_ttl
            .as_deref()
            .or(state.config.curation.quarantine_ttl.as_deref()),
    );

    // Resumable download (#657): serve the requested bytes from the backend and skip
    // the full read below. Release artifacts only — maven-metadata.xml and SNAPSHOT
    // paths are mutable and need the freshness check. A partial read cannot be hashed,
    // so neither the quarantine gate nor the curation integrity check can run on it:
    // the range serve stands down while quarantine holds artifacts or an integrity rule
    // applies to the artifact.
    let integrity_applies = curation_coords
        .as_ref()
        .is_some_and(|(maven_name, maven_version)| {
            crate::curation::integrity_applies(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                maven_name,
                Some(maven_version),
            )
        });
    if !is_mutable_maven_path(&path)
        && matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off)
        && !integrity_applies
    {
        if let Some(meta) = cached_meta.as_ref() {
            if let Some(response) = crate::registry::range::range_response(
                &state.storage,
                &[&key],
                &headers,
                meta.size,
                maven_content_type(&path),
                &[(
                    header::CACHE_CONTROL,
                    "public, max-age=31536000, immutable".to_string(),
                )],
            )
            .await
            {
                if response.status() == StatusCode::PARTIAL_CONTENT {
                    state.metrics.record_download("maven");
                    state.metrics.record_cache_hit("maven");
                }
                return response;
            }
        }
    }

    // An immutable artifact (release .jar/.pom/...) is always fresh when cached: read it
    // integrity-gated with bounded memory — whole and verified up to
    // `server.stream_threshold_mb`, streamed above it with its pin checked as it streams.
    // Read whole, a 125 MB jar pulled by ~75 CI shards at once OOM-killed the pod at its
    // 4Gi limit three times (ContainerOOMKillLoop 03.11.2026).
    if !is_mutable_maven_path(&path) {
        let artifact =
            match crate::registry::read_cached_artifact(&state, "maven", &key, internal).await {
                Ok(artifact) => artifact,
                Err(resp) => return resp,
            };
        if let Some(artifact) = artifact {
            let engine = &state.curation().curation_engine;
            let quarantine_on = !matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off);
            // Hashed only when a gate reads it: a streamed copy carries its verified pin,
            // a buffered one is hashed here.
            let digest = curation_coords
                .as_ref()
                .filter(|_| engine.is_active() || quarantine_on)
                .map(|_| artifact.digest());
            // Curation integrity verification (issue #189)
            if let (Some((maven_name, maven_version)), Some(digest)) = (&curation_coords, &digest) {
                if let Some(response) = crate::curation::verify_integrity_by_hash(
                    engine,
                    crate::curation::RegistryType::Maven,
                    maven_name,
                    Some(maven_version),
                    digest,
                ) {
                    return response;
                }
            }
            state.metrics.record_download("maven");
            state.metrics.record_cache_hit("maven");
            state.activity.push(ActivityEntry::new(
                ActionType::CacheHit,
                artifact_name.clone(),
                crate::registry_type::RegistryType::Maven,
                "CACHE",
            ));
            state
                .audit
                .log(AuditEntry::new("cache_hit", "proxy", "", "maven", ""));
            // Quarantine only real version artifacts (.jar/.pom/.sha1, immutable per version).
            if let Some(digest) = digest.as_deref().filter(|_| quarantine_on) {
                if let Some((maven_name, maven_version)) = curation_coords
                    .as_ref()
                    .filter(|_| !internal && state.config.server.trust_upstream_dates)
                {
                    redate_held(&state.digest_store, digest, q_secs, || async {
                        // Which proxy served the copy is not kept: a date reached through a
                        // reused "not found" may be another proxy's than the bytes'.
                        let dated =
                            self::publish_date(&state, &path, maven_name, maven_version).await;
                        dated.at.filter(|_| dated.unasked.is_empty())
                    })
                    .await;
                }
                // A digest with no record counts from when its copy was cached (R4-C05).
                if let Some(resp) = crate::digest_quarantine::cache_gate_digest(
                    &state.digest_store,
                    &state.storage,
                    &key,
                    "maven",
                    digest,
                    &q_mode,
                    q_secs,
                    publish_date,
                )
                .await
                {
                    return resp;
                }
            }
            let len = artifact.len();
            let body = artifact.into_body(&state, "maven", &key, internal);
            let mut response = with_content_type(&path, body).into_response();
            let h = response.headers_mut();
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            return response;
        }
    }

    // A mutable path (maven-metadata.xml, SNAPSHOT files; small) is read whole: kept for the
    // freshness check and the stale-on-error fallback. An immutable one was served above.
    let (cached, read_failure) = if is_mutable_maven_path(&path) {
        crate::registry::cached_read(state.storage.get(&key).await)
    } else {
        (None, None)
    };
    // A stored copy whose bytes fail their pin is not a cache miss: it is answered fail-closed, no
    // upstream is asked and the copy is not replaced by upstream bytes (GHSA-x5jx-6r5j-hjj9). The
    // immutable read above fails closed the same way (no Maven copy carries proxy provenance).
    if let Some(e @ crate::storage::StorageError::IntegrityViolation) = &read_failure {
        return crate::registry::local_copy_unreadable("maven", &key, e);
    }

    // maven-metadata.xml and SNAPSHOT artifacts are MUTABLE (rewritten as versions deploy); a
    // proxied mutable path must be revalidated against upstream unless within a positive
    // metadata_ttl window — otherwise newly deployed versions / SNAPSHOT updates never appear.
    // Release artifacts are immutable and served from cache; a hosted artifact is authoritative.
    let cache_fresh = match &cached {
        None => false,
        Some(_) if !is_mutable_maven_path(&path) => true,
        Some(_) => {
            let modified = cached_meta.as_ref().map(|m| m.modified);
            crate::cache_ttl::mutable_ref_fresh(
                !state.config.maven.proxies.is_empty(),
                state.config.maven.metadata_ttl,
                modified,
            )
        }
    };

    if let Some(ref data) = cached {
        if cache_fresh {
            // Curation integrity verification (issue #189)
            if let Some((ref maven_name, ref maven_version)) = curation_coords {
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::Maven,
                    maven_name,
                    Some(maven_version),
                    data,
                ) {
                    return response;
                }
            }

            state.metrics.record_download("maven");
            state.metrics.record_cache_hit("maven");
            state.activity.push(ActivityEntry::new(
                ActionType::CacheHit,
                artifact_name.clone(),
                crate::registry_type::RegistryType::Maven,
                "CACHE",
            ));
            state
                .audit
                .log(AuditEntry::new("cache_hit", "proxy", "", "maven", ""));
            // Quarantine only real version artifacts (.jar/.pom/.sha1, immutable
            // per version). maven-metadata.xml is mutable (curation_coords=None) —
            // never quarantine it or its digest would change forever.
            if curation_coords.is_some() {
                // A digest with no record counts from when its copy was cached (R4-C05).
                if let Some(resp) = crate::digest_quarantine::cache_gate_dated(
                    &state.digest_store,
                    &state.storage,
                    &key,
                    "maven",
                    data,
                    &q_mode,
                    q_secs,
                    publish_date,
                )
                .await
                {
                    return resp;
                }
            }
            let mut response = with_content_type(&path, data.clone()).into_response();
            if !is_mutable_maven_path(&path) {
                response
                    .headers_mut()
                    .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            }
            return response;
        }
    }

    // #68 namespace isolation: the maven-metadata.xml (ArtifactMeta) path is not
    // covered by the VersionFile check_download above. An internal group:artifact's
    // metadata must never be fetched upstream (dependency confusion): serve any local
    // copy (deployed/cached metadata; the fresh path already returned above) and block
    // only when nothing is hosted locally — never proxy.
    if let MavenPathKind::ArtifactMeta {
        group_path,
        artifact_id,
        ..
    } = classify_path(&path)
    {
        if let Some(maven_name) =
            metadata_names(&group_path, &artifact_id)
                .into_iter()
                .find(|name| {
                    crate::curation::is_internal_namespace(
                        &state.curation().curation_engine,
                        crate::curation::RegistryType::Maven,
                        name,
                    )
                })
        {
            if let Some(ref data) = cached {
                state.metrics.record_download("maven");
                state.metrics.record_cache_hit("maven");
                return with_content_type(&path, data.clone()).into_response();
            }
            if let Some(e) = &read_failure {
                return crate::registry::local_copy_unreadable("maven", &key, e);
            }
            return crate::curation::check_namespace_isolation(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                &maven_name,
            )
            .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
        }
    }

    // #733: an internal-namespace VersionFile artifact with no fresh copy — serve any stale
    // local copy, else block; never proxy upstream. (The ArtifactMeta path is handled above.)
    if internal {
        if let Some(ref data) = cached {
            state.metrics.record_download("maven");
            state.metrics.record_cache_hit("maven");
            return with_content_type(&path, data.clone()).into_response();
        }
        if let Some(e) = &read_failure {
            return crate::registry::local_copy_unreadable("maven", &key, e);
        }
        if let Some((ref maven_name, _)) = curation_coords {
            return crate::curation::check_namespace_isolation(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                maven_name,
            )
            .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    let metadata_request = match classify_path(&path) {
        MavenPathKind::ArtifactMeta {
            group_path,
            artifact_id,
            ..
        } => Some((
            group_path,
            artifact_id,
            metadata_document_key(&path).unwrap_or(&path).to_string(),
            checksum_suffix(&path),
        )),
        _ => None,
    };

    let mut miss = UpstreamMiss::default();
    for proxy in &state.config.maven.proxies {
        let upstream_path = metadata_request
            .as_ref()
            .map(|(_, _, document_path, _)| document_path.as_str())
            .unwrap_or(&path);
        let url = format!("{}/{}", proxy.url().trim_end_matches('/'), upstream_path);

        let auth = proxy.auth().map(UpstreamAuth::Basic);
        let scope = BreakerScope::upstream(RegistryType::Maven, proxy.url());
        // #1325: an upstream 429 is a rate limit (429 + Retry-After, window kept), not a failure.
        let on_429 = if state.config.maven.upstream_429_retryable {
            On429::RateLimited
        } else {
            On429::NotFound
        };
        // maven-metadata.xml is small and merged in memory; an artifact above
        // `server.stream_threshold_mb` is spooled to disk, as NuGet/npm/PyPI files are:
        // buffered whole, a jar over `proxy_max_buffered_mb` (awssdk bundle, 641 MB) was refused.
        let fetched = if metadata_request.is_some() {
            proxy_fetch_on_429(
                &state.http_client,
                &url,
                Duration::from_secs(state.config.maven.proxy_timeout),
                auth,
                &state.circuit_breaker,
                scope,
                on_429,
            )
            .await
            .map(|data| (ProxyBody::Mem(Bytes::from(data)), CacheDuty::owed()))
        } else {
            proxy_fetch_artifact_on_429(
                &state,
                &state.http_client,
                &key,
                "maven",
                (&url, state.config.maven.proxy_timeout),
                auth,
                scope,
                on_429,
            )
            .await
        };
        match fetched {
            Ok((data, fetched)) => {
                let fetched = fetched.settle();
                let engine = &state.curation().curation_engine;
                let quarantine_on =
                    !matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off);
                // Hashed once, only when a gate reads it (a spooled body already carries it).
                let digest = curation_coords
                    .as_ref()
                    .filter(|_| engine.is_active() || quarantine_on)
                    .map(|_| data.digest());
                // The allowlist's pinned integrity holds on the first download too, before anything is cached:
                // the cache-hit branch checks the same rule.
                if let (Some((maven_name, maven_version)), Some(digest)) =
                    (&curation_coords, &digest)
                {
                    if let Some(response) = crate::curation::verify_integrity_by_hash(
                        engine,
                        crate::curation::RegistryType::Maven,
                        maven_name,
                        Some(maven_version),
                        digest,
                    ) {
                        return response;
                    }
                }
                // A070: a dated upstream served the file but gave it no date (another one's
                // date is not its date): judged by `[curation.maven] unknown_date` before
                // anything is cached. Not before the loop: a coordinate an undated proxy
                // serves has no date either and stays on the quarantine path.
                let undated = dates_asked
                    && url_is_dated(proxy.url())
                    && dated.by.as_deref() != Some(proxy.url());
                let publish_date =
                    publish_date.filter(|_| dated.by.as_deref() == Some(proxy.url()));
                if let Some((maven_name, maven_version)) =
                    curation_coords.as_ref().filter(|_| undated)
                {
                    // R01: a kept "not found" on an upstream that now serves the file is held,
                    // not logged.
                    let trust = state.config.server.trust_upstream_dates;
                    let judged = if dated.unasked.iter().any(|u| u == proxy.url()) {
                        engine.unasked_release_date(crate::curation::RegistryType::Maven, trust)
                    } else {
                        engine.judged_release_date(
                            crate::curation::RegistryType::Maven,
                            trust,
                            None,
                        )
                    };
                    if let Some(judged) = judged {
                        if let Some(response) = crate::curation::check_download(
                            engine,
                            state.bypass_token().as_deref(),
                            &headers,
                            crate::curation::RegistryType::Maven,
                            maven_name,
                            crate::curation::RequestVersion::Known(maven_version.to_string()),
                            Some(judged),
                        ) {
                            return response;
                        }
                    }
                }
                state.metrics.record_download("maven");
                state.metrics.record_cache_miss("maven");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    artifact_name,
                    crate::registry_type::RegistryType::Maven,
                    "PROXY",
                ));
                state
                    .audit
                    .log(AuditEntry::new("proxy_fetch", "proxy", "", "maven", ""));

                if let (
                    Some((group_path, artifact_id, document_path, requested_checksum)),
                    ProxyBody::Mem(raw),
                ) = (&metadata_request, &data)
                {
                    let metadata = merge_and_cache_proxy_metadata(
                        &state,
                        group_path,
                        artifact_id,
                        document_path,
                        raw,
                    )
                    .await;
                    let response_data = match requested_checksum {
                        Some(suffix) => match checksum_hex(suffix, &metadata) {
                            Some(checksum) => Bytes::from(checksum),
                            None => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        },
                        None => metadata,
                    };
                    return with_content_type(&path, response_data).into_response();
                }

                // Only the caller that fetched caches; coalesced followers share its body.
                if fetched {
                    let (state, key, body) = (state.clone(), key.clone(), data.clone());
                    let immutable = !is_mutable_maven_path(&path);
                    let writes = state.cache_writes.clone();
                    writes.spawn("maven", async move {
                        match body.cache(&state, &key, immutable).await {
                            Ok(true) => state.repo_index.invalidate("maven"),
                            Ok(false) => {}
                            Err(e) => crate::record_cache_write_error("maven", &key, &e),
                        }
                    });
                }

                // Quarantine only real version artifacts; never maven-metadata.xml.
                if let Some(digest) = digest.as_deref().filter(|_| quarantine_on) {
                    if let Some(resp) = crate::digest_quarantine::proxy_gate_digest(
                        &state.digest_store,
                        "maven",
                        digest,
                        &q_mode,
                        q_secs,
                        &url,
                        publish_date,
                    )
                    .await
                    {
                        return resp;
                    }
                }
                let len = data.len();
                return match data.into_body(&key).await {
                    Ok(body) => {
                        let mut response = with_content_type(&path, body).into_response();
                        response
                            .headers_mut()
                            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
                        response
                    }
                    Err(e) => {
                        tracing::warn!(key = %key, error = %e, "maven: spooled artifact unreadable");
                        StatusCode::INTERNAL_SERVER_ERROR.into_response()
                    }
                };
            }
            // An open breaker skips this upstream for the next, as a failure does (#1198).
            Err(e) => miss.record_from(proxy.url(), &e),
        }
    }

    // All proxies failed — serve the stale cached artifact if we have one (graceful).
    if let Some(ref data) = cached {
        tracing::warn!(registry = "maven", path = %path, "Maven upstream failed, serving stale cached artifact");
        // Quarantine still applies to a version artifact served from a stale cache:
        // a held SNAPSHOT must not be released just because the upstream went down
        // (mutable SNAPSHOT artifacts reach this path; immutable releases serve from
        // the fresh-cache branch above, which is already gated).
        // The allowlist's pinned integrity holds on a stale copy too: the verified read above did
        // not serve it.
        if let Some((ref maven_name, ref maven_version)) = curation_coords {
            if let Some(response) = crate::curation::verify_integrity(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Maven,
                maven_name,
                Some(maven_version),
                data,
            ) {
                return response;
            }
        }
        if curation_coords.is_some() {
            let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                state.config.curation.maven.quarantine.as_ref().or(state
                    .config
                    .curation
                    .quarantine
                    .as_ref()),
                state
                    .config
                    .curation
                    .maven
                    .quarantine_ttl
                    .as_deref()
                    .or(state.config.curation.quarantine_ttl.as_deref()),
            );
            // A digest with no record counts from when its copy was cached (R4-C05).
            if let Some(resp) = crate::digest_quarantine::cache_gate_dated(
                &state.digest_store,
                &state.storage,
                &key,
                "maven",
                data,
                &q_mode,
                q_secs,
                publish_date,
            )
            .await
            {
                return resp;
            }
        }
        let mut response = with_content_type(&path, data.clone()).into_response();
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-nora-stale"),
            axum::http::header::HeaderValue::from_static("true"),
        );
        return response;
    }

    miss.response("maven", &path)
}

// ============================================================================
// Upload
// ============================================================================

async fn upload(
    State(state): State<AppState>,
    Path(path): Path<String>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<crate::auth::AuthenticatedUser>>,
    body: axum::body::Body,
) -> Response {
    if !path.is_ascii()
        || path.contains("..")
        || path.contains('\0')
        || path.starts_with('/')
        || !is_maven_path(&path)
    {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }
    // An empty segment (`com//x`, `x.jar/`) would name another artifact's file: refuse it
    // with the other invalid paths, before the scope check and the write.
    if crate::validation::validate_storage_key(&storage_key(&path)).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
    }

    // Enforce OIDC namespace_scope on the artifact coordinate (group/artifactId).
    // An unrecognized (Opaque) path yields an empty coordinate → fail-closed (#583).
    let kind = classify_path(&path);
    let coordinate = match &kind {
        MavenPathKind::VersionFile(c) => Some((c.group_path.as_str(), c.artifact_id.as_str())),
        MavenPathKind::ArtifactMeta {
            group_path,
            artifact_id,
            ..
        } => Some((group_path.as_str(), artifact_id.as_str())),
        MavenPathKind::Opaque => None,
    };
    let maven_namespace = coordinate
        .map(|(group, artifact)| format!("{group}/{artifact}"))
        .unwrap_or_default();
    if enforce_namespace_scope(&authority, RegistryType::Maven, &maven_namespace).is_err() {
        return StatusCode::FORBIDDEN.into_response();
    }
    // A path hosted only as a SNAPSHOT version's own metadata (review R38) is admitted once
    // its document says it is that.
    let mut snapshot_owner = None;
    if !upload_allowed(&state, &kind) {
        snapshot_owner = hosted_snapshot_owner(&state, &kind);
        if snapshot_owner.is_none() {
            if let Some(refused) = unhosted_upload(&state, &path) {
                return refused;
            }
        }
    }
    // The body is read only for a caller the coordinate in the URL lets in (A072).
    let body = match super::PublishBody::read(&state, "maven", body).await {
        Ok(body) => body.0,
        Err(response) => return response,
    };

    let key = storage_key(&path);
    if let Some((group, artifact, version)) = &snapshot_owner {
        let document = match metadata_document_key(&key) {
            Some(metadata_key) => state.storage.get(metadata_key).await.ok(),
            None => Some(body.clone()),
        };
        let of_owner =
            document.is_some_and(|doc| is_version_metadata_of(&doc, group, artifact, version));
        if !of_owner {
            if let Some(refused) = unhosted_upload(&state, &path) {
                return refused;
            }
        }
    }

    let artifact_name = path
        .split('/')
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("/");

    match kind {
        MavenPathKind::VersionFile(coords) if is_checksum_file(&coords.filename) => {
            // Client uploading a checksum: the stored value is always the server's own, the
            // client's is only compared with it (A017).
            // The lock of the artifact's upload: the comparison and the rollback below
            // see one upload, never half of a concurrent one, and the checksum never lands
            // between the deletions of a version retention is removing (#1298).
            let lock = state.publish_lock(&artifact_metadata_lock_key(
                &coords.group_path,
                &coords.artifact_id,
            ));
            let _guard = lock.lock().await;
            // `deployed`: the checksum was stored with the artifact's upload, so a mismatch is
            // that upload's to roll back; one computed now is for a file no deploy vouched for.
            let (computed, deployed) = match state.storage.get(&key).await {
                Ok(stored) => (stored, true),
                Err(StorageError::NotFound) => match computed_checksum(&state, &key).await {
                    Ok(computed) => (computed, false),
                    Err(response) => return response,
                },
                Err(e) => {
                    tracing::error!(error = %e, key = %key, "Failed to read Maven checksum");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };
            if state.config.maven.checksum_verify {
                // A checksum file is the digest, in either case, optionally followed by
                // the file name (`<hex>  foo.jar`).
                let digest = |raw: &[u8]| {
                    String::from_utf8_lossy(raw)
                        .split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                };
                let (computed_str, client_str) = (digest(&computed), digest(&body));
                if computed_str != client_str {
                    tracing::warn!(
                        path = %path,
                        expected = %computed_str,
                        received = %client_str,
                        "SECURITY: Maven checksum mismatch on upload"
                    );
                    if deployed && roll_back_unvouched_artifact(&state, &key).await {
                        update_artifact_metadata(&state, &coords.group_path, &coords.artifact_id)
                            .await;
                        state.repo_index.invalidate("maven");
                        return (
                            StatusCode::BAD_REQUEST,
                            "Checksum mismatch: the artifact was removed, deploy it again",
                        )
                            .into_response();
                    }
                    return (StatusCode::BAD_REQUEST, "Checksum mismatch").into_response();
                }
            }
            // The same digest (or no verification): the stored checksum already says it.
            StatusCode::CREATED.into_response()
        }

        MavenPathKind::VersionFile(coords) => {
            // Primary artifact upload (jar, pom, war, etc.)
            let snap = is_snapshot(&coords.version);

            // Lock on metadata key to serialize all uploads for the same artifact.
            // This prevents TOCTOU races on both immutability checks and
            // maven-metadata.xml generation (read-list-generate-write cycle).
            let metadata_lock_key =
                artifact_metadata_lock_key(&coords.group_path, &coords.artifact_id);
            let lock = state.publish_lock(&metadata_lock_key);
            let _guard = lock.lock().await;
            // And the file's own lock, which a proxy fill of the same file takes around its
            // stat and write (`ProxyBody::cache`): a deploy and a spooled fill never interleave
            // (A035). Always metadata, then file; a fill takes only the file lock.
            let file_lock = state.publish_lock(&key);
            let _file_guard = file_lock.lock().await;

            // An immutable release is created only if absent in the store itself: the locks
            // above are this process's, and a deploy through another process (the other pod
            // of a rolling update) must meet the 409 too (audit A033).
            let stored = if !snap && state.config.maven.immutable_releases {
                state.storage.put_if_absent(&key, body.clone()).await
            } else {
                state.storage.put(&key, &body).await.map(|()| true)
            };
            match stored {
                Ok(true) => {}
                Ok(false) => {
                    return (
                        StatusCode::CONFLICT,
                        format!(
                            "Version {}:{} is immutable (already deployed)",
                            coords.artifact_id, coords.version
                        ),
                    )
                        .into_response();
                }
                Err(e) => {
                    tracing::error!(error = %e, key = %key, "Failed to store Maven artifact");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            }

            compute_and_store_checksums(&state.storage, &key, &body).await;

            update_artifact_metadata(&state, &coords.group_path, &coords.artifact_id).await;

            state.metrics.record_upload("maven");
            state.audit.log(AuditEntry::new(
                "push",
                crate::auth::audit_actor(&user),
                &artifact_name,
                "maven",
                "",
            ));
            state.activity.push(ActivityEntry::new(
                ActionType::Push,
                artifact_name,
                crate::registry_type::RegistryType::Maven,
                "LOCAL",
            ));
            state.repo_index.invalidate("maven");

            StatusCode::CREATED.into_response()
        }

        MavenPathKind::ArtifactMeta {
            filename,
            group_path,
            artifact_id,
        } => {
            // A version-level document (`g/a/1.0-SNAPSHOT/maven-metadata.xml`) is deployed under
            // the lock of its artifact's document: retention reconciles it under that same lock
            // (#1281), so a deploy and the removal of a retired version's document never interleave.
            let owner_lock =
                version_document_owner(&group_path, &artifact_id).map(|(group, artifact)| {
                    state.publish_lock(&artifact_metadata_lock_key(group, artifact))
                });
            let _owner_guard = match &owner_lock {
                Some(lock) => Some(lock.lock().await),
                None => None,
            };
            let server_managed = if filename == "maven-metadata.xml" {
                classify_metadata_level(&body) == Some(MavenMetadataLevel::Artifact)
            } else if let Some(metadata_key) = metadata_document_key(&key) {
                match state.storage.get(metadata_key).await {
                    Ok(metadata) => {
                        classify_metadata_level(&metadata) == Some(MavenMetadataLevel::Artifact)
                    }
                    Err(StorageError::NotFound) => false,
                    Err(e) => {
                        tracing::error!(
                            error = %e,
                            key = %metadata_key,
                            "Failed to read Maven metadata for checksum classification"
                        );
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                }
            } else {
                false
            };

            if server_managed {
                state.metrics.record_upload("maven");
                return StatusCode::CREATED.into_response();
            }

            match state.storage.put(&key, &body).await {
                Ok(()) => {
                    state.metrics.record_upload("maven");
                    state.repo_index.invalidate("maven");
                    StatusCode::CREATED.into_response()
                }
                Err(e) => {
                    tracing::error!(error = %e, key = %key, "Failed to store Maven metadata");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }

        MavenPathKind::Opaque => match state.storage.put(&key, &body).await {
            Ok(()) => {
                state.metrics.record_upload("maven");
                state.audit.log(AuditEntry::new(
                    "push",
                    crate::auth::audit_actor(&user),
                    &artifact_name,
                    "maven",
                    "",
                ));
                state.activity.push(ActivityEntry::new(
                    ActionType::Push,
                    artifact_name,
                    crate::registry_type::RegistryType::Maven,
                    "LOCAL",
                ));
                state.repo_index.invalidate("maven");
                StatusCode::CREATED.into_response()
            }
            Err(e) => {
                tracing::error!(error = %e, key = %key, "Failed to store Maven artifact");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        },
    }
}

// ============================================================================
// Checksum helpers
// ============================================================================

/// Whether an upload may write the coordinate `kind` names (A017). On a hosted-only registry
/// (no proxies) every coordinate is hosted. With proxies, only one under
/// `curation.internal_namespaces` or `maven.hosted_groups` is: elsewhere a Write credential would
/// seat its own file under a coordinate the upstreams serve, before NORA has cached it.
fn upload_allowed(state: &AppState, kind: &MavenPathKind) -> bool {
    let maven = &state.config.maven;
    if maven.proxies.is_empty() {
        return true;
    }
    let names = match kind {
        MavenPathKind::VersionFile(c) => vec![maven_name(&c.group_path, &c.artifact_id)],
        // A `maven-metadata.xml` may be a group's (plugin list), whose last segment is no
        // artifact: the dotted group is a name of it too.
        MavenPathKind::ArtifactMeta {
            group_path,
            artifact_id,
            ..
        } => {
            vec![
                maven_name(group_path, artifact_id),
                format!("{}.{artifact_id}", group_path.replace('/', ".")),
            ]
        }
        MavenPathKind::Opaque => return false,
    };
    hosted(state, &names)
}

/// Whether one of `names` is under `curation.internal_namespaces` or `maven.hosted_groups`.
fn hosted(state: &AppState, names: &[String]) -> bool {
    let maven = &state.config.maven;
    let engine = &state.curation().curation_engine;
    names.iter().any(|name| {
        crate::curation::is_internal_namespace(engine, crate::curation::RegistryType::Maven, name)
            || maven
                .hosted_groups
                .iter()
                .any(|pattern| crate::curation::glob_match(pattern, name))
    })
}

/// Counts and logs an upload outside `curation.internal_namespaces` and `maven.hosted_groups`
/// (A017); under `enforce`, the 403 that refuses it.
fn unhosted_upload(state: &AppState, path: &str) -> Option<Response> {
    let enforce = state.config.maven.hosted_groups_enforcement
        == crate::config::HostedGroupsEnforcement::Enforce;
    crate::metrics::MAVEN_UNHOSTED_UPLOADS_TOTAL
        .with_label_values(&[if enforce { "refused" } else { "warned" }])
        .inc();
    tracing::warn!(
        path = %path,
        enforce,
        "[SECURITY] Maven upload outside curation.internal_namespaces and maven.hosted_groups"
    );
    enforce.then(|| (StatusCode::FORBIDDEN, "group not hosted here").into_response())
}

/// For `g/a/1.0-SNAPSHOT/maven-metadata.xml` (and its checksums) whose artifact `g:a` is
/// hosted: `(g, a, 1.0-SNAPSHOT)`, dotted group. The path alone cannot tell it from the
/// artifact metadata of an artifact ID ending in `-SNAPSHOT`, so the upload is admitted only
/// once the metadata document names that version ([`is_version_metadata_of`]).
fn hosted_snapshot_owner(
    state: &AppState,
    kind: &MavenPathKind,
) -> Option<(String, String, String)> {
    let MavenPathKind::ArtifactMeta {
        group_path,
        artifact_id,
        ..
    } = kind
    else {
        return None;
    };
    let (group, artifact) = group_path.rsplit_once('/')?;
    (is_snapshot(artifact_id) && hosted(state, &[maven_name(group, artifact)])).then(|| {
        (
            group.replace('/', "."),
            artifact.to_string(),
            artifact_id.clone(),
        )
    })
}

/// Whether `data` is the version-level `maven-metadata.xml` of `group:artifact:version`.
fn is_version_metadata_of(data: &[u8], group: &str, artifact: &str, version: &str) -> bool {
    const FIELDS: [&str; 3] = ["groupId", "artifactId", "version"];
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let (mut depth, mut field) = (0, None);
    let mut found: [Option<String>; 3] = Default::default();
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                depth += 1;
                field = (depth == 2)
                    .then(|| {
                        FIELDS
                            .iter()
                            .position(|f| element.local_name().as_ref() == f.as_bytes())
                    })
                    .flatten();
            }
            Ok(Event::Text(text)) => {
                if let (Some(i), Ok(text)) = (field, text.decode()) {
                    found[i] = Some(text.into_owned());
                }
            }
            Ok(Event::End(_)) => {
                depth -= 1;
                field = None;
            }
            Ok(Event::Eof) => break,
            Err(_) => return false,
            _ => {}
        }
    }
    classify_metadata_level(data) == Some(MavenMetadataLevel::Version)
        && found
            .iter()
            .map(Option::as_deref)
            .eq([Some(group), Some(artifact), Some(version)])
}

/// `group:artifact`, the name curation and `hosted_groups` match.
fn maven_name(group_path: &str, artifact_id: &str) -> String {
    format!("{}:{artifact_id}", group_path.replace('/', "."))
}

/// The checksum at `checksum_key` computed from the stored artifact, stored on the way: a
/// checksum file is never the client's value (A017). 404 when the artifact is not stored.
async fn computed_checksum(state: &AppState, checksum_key: &str) -> Result<Bytes, Response> {
    let suffix = checksum_key
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let artifact_key = &checksum_key[..checksum_key.len() - suffix.len() - 1];
    let artifact = match state.storage.get(artifact_key).await {
        Ok(artifact) => artifact,
        Err(StorageError::NotFound) => {
            return Err((StatusCode::NOT_FOUND, "Artifact not deployed").into_response())
        }
        Err(e) => {
            tracing::error!(error = %e, key = %artifact_key, "Failed to read Maven artifact");
            return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    };
    let Some(hash) = checksum_hex(&suffix, &artifact) else {
        return Err((StatusCode::BAD_REQUEST, "Unknown checksum").into_response());
    };
    if let Err(e) = state.storage.put(checksum_key, hash.as_bytes()).await {
        tracing::error!(error = %e, key = %checksum_key, "Failed to store Maven checksum");
        return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    Ok(Bytes::from(hash))
}

fn checksum_hex(suffix: &str, data: &[u8]) -> Option<String> {
    match suffix {
        "md5" => Some(hex::encode(md5::Md5::digest(data))),
        "sha1" => Some(hex::encode(sha1::Sha1::digest(data))),
        "sha256" => Some(hex::encode(sha2::Sha256::digest(data))),
        "sha512" => Some(hex::encode(sha2::Sha512::digest(data))),
        _ => None,
    }
}

/// How long after an artifact is stored a mismatching client checksum still removes it. Maven
/// uploads a file's checksums right after the file; a later mismatch is not that deploy's, and
/// must not let a publisher remove a settled release.
const CHECKSUM_ROLLBACK_WINDOW_SECS: i64 = 600;

/// The client's checksum at `checksum_key` does not match the artifact just stored: the
/// publisher does not vouch for these bytes. Remove the artifact and its computed checksums, so
/// the deploy can be retried instead of meeting `immutable_releases` on a file nobody vouches
/// for. Only within [`CHECKSUM_ROLLBACK_WINDOW_SECS`] of the upload. Returns whether it was
/// removed.
async fn roll_back_unvouched_artifact(state: &AppState, checksum_key: &str) -> bool {
    let Some(artifact_key) = metadata_document_key(checksum_key) else {
        return false;
    };
    let just_stored = state.storage.stat(artifact_key).await.is_some_and(|meta| {
        crate::cache_ttl::is_within_ttl(meta.modified, CHECKSUM_ROLLBACK_WINDOW_SECS)
    });
    if !just_stored {
        return false;
    }
    if let Err(e) = state.storage.delete(artifact_key).await {
        tracing::error!(key = %artifact_key, error = %e, "maven: failed to remove an artifact whose checksum did not match");
        return false;
    }
    for suffix in ["md5", "sha1", "sha256", "sha512"] {
        let _ = state
            .storage
            .delete(&format!("{artifact_key}.{suffix}"))
            .await;
    }
    tracing::warn!(key = %artifact_key, "maven: removed an artifact whose uploaded checksum did not match");
    true
}

async fn compute_and_store_checksums(storage: &crate::storage::Storage, key: &str, data: &[u8]) {
    for suffix in ["md5", "sha1", "sha256", "sha512"] {
        let ck = format!("{}.{}", key, suffix);
        let Some(hash) = checksum_hex(suffix, data) else {
            continue;
        };
        if let Err(e) = storage.put(&ck, hash.as_bytes()).await {
            tracing::warn!(key = %ck, error = %e, "maven: failed to store checksum");
        }
    }
}

// ============================================================================
// Metadata generation
// ============================================================================

#[derive(Default)]
struct ArtifactMetadata {
    latest: Option<String>,
    release: Option<String>,
    last_updated: Option<String>,
    versions: Vec<String>,
}

fn parse_artifact_metadata(data: &[u8]) -> Option<ArtifactMetadata> {
    if classify_metadata_level(data) != Some(MavenMetadataLevel::Artifact) {
        return None;
    }

    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut metadata = ArtifactMetadata::default();
    let mut in_versions = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"versions" => {
                in_versions = true;
            }
            Ok(Event::Start(element))
                if element.local_name().as_ref() == b"version" && in_versions =>
            {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let version = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !version.is_empty() {
                    metadata.versions.push(version);
                }
            }
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"latest" => {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let latest = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !latest.is_empty() {
                    metadata.latest = Some(latest);
                }
            }
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"release" => {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let release = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !release.is_empty() {
                    metadata.release = Some(release);
                }
            }
            Ok(Event::Start(element)) if element.local_name().as_ref() == b"lastUpdated" => {
                let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                let last_updated = quick_xml::escape::unescape(&text).ok()?.into_owned();
                if !last_updated.is_empty() {
                    metadata.last_updated = Some(last_updated);
                }
            }
            Ok(Event::End(element)) if element.local_name().as_ref() == b"versions" => {
                in_versions = false;
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    Some(metadata)
}

async fn stored_artifact_versions(
    state: &AppState,
    group_path: &str,
    artifact_id: &str,
) -> Result<BTreeSet<String>, StorageError> {
    stored_versions(&state.storage, group_path, artifact_id).await
}

/// The versions of an artifact that hold at least one file of their own (see
/// [`MavenVersionFile`]): a key of another artifact nested under a version directory, or a
/// `maven-metadata*` document left there, does not make that version stored (#1291).
async fn stored_versions(
    storage: &crate::storage::Storage,
    group_path: &str,
    artifact_id: &str,
) -> Result<BTreeSet<String>, StorageError> {
    let prefix = format!("maven/{}/{}/", group_path, artifact_id);
    let keys = storage.list(&prefix).await?;
    Ok(keys
        .iter()
        .filter_map(|key| MavenVersionFile::parse(key))
        .filter(|file| file.of_artifact(group_path, artifact_id))
        .map(|file| file.version.to_string())
        .collect())
}

fn merge_artifact_metadata(
    group_id: &str,
    artifact_id: &str,
    base: Option<&[u8]>,
    stored_versions: &BTreeSet<String>,
    last_updated: Option<&str>,
) -> Option<String> {
    let mut metadata = match base {
        Some(data) => parse_artifact_metadata(data)?,
        None => ArtifactMetadata::default(),
    };
    let mut known = BTreeSet::new();
    metadata
        .versions
        .retain(|version| known.insert(version.clone()));
    let mut additional: Vec<String> = stored_versions
        .iter()
        .filter(|version| !known.contains(*version))
        .cloned()
        .collect();
    sort_maven_versions(&mut additional);

    for version in additional {
        if metadata
            .latest
            .as_ref()
            .is_none_or(|latest| compare_maven_versions(latest, &version).is_lt())
        {
            metadata.latest = Some(version.clone());
        }
        if !is_snapshot(&version)
            && metadata
                .release
                .as_ref()
                .is_none_or(|release| compare_maven_versions(release, &version).is_lt())
        {
            metadata.release = Some(version.clone());
        }
        metadata.versions.push(version);
    }

    if metadata.versions.is_empty() {
        return None;
    }
    if metadata.latest.is_none() || metadata.release.is_none() {
        let mut sorted = metadata.versions.clone();
        sort_maven_versions(&mut sorted);
        metadata
            .latest
            .get_or_insert_with(|| sorted.last().cloned().unwrap_or_default());
        if metadata.release.is_none() {
            metadata.release = sorted
                .into_iter()
                .rev()
                .find(|version| !is_snapshot(version));
        }
    }

    Some(generate_metadata_xml_with_versioning(
        group_id,
        artifact_id,
        &metadata.versions,
        metadata.latest.as_deref().unwrap_or(""),
        metadata.release.as_deref().unwrap_or(""),
        last_updated.or(metadata.last_updated.as_deref()),
    ))
}

async fn merge_and_cache_proxy_metadata(
    state: &AppState,
    group_path: &str,
    artifact_id: &str,
    document_path: &str,
    upstream: &[u8],
) -> Bytes {
    let key = storage_key(document_path);

    // Serialize the read -> merge -> write -> checksums cycle with the upload-side
    // regeneration (`update_artifact_metadata`) and any concurrent proxy merge: all of them
    // write the same `maven-metadata.xml` key and its four checksum sidecars. Without a shared
    // lock those five independent `put`s interleave, leaving a stored `.sha1`/`.md5`/… that
    // corresponds to different bytes than the stored `.xml` (checksum-mismatch window). The
    // upload path locks the artifact's `maven-metadata.xml` key; locking the document key here
    // — identical for artifact-level metadata — keeps `publish_lock serializes all writes to the
    // same artifact path` intact on the proxy path too (#886). Held across the writes below.
    //
    // A SNAPSHOT version's document (`g/a/1.0-SNAPSHOT/maven-metadata.xml`) is also written
    // under the lock of its artifact's document, the lock its deploy takes and retention's
    // removal of a retired version's document holds (#1281): the document and its checksums
    // are written whole or removed whole, never a checksum left without its document (#1291).
    // The path may be the artifact-level document of `g.a:1.0-SNAPSHOT` too, so the document's
    // own lock is held as well. The artifact's lock is taken first: every holder of two of these
    // locks takes the shorter path first, so no two wait on each other.
    let owner_lock = version_document_owner(group_path, artifact_id)
        .map(|(group, artifact)| state.publish_lock(&artifact_metadata_lock_key(group, artifact)));
    let _owner_guard = match &owner_lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;

    // The stored copy only adds its `lastUpdated` and spares an identical write: unreadable,
    // the merge of the upstream and the stored versions is still whole.
    let (cached, unreadable) = crate::registry::cached_read(state.storage.get(&key).await);
    if let Some(e) = unreadable {
        tracing::warn!(key = %key, error = %e, "maven: stored metadata unreadable, merging without it");
    }
    let last_updated = [Some(upstream), cached.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(parse_artifact_metadata)
        .filter_map(|metadata| metadata.last_updated)
        .max();
    let data = if let Ok(stored_versions) =
        stored_artifact_versions(state, group_path, artifact_id).await
    {
        merge_artifact_metadata(
            &group_path.replace('/', "."),
            artifact_id,
            Some(upstream),
            &stored_versions,
            last_updated.as_deref(),
        )
        .map_or_else(|| Bytes::copy_from_slice(upstream), Bytes::from)
    } else {
        Bytes::copy_from_slice(upstream)
    };

    // Skip the write when the merged document is byte-identical to the cached
    // version — avoids 5 no-op storage writes (1 doc + 4 checksums) on every
    // revalidation under low/zero metadata_ttl (#888).
    if cached.as_deref() != Some(data.as_ref()) {
        if let Err(error) = state.storage.put(&key, &data).await {
            tracing::warn!(key = %key, error = %error, "maven: failed to cache metadata");
        } else {
            compute_and_store_checksums(&state.storage, &key, &data).await;
            state.repo_index.invalidate("maven");
        }
    }

    data
}

/// The key of an artifact's `maven-metadata.xml`: the lock every write of the artifact takes
/// (its file deploys, its document's deploy, retention's reconciliation of it).
pub(crate) fn artifact_metadata_lock_key(group_path: &str, artifact_id: &str) -> String {
    format!("maven/{group_path}/{artifact_id}/maven-metadata.xml")
}

/// The artifact a version-level `maven-metadata.xml` belongs to: a path `g/a/1.0-SNAPSHOT/`
/// reads as artifact `g/a` (the `ArtifactMeta` of a version has `artifact_id` = its version).
/// Only a SNAPSHOT has a version-level document, so any other path has no owner.
fn version_document_owner<'a>(
    group_path: &'a str,
    artifact_id: &str,
) -> Option<(&'a str, &'a str)> {
    if is_snapshot(artifact_id) {
        group_path.rsplit_once('/')
    } else {
        None
    }
}

/// The `<version>` a document declares as its own, read from the top level only: an artifact's
/// document lists versions under `<versioning>`, and has no `<version>` of its own.
fn top_level_version(data: &[u8]) -> Option<String> {
    if classify_metadata_level(data) != Some(MavenMetadataLevel::Version) {
        return None;
    }
    let mut reader = Reader::from_reader(data);
    reader.config_mut().trim_text(true);
    let mut depth = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                if depth == 1 && element.local_name().as_ref() == b"version" {
                    let text = reader.read_text(element.name()).ok()?.decode().ok()?;
                    return quick_xml::escape::unescape(&text)
                        .ok()
                        .map(|v| v.into_owned());
                }
                depth += 1;
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

/// Remove a retired SNAPSHOT's version-level `maven-metadata.xml` and its checksums (#1281).
///
/// The document is part of the version only when retention has taken the version's files and
/// nothing deployed since keeps a file in the version directory, and when its own `<version>` is
/// that version: a directory of an artifact-level document of another artifact (`g:a` and
/// `g.a:1.0-SNAPSHOT` share one) keeps it. A file in a nested directory belongs to another
/// coordinate and does not count. Nothing is removed for a non-SNAPSHOT version.
///
/// The caller holds the artifact's `publish_lock` (see [`artifact_metadata_lock_key`]), the lock
/// a deploy of this document takes, so the directory check and the removal see no deploy between.
pub(crate) async fn reconcile_version_metadata_after_retention(
    storage: &crate::storage::Storage,
    group_path: &str,
    artifact_id: &str,
    version: &str,
) -> Result<(), MetadataReconcileError> {
    if !is_snapshot(version) {
        return Ok(());
    }
    let dir = format!("maven/{group_path}/{artifact_id}/{version}/");
    let keys = storage.list(&dir).await?;
    let direct: Vec<&String> = keys
        .iter()
        .filter(|key| {
            key.strip_prefix(&dir)
                .is_some_and(|rest| !rest.contains('/'))
        })
        .collect();
    let own_file = |key: &&String| {
        MavenVersionFile::parse(key).is_some_and(|file| {
            file.of_artifact(group_path, artifact_id) && file.version == version
        })
    };
    if direct.iter().any(own_file) {
        return Ok(());
    }
    let document_key = format!("{dir}maven-metadata.xml");
    let current = match storage.get(&document_key).await {
        Ok(data) => data,
        Err(StorageError::NotFound) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if top_level_version(&current).as_deref() != Some(version) {
        return Ok(());
    }
    for key in direct {
        match storage.delete(key).await {
            Ok(()) | Err(StorageError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Why retention could not bring an artifact's `maven-metadata.xml` back in line with storage.
#[derive(Debug, thiserror::Error)]
pub(crate) enum MetadataReconcileError {
    #[error("storage: {0}")]
    Storage(#[from] StorageError),
    #[error("the stored document is not artifact-level maven-metadata.xml")]
    NotArtifactMetadata,
}

/// Remove from an artifact's stored `maven-metadata.xml` the `retired` versions retention
/// deleted (#1281). Every other version stays, including those a hosted+proxy read merged in
/// from an upstream (#885): rebuilding the document from storage alone would drop them.
///
/// A retired version that holds a key again (deployed between the deletion and this call)
/// stays listed. A `<latest>` or `<release>` that named a removed version is re-pointed at the
/// highest version left (`<release>`: the highest that is not a SNAPSHOT). A document left
/// with no version is deleted together with its checksums. Nothing is written when no listed
/// version was removed.
///
/// The caller holds the `publish_lock` of the document key, the lock uploads and proxy merges
/// of this artifact take.
pub(crate) async fn reconcile_metadata_after_retention(
    storage: &crate::storage::Storage,
    group_path: &str,
    artifact_id: &str,
    retired: &BTreeSet<String>,
) -> Result<(), MetadataReconcileError> {
    let key = format!("maven/{group_path}/{artifact_id}/maven-metadata.xml");
    let current = match storage.get(&key).await {
        Ok(data) => data,
        Err(StorageError::NotFound) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let mut metadata =
        parse_artifact_metadata(&current).ok_or(MetadataReconcileError::NotArtifactMetadata)?;
    let stored = stored_versions(storage, group_path, artifact_id).await?;
    let removed = |version: &String| retired.contains(version) && !stored.contains(version);
    if !metadata.versions.iter().any(removed) {
        return Ok(());
    }
    metadata.versions.retain(|version| !removed(version));

    if metadata.versions.is_empty() {
        for suffix in ["", ".md5", ".sha1", ".sha256", ".sha512"] {
            match storage.delete(&format!("{key}{suffix}")).await {
                Ok(()) | Err(StorageError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        return Ok(());
    }

    let mut sorted = metadata.versions.clone();
    sort_maven_versions(&mut sorted);
    if metadata.latest.as_ref().is_none_or(removed) {
        metadata.latest = sorted.last().cloned();
    }
    if metadata.release.as_ref().is_none_or(removed) {
        metadata.release = sorted.iter().rev().find(|v| !is_snapshot(v)).cloned();
    }
    let last_updated = crate::datetime::UtcTime::now().maven_last_updated();
    let xml = generate_metadata_xml_with_versioning(
        &group_path.replace('/', "."),
        artifact_id,
        &metadata.versions,
        metadata.latest.as_deref().unwrap_or(""),
        metadata.release.as_deref().unwrap_or(""),
        Some(&last_updated),
    );
    storage.put(&key, xml.as_bytes()).await?;
    compute_and_store_checksums(storage, &key, xml.as_bytes()).await;
    Ok(())
}

async fn update_artifact_metadata(state: &AppState, group_path: &str, artifact_id: &str) {
    let versions = match stored_artifact_versions(state, group_path, artifact_id).await {
        Ok(versions) => versions,
        Err(e) => {
            tracing::warn!(error = ?e, group_path, artifact_id, "maven: failed to list storage for metadata generation");
            return;
        }
    };

    if versions.is_empty() {
        return;
    }

    let prefix = format!("maven/{}/{}/", group_path, artifact_id);
    let metadata_key = format!("{}maven-metadata.xml", prefix);
    // Unreadable: the document is regenerated from the stored versions, which lists the
    // version just uploaded; versions only an upstream has return at its next revalidation.
    let (current, unreadable) =
        crate::registry::cached_read(state.storage.get(&metadata_key).await);
    if let Some(e) = unreadable {
        tracing::warn!(key = %metadata_key, error = %e, "maven: stored metadata unreadable, regenerating it from the stored versions");
    }
    let group_id_dotted = group_path.replace('/', ".");
    let last_updated = crate::datetime::UtcTime::now().maven_last_updated();
    let xml = merge_artifact_metadata(
        &group_id_dotted,
        artifact_id,
        current.as_deref(),
        &versions,
        Some(&last_updated),
    )
    .unwrap_or_else(|| {
        let mut sorted: Vec<String> = versions.into_iter().collect();
        sort_maven_versions(&mut sorted);
        generate_metadata_xml(&group_id_dotted, artifact_id, &sorted)
    });

    if state
        .storage
        .put(&metadata_key, xml.as_bytes())
        .await
        .is_err()
    {
        tracing::error!(key = %metadata_key, "Failed to write maven-metadata.xml");
        return;
    }

    compute_and_store_checksums(&state.storage, &metadata_key, xml.as_bytes()).await;
}

fn sort_maven_versions(versions: &mut [String]) {
    versions.sort_by(|a, b| compare_maven_versions(a, b));
}

fn generate_metadata_xml(group_id: &str, artifact_id: &str, versions: &[String]) -> String {
    let latest = versions.last().map(|s| s.as_str()).unwrap_or("");
    let release = versions
        .iter()
        .rev()
        .find(|v| !v.ends_with("-SNAPSHOT"))
        .map(|s| s.as_str())
        .unwrap_or("");

    generate_metadata_xml_with_versioning(group_id, artifact_id, versions, latest, release, None)
}

fn generate_metadata_xml_with_versioning(
    group_id: &str,
    artifact_id: &str,
    versions: &[String],
    latest: &str,
    release: &str,
    last_updated: Option<&str>,
) -> String {
    let generated_last_updated;
    let last_updated = match last_updated {
        Some(last_updated) => last_updated,
        None => {
            generated_last_updated = crate::datetime::UtcTime::now().maven_last_updated();
            &generated_last_updated
        }
    };

    let version_elements: String = versions
        .iter()
        .map(|v| format!("      <version>{}</version>", xml_escape(v)))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>{}</groupId>
  <artifactId>{}</artifactId>
  <versioning>
    <latest>{}</latest>
    <release>{}</release>
    <versions>
{}
    </versions>
    <lastUpdated>{}</lastUpdated>
  </versioning>
</metadata>
"#,
        xml_escape(group_id),
        xml_escape(artifact_id),
        xml_escape(latest),
        xml_escape(release),
        version_elements,
        last_updated
    )
}

// ============================================================================
// Content type
// ============================================================================

fn maven_content_type(path: &str) -> &'static str {
    if ends_with_ci(path, ".pom") {
        "application/xml"
    } else if ends_with_ci(path, ".jar") {
        "application/java-archive"
    } else if ends_with_ci(path, ".xml") {
        "application/xml"
    } else if ends_with_ci(path, ".sha1")
        || ends_with_ci(path, ".md5")
        || ends_with_ci(path, ".sha256")
        || ends_with_ci(path, ".sha512")
    {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn with_content_type<B>(
    path: &str,
    data: B,
) -> (StatusCode, [(header::HeaderName, &'static str); 2], B) {
    let content_type = maven_content_type(path);

    // maven-metadata.xml is mutable; release artifacts are immutable
    let cache_control = if ends_with_ci(path, "maven-metadata.xml")
        || ends_with_ci(path, "maven-metadata.xml.sha1")
        || ends_with_ci(path, "maven-metadata.xml.md5")
    {
        "public, max-age=60, must-revalidate"
    } else {
        "public, max-age=31536000, immutable"
    };

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, cache_control),
        ],
        data,
    )
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests;

// ============================================================================
// Integration Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod index_cost_tests;

#[cfg(test)]
mod upstream_failure_cases;

#[cfg(test)]
mod upstream_failure_edge_cases;

/// A name or path with an empty segment (or, where the name is one segment, any `/`) never
/// reaches curation, storage or an upstream: it would name another artifact's files, and an
/// upstream that normalises paths would answer for that other artifact.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod empty_segment_requests;

/// Repository paths as maven-resolver builds them and Maven requests them (testdata/maven,
/// regenerated by the programs there).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod per_maven_resolver;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod maven_version_metadata_identity;

#[cfg(test)]
mod url_fold;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod stored_copy_fails_pin_tests;
