// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Digest quarantine — first-seen tracking for proxy-fetched artifacts.
//!
//! Tracks when a content digest was first seen by NORA's proxy layer.
//! New digests can be held in quarantine for a configurable duration,
//! providing a time-based supply chain defense for registries that lack
//! upstream publish dates (e.g. Docker/OCI).
//!
//! Persistence: one object per entry under [`ENTRY_PREFIX`] in the storage
//! backend, written with `put_if_absent` (first writer wins, also across
//! replicas), plus a boot-time snapshot of the whole map so a start reads one
//! object and a listing instead of one GET per entry. A date moved back later
//! (a registry's publish date) is a `.dated` object beside the entry, read at
//! every boot; the earliest date wins. A legacy
//! `{storage.path}/quarantine.jsonl` is imported at every boot.
//! Fail-open: unreadable entries or a failed listing → those digests unknown.

use crate::datetime::now_unix;
use crate::log_redact::RecordedUrl;
use axum::body::Bytes;
use futures::StreamExt;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use axum::http::{header, HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::storage::{Storage, StorageError};

/// Legacy ledger file name under `storage.path`, imported at boot (Maestra).
pub const LEDGER_FILE: &str = "quarantine.jsonl";

/// Per-entry objects: `.nora-quarantine/<registry>/<digest>` = the [`DigestEntry`] JSON.
pub(crate) const ENTRY_PREFIX: &str = ".nora-quarantine/";

/// The compacted map plus `as_of`, rewritten at each boot. Outside [`ENTRY_PREFIX`],
/// so backup and migrate never carry it: a store without it reads every entry once.
pub(crate) const SNAPSHOT_KEY: &str = ".nora-quarantine-snapshot.json";

/// Concurrent storage requests while loading or importing the ledger.
const LOAD_CONCURRENCY: usize = 32;
/// Upper bound on the background ledger load (listing + reads + snapshot).
const LOAD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(600);
/// How long an enforcing gate waits for a running ledger load ([`ledger_ready`]) before
/// it answers 503 with [`LOAD_RETRY_AFTER_SECS`].
const LOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const LOAD_RETRY_AFTER_SECS: u64 = 30;
/// A new entry the store failed to take is written again, first after this, then at
/// twice the wait up to [`PERSIST_RETRY_MAX`], for [`PERSIST_RETRY_FOR`] in all.
const PERSIST_RETRY_FIRST: std::time::Duration = std::time::Duration::from_secs(30);
const PERSIST_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(600);
const PERSIST_RETRY_FOR: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// Stale entry TTL: entries older than 90 days are pruned on startup.
pub(crate) const PRUNE_TTL_SECS: i64 = 90 * 24 * 3600;

// ============================================================================
// Quarantine Mode
// ============================================================================

/// Quarantine operating mode.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuarantineMode {
    /// Quarantine disabled (default).
    #[default]
    Off,
    /// Record + log, but don't block downloads.
    Observe,
    /// Block downloads for unknown/pending digests.
    Enforce,
}

impl std::fmt::Display for QuarantineMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Off => write!(f, "off"),
            Self::Observe => write!(f, "observe"),
            Self::Enforce => write!(f, "enforce"),
        }
    }
}

impl std::str::FromStr for QuarantineMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!(
                "unknown quarantine mode {:?} — valid values: off, observe, enforce",
                other
            )),
        }
    }
}

// ============================================================================
// Digest Entry
// ============================================================================

/// A single quarantine record persisted in JSONL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestEntry {
    /// Registry type (e.g. "docker").
    pub registry: String,
    /// Content digest (e.g. "sha256:abc123...").
    pub digest: String,
    /// Unix timestamp (seconds) when first seen by NORA.
    pub first_seen: i64,
    /// Upstream that provided the content (e.g. "registry-1.docker.io"), any userinfo in its
    /// URL masked as in the log, by its type.
    pub upstream: RecordedUrl,
    /// [`WRITTEN`] entries only: when the source store wrote the copied bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub written: Option<i64>,
}

// ============================================================================
// Quarantine Status
// ============================================================================

/// Result of checking a digest against the quarantine store.
#[derive(Debug, Clone, PartialEq)]
pub enum QuarantineStatus {
    /// Digest not seen before — just recorded.
    New,
    /// Digest known but still within quarantine window.
    Pending { remaining_secs: i64 },
    /// Digest has aged past the quarantine threshold.
    Mature,
}

impl QuarantineStatus {
    /// Value for the `X-Nora-Quarantine` response header.
    pub fn header_value(&self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Pending { .. } => "pending",
            Self::Mature => "mature",
        }
    }
}

// ============================================================================
// Digest Store
// ============================================================================

/// In-memory digest store backed by per-entry objects in the storage backend.
///
/// Thread-safe via `parking_lot::RwLock`. Reads (check) take a shared lock,
/// writes (record) take an exclusive lock with double-check pattern.
pub struct DigestStore {
    entries: Arc<RwLock<HashMap<String, DigestEntry>>>,
    storage: Storage,
    /// The whole ledger is in `entries`. Until then, or after a load that failed to list or
    /// read part of it, "no record" says nothing about a digest.
    loaded: Arc<AtomicBool>,
    /// Cancelled once no load runs any more: at once for [`Self::load`] and [`Self::empty`],
    /// when the background walk ends (whole, in part, or past its deadline) otherwise; and
    /// how long a gate waits for it ([`LOAD_WAIT`]).
    load: parking_lot::Mutex<(CancellationToken, std::time::Duration)>,
}

/// The [`SNAPSHOT_KEY`] document.
#[derive(Serialize, Deserialize)]
struct Snapshot {
    /// Unix time the snapshot was written.
    as_of: i64,
    entries: Vec<DigestEntry>,
    /// Every entry object was rewritten with its upstream masked ([`RecordedUrl`]);
    /// absent in a snapshot of 1.4.1-maestra and older, whose objects may hold userinfo.
    #[serde(default)]
    masked: bool,
}

fn map_key(registry: &str, digest: &str) -> String {
    format!("{}:{}", registry, digest)
}

fn entry_key(entry: &DigestEntry) -> String {
    object_key(&entry.registry, &entry.digest)
}

fn object_key(registry: &str, digest: &str) -> String {
    format!("{ENTRY_PREFIX}{registry}/{digest}")
}

/// An entry moved back by [`DigestStore::backdate`]: `<entry key>.dated`, the moved entry.
/// Never in the snapshot, so every boot reads it.
fn dated_key(entry: &DigestEntry) -> String {
    format!("{}.dated", entry_key(entry))
}

impl DigestStore {
    /// Load the ledger from `storage`: import a legacy `{storage_path}/quarantine.jsonl`,
    /// read the snapshot plus every entry recorded since it, prune stale (>90d)
    /// entries and their objects, and write a fresh snapshot.
    ///
    /// Fail-open: unreadable entries are skipped, a failed listing → empty store.
    pub async fn load(storage: Storage, storage_path: &str) -> Self {
        let legacy = Path::new(storage_path).join(LEDGER_FILE);
        let (entries, whole) = load_entries(&storage, &legacy).await;
        Self {
            entries: Arc::new(RwLock::new(entries)),
            storage,
            loaded: Arc::new(AtomicBool::new(whole)),
            load: parking_lot::Mutex::new((done_token(), LOAD_WAIT)),
        }
    }

    /// [`Self::load`] off the startup path: the store starts empty and serves at
    /// once, the ledger is merged in when the walk over `storage` finishes
    /// (bounded by `LOAD_DEADLINE`; past it the walk is dropped and logged).
    /// Until then a digest with no record in memory is not known to be new: an enforcing
    /// proxy-fetch gate waits for the walk ([`ledger_ready`]), and a cache hit reads that
    /// digest's own entry ([`Self::read_unknown`]); the listener never waits on R2.
    /// Maestra: on 20.10.2026 the blocking load kept packages.maestra.io from
    /// binding its port for minutes on a slow R2 listing, and the startup probe
    /// killed the pod in a loop.
    pub fn load_in_background(storage: Storage, storage_path: &str) -> Self {
        let store = Self::empty(storage.clone());
        let done = store.begin_load(LOAD_WAIT).drop_guard();
        let legacy = Path::new(storage_path).join(LEDGER_FILE);
        let entries = Arc::clone(&store.entries);
        let loaded_flag = Arc::clone(&store.loaded);
        tokio::spawn(async move {
            let _done = done;
            let started = std::time::Instant::now();
            match tokio::time::timeout(LOAD_DEADLINE, load_entries(&storage, &legacy)).await {
                Ok((loaded, whole)) => {
                    let cutoff = now_unix() - PRUNE_TTL_SECS;
                    let mut map = entries.write();
                    for (key, entry) in loaded {
                        // An entry recorded meanwhile keeps the older first_seen.
                        match map.get(&key) {
                            Some(live) if live.first_seen <= entry.first_seen => {}
                            _ => {
                                map.insert(key, entry);
                            }
                        }
                    }
                    // A record() that adopted a stale object the walk then pruned
                    // would read as Mature until restart: apply the same cutoff here.
                    map.retain(|_, entry| entry.first_seen >= cutoff);
                    loaded_flag.store(whole, Ordering::Release);
                    info!(
                        elapsed_ms = started.elapsed().as_millis() as u64,
                        entries = map.len(),
                        whole,
                        "Quarantine store merged into the live map"
                    );
                }
                Err(_) => error!(
                    deadline_secs = LOAD_DEADLINE.as_secs(),
                    "Quarantine store load did not finish, serving without the ledger (fail-open)"
                ),
            }
        });
        store
    }

    /// Create an empty store (for tests or when quarantine is off).
    pub fn empty(storage: Storage) -> Self {
        Self {
            entries: Arc::new(RwLock::new(HashMap::new())),
            storage,
            loaded: Arc::new(AtomicBool::new(true)),
            load: parking_lot::Mutex::new((done_token(), LOAD_WAIT)),
        }
    }

    /// Whether the whole ledger is in memory, so that a digest with no record really has none.
    pub fn loaded(&self) -> bool {
        self.loaded.load(Ordering::Acquire)
    }

    pub(crate) fn set_loaded(&self, loaded: bool) {
        self.loaded.store(loaded, Ordering::Release);
    }

    /// A load starts: not loaded until the returned token is cancelled, and a gate waits for
    /// it at most `wait`.
    pub(crate) fn begin_load(&self, wait: std::time::Duration) -> CancellationToken {
        self.set_loaded(false);
        let done = CancellationToken::new();
        *self.load.lock() = (done.clone(), wait);
        done
    }

    /// Wait for a running ledger load to end, at most its bound; `false` when it still runs.
    async fn wait_for_load(&self) -> bool {
        let (done, wait) = self.load.lock().clone();
        tokio::time::timeout(wait, done.cancelled()).await.is_ok()
    }

    /// Read `digest`'s own entry object and its `.dated` move (two GETs) and keep the earlier
    /// date in memory, as the load does, for a ledger that is not in memory whole. `Err` when
    /// the store could not answer.
    async fn read_through(&self, registry: &str, digest: &str) -> Result<(), StorageError> {
        let key = object_key(registry, digest);
        let dated = format!("{key}.dated");
        let (entry, dated) = tokio::join!(
            fetch_entry(&self.storage, &key),
            fetch_entry(&self.storage, &dated)
        );
        for stored in [entry?, dated?].into_iter().flatten() {
            adopt(&self.entries, stored);
        }
        Ok(())
    }

    /// [`Self::read_through`] for a digest with no record while the ledger is not in memory
    /// whole (loading, or a walk that failed or timed out): a cache hit is judged by its own
    /// entry, never served as unrecorded. No-op once loaded or for a digest it knows.
    // ponytail: a missing entry is not remembered, so an unrecorded digest costs two GETs per
    // request while unloaded; cache negative lookups if the R2 cost shows up.
    pub(crate) async fn read_unknown(
        &self,
        registry: &str,
        digest: &str,
    ) -> Result<(), StorageError> {
        if self.loaded() || !matches!(self.check(registry, digest, 0), QuarantineStatus::New) {
            return Ok(());
        }
        self.read_through(registry, digest).await
    }

    /// Record a proxy-fetched digest. Returns the entry (existing or new).
    ///
    /// Idempotent: if the digest already exists, the original entry is returned.
    /// New entries are written to storage asynchronously.
    /// `first_seen` overrides the recorded first-seen timestamp with a trusted
    /// upstream release date (only when `server.trust_upstream_dates` is set and
    /// the registry caches one, #750); `None` uses NORA's own clock — the
    /// unspoofable default. SECURITY: a trusted date is upstream-supplied and
    /// spoofable, so it is opt-in via `trust_upstream_dates`.
    pub fn record(
        &self,
        registry: &str,
        digest: &str,
        upstream: &str,
        first_seen: Option<i64>,
    ) -> DigestEntry {
        let key = map_key(registry, digest);

        // Fast path: read lock
        {
            let entries = self.entries.read();
            if let Some(entry) = entries.get(&key) {
                return entry.clone();
            }
        }

        // Slow path: write lock
        let mut entries = self.entries.write();
        // Double-check after acquiring write lock
        if let Some(entry) = entries.get(&key) {
            return entry.clone();
        }

        let entry = DigestEntry {
            registry: registry.to_string(),
            digest: digest.to_string(),
            first_seen: first_seen.unwrap_or_else(now_unix),
            upstream: RecordedUrl::new(upstream),
            written: None,
        };

        entries.insert(key, entry.clone());
        drop(entries);
        // A trusted upstream date past the prune TTL is Mature from the start:
        // the object would only be read and deleted again by the next boot walk
        // (563 of them on 20.10.2026 made that walk outlive the startup probe).
        if entry.first_seen >= now_unix() - PRUNE_TTL_SECS {
            self.persist(entry.clone());
        }
        entry
    }

    /// Move an entry back to `first_seen` when that is earlier: a registry date found after
    /// NORA's own clock started it, or a dated manifest naming it. Returns the entry.
    ///
    /// `persist` writes a move to [`dated_key`]: the entry object stays the first writer's,
    /// and a boot reads it from the snapshot, so a restart would forget the date otherwise.
    /// The load takes the earliest of the two. Not for a date past the prune line (the
    /// children of an admitted manifest with no record): [`DigestStore::record`] does not
    /// write one either.
    pub fn backdate(
        &self,
        registry: &str,
        digest: &str,
        first_seen: i64,
        persist: bool,
    ) -> Option<DigestEntry> {
        let mut entries = self.entries.write();
        let entry = entries.get_mut(&map_key(registry, digest))?;
        let moved = first_seen < entry.first_seen;
        entry.first_seen = entry.first_seen.min(first_seen);
        let entry = entry.clone();
        drop(entries);
        if moved && persist {
            let storage = self.storage.clone();
            let dated = entry.clone();
            // ponytail: two moves of one digest race their puts; the later write may hold the
            // later date until the next move. A move is rare and only ever goes back.
            tokio::spawn(async move {
                let key = dated_key(&dated);
                let Some(body) = entry_body(&dated) else {
                    return;
                };
                if let Err(e) = storage.put_bytes(&key, body).await {
                    error!(key = %key, error = %e, "Failed to persist a quarantine date (fail-open)");
                }
            });
        }
        Some(entry)
    }

    /// Write a new entry off the request path. The object is created once: when it
    /// exists already (another replica, or a pod that started before it), the stored
    /// entry is the ledger's and replaces the one just recorded in memory.
    ///
    /// A store that cannot answer is asked again ([`PERSIST_RETRY_FIRST`] on): the entry
    /// in memory may be a digest the ledger dated long ago, which a pod that could not list
    /// the ledger recorded as new. #1649: on 18.11.2026 a pod that started during an hour of
    /// R2 403s held hashicorp/vault:2.2.1 (pushed 22.10) as new for the 21 hours it ran.
    fn persist(&self, entry: DigestEntry) {
        let storage = self.storage.clone();
        let entries = Arc::clone(&self.entries);
        tokio::spawn(async move {
            let key = entry_key(&entry);
            let Some(body) = entry_body(&entry) else {
                return;
            };
            let started = tokio::time::Instant::now();
            let mut wait = PERSIST_RETRY_FIRST;
            let mut retried = false;
            loop {
                let stored = match storage.put_if_absent(&key, body.clone()).await {
                    Ok(true) => Ok(None),
                    Ok(false) => fetch_entry(&storage, &key).await,
                    Err(e) => Err(e),
                };
                match stored {
                    // A date moved back meanwhile stays: the earlier one wins.
                    Ok(stored) => {
                        if let Some(stored) = stored {
                            adopt(&entries, stored);
                        }
                        if retried {
                            info!(key = %key, "Quarantine entry persisted after a retry");
                        }
                        return;
                    }
                    Err(e) => {
                        let retry = started.elapsed() + wait <= PERSIST_RETRY_FOR;
                        error!(
                            key = %key,
                            error = %e,
                            retry_in_secs = retry.then_some(wait.as_secs()),
                            "Failed to persist quarantine entry (fail-open)"
                        );
                        if !retry {
                            return;
                        }
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(PERSIST_RETRY_MAX);
                        retried = true;
                    }
                }
            }
        });
    }

    // NOTE: the ledger records PROXY-fetched content only. Locally-pushed artifacts
    // are intentionally NOT recorded — the cooldown is a control on content arriving
    // from upstream, and the serve gate treats an unrecorded digest (`New`) as "serve".
    // A prior `record_trusted` matured local pushes here; it was removed because it
    // wrote the same key the proxy `check` reads, letting a local push set the
    // first-seen clock for a digest later fetched from upstream.

    /// The digest's first-seen, `None` with no record.
    pub fn first_seen(&self, registry: &str, digest: &str) -> Option<i64> {
        self.entries
            .read()
            .get(&map_key(registry, digest))
            .map(|entry| entry.first_seen)
    }

    /// Check quarantine status for a digest.
    #[must_use = "ignoring quarantine status may serve blocked artifacts"]
    pub fn check(&self, registry: &str, digest: &str, quarantine_secs: i64) -> QuarantineStatus {
        let key = map_key(registry, digest);
        let entries = self.entries.read();

        match entries.get(&key) {
            None => QuarantineStatus::New,
            Some(entry) => {
                let age = now_unix() - entry.first_seen;
                if age >= quarantine_secs {
                    QuarantineStatus::Mature
                } else {
                    QuarantineStatus::Pending {
                        remaining_secs: quarantine_secs - age,
                    }
                }
            }
        }
    }

    /// Number of tracked digests.
    pub fn len(&self) -> usize {
        self.entries
            .read()
            .values()
            .filter(|entry| entry.registry != WRITTEN)
            .count()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ============================================================================
// Generic proxy quarantine gate
// ============================================================================
//
// Registry-agnostic generalization of the digest-quarantine wiring that
// previously lived only in the Docker handler. min-release-age cannot give a
// trustworthy release age on the proxy path (upstream dates are unsigned and
// spoofable, and several registries expose no date at all), so first-seen
// quarantine — keyed on the artifact's content digest and NORA's own clock — is
// the unspoofable supply-chain control that works for every proxy registry.

/// Resolve the effective quarantine `(mode, ttl_secs)` from the global curation
/// config. Returns `(Off, 0)` when disabled. Per-registry overrides can be
/// layered on top later; the proxy gate uses the global setting for now.
pub fn resolve_global(mode: Option<&QuarantineMode>, ttl: Option<&str>) -> (QuarantineMode, i64) {
    let mode = mode.cloned().unwrap_or(QuarantineMode::Off);
    if matches!(mode, QuarantineMode::Off) {
        return (QuarantineMode::Off, 0);
    }
    // Config validation refuses a TTL that does not parse (#1099); the default only
    // covers a config built without it.
    let secs = crate::curation::parse_duration(ttl.unwrap_or("14d")).unwrap_or(14 * 86400);
    (mode, secs)
}

/// The first-seen a proxy handler gives [`proxy_gate_dated`]: its release date, only when upstream
/// dates are trusted (#750). Without trust a handler's date is NORA's cache-age of a metadata file —
/// when NORA last wrote a listing, not when it first fetched these bytes — and taken as first-seen
/// it would let a file fetched now pass as mature, so the quarantine keeps its own clock.
pub fn first_seen_seed(trust_upstream_dates: bool, release_date: Option<i64>) -> Option<i64> {
    release_date.filter(|_| trust_upstream_dates)
}

/// Post-fetch / pre-serve quarantine gate for a proxy-fetched artifact.
///
/// Records the artifact's content digest as first-seen, then checks maturity.
/// Returns `Some(403)` to BLOCK (enforce mode, not yet mature), `None` to serve.
/// In observe mode it logs but never blocks. Idempotent: `record` preserves the
/// earliest `first_seen`, so calling this on every request is safe while the record
/// lives. A record is pruned 90 days after its first sight ([`PRUNE_TTL_SECS`]): a cache
/// hit goes through [`cache_gate_digest`], which does not restart the clock of a copy
/// cached for longer than that.
///
/// Seeds the first-seen clock from a trusted upstream release date (#750). When
/// `trusted_first_seen` is `Some` — only when
/// `server.trust_upstream_dates` is set and the registry caches a date — an
/// artifact whose release date is already older than the TTL matures
/// immediately, so a provably-old package is not held as "new to this mirror".
/// `None` falls back to NORA's own clock (the unspoofable default).
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
pub async fn proxy_gate_dated(
    store: &DigestStore,
    registry: &str,
    bytes: &[u8],
    mode: &QuarantineMode,
    quarantine_secs: i64,
    upstream: &str,
    trusted_first_seen: Option<i64>,
) -> Option<Response> {
    if matches!(mode, QuarantineMode::Off) {
        return None;
    }
    use sha2::Digest;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)));
    proxy_gate_digest(
        store,
        registry,
        &digest,
        mode,
        quarantine_secs,
        upstream,
        trusted_first_seen,
    )
    .await
}

/// [`proxy_gate_dated`] for an artifact whose `sha256:<hex>` digest is already
/// known — a body streamed from a spool file or from storage, never held whole.
///
/// Enforce waits for a running ledger load first ([`ledger_ready`]) and answers 503 past
/// the bound, recording nothing.
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
pub async fn proxy_gate_digest(
    store: &DigestStore,
    registry: &str,
    digest: &str,
    mode: &QuarantineMode,
    quarantine_secs: i64,
    upstream: &str,
    trusted_first_seen: Option<i64>,
) -> Option<Response> {
    if matches!(mode, QuarantineMode::Off) {
        return None;
    }
    if !ledger_ready(
        store,
        registry,
        digest,
        mode,
        trusted_first_seen,
        quarantine_secs,
    )
    .await
    {
        return Some(ledger_loading(registry, digest));
    }
    store.record(registry, digest, upstream, trusted_first_seen);
    let status = store.check(registry, digest, quarantine_secs);
    if matches!(status, QuarantineStatus::Mature) {
        return None;
    }
    // Operator-facing signal: previously a held artifact was visible only in this
    // WARN line. The metric lets the operator alert/graph on it, and the log + the
    // 403 now name the responsible policy (registry + quarantine_ttl + remaining).
    let outcome = if matches!(mode, QuarantineMode::Enforce) {
        "blocked"
    } else {
        "observed"
    };
    let client = count_hold(registry, outcome);
    warn!(
        registry = %registry,
        digest = %digest,
        client = client.class,
        principal = client.principal.as_deref().unwrap_or("-"),
        status = %status.header_value(),
        mode = %mode,
        quarantine_ttl_secs = quarantine_secs,
        "quarantine: proxy artifact held by registry policy"
    );
    if matches!(mode, QuarantineMode::Enforce) {
        Some(quarantine_forbidden(
            registry,
            digest,
            &status,
            quarantine_secs,
        ))
    } else {
        None
    }
}

/// [`proxy_gate_digest`] for a cache hit on the object at `key`: the same gate, except
/// that a digest with no record whose copy NORA wrote more than [`PRUNE_TTL_SECS`] ago is
/// first seen then, not now ([`cached_first_seen`]). The ledger forgets a digest 90 days
/// after its first sight, and without this every package cached for longer was held for a
/// new TTL after each restart (R4-C05). Waits for a running ledger load like it.
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
#[allow(clippy::too_many_arguments)]
pub async fn cache_gate_digest(
    store: &DigestStore,
    storage: &Storage,
    key: &str,
    registry: &str,
    digest: &str,
    mode: &QuarantineMode,
    quarantine_secs: i64,
    trusted_first_seen: Option<i64>,
) -> Option<Response> {
    if matches!(mode, QuarantineMode::Off) {
        return None;
    }
    let first_seen = match trusted_first_seen {
        Some(date) => Some(date),
        None => cached_first_seen(store, storage, key, registry, digest).await,
    };
    proxy_gate_digest(
        store,
        registry,
        digest,
        mode,
        quarantine_secs,
        "cache",
        first_seen,
    )
    .await
}

/// Whether an enforcing gate can judge `digest` now. With no record while the boot-time
/// ledger load runs, the ledger may hold it as mature: wait for the load, at most
/// [`LOAD_WAIT`]. `false` past the bound: the gate answers 503 with `Retry-After`
/// ([`LOAD_RETRY_AFTER_SECS`]), never a 403 for a digest it could not judge, never the
/// artifact. `first_seen` is the date the gate would record (a trusted or write-time date):
/// one already past the TTL is served without the ledger. Observe and off never wait.
///
/// A load that ended without the whole ledger (a failed listing, an unreadable entry) says
/// nothing about a digest with no record: its own entry object is read then, one GET, and
/// kept. Missing, the digest is new as before; a store that cannot answer is a 503 as well.
pub async fn ledger_ready(
    store: &DigestStore,
    registry: &str,
    digest: &str,
    mode: &QuarantineMode,
    first_seen: Option<i64>,
    quarantine_secs: i64,
) -> bool {
    let unknown = || matches!(store.check(registry, digest, 0), QuarantineStatus::New);
    if !matches!(mode, QuarantineMode::Enforce)
        || first_seen.is_some_and(|at| now_unix() - at >= quarantine_secs)
        || !unknown()
    {
        return true;
    }
    if !store.wait_for_load().await {
        return false;
    }
    if store.loaded() || !unknown() {
        return true;
    }
    match store.read_through(registry, digest).await {
        Ok(()) => true,
        Err(e) => {
            warn!(registry = %registry, digest = %digest, error = %e,
                "quarantine: ledger incomplete and the digest's entry unreadable, answered 503");
            false
        }
    }
}

/// [`cache_gate_digest`] for a cached body held whole: hashes `bytes`.
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves the artifact"]
#[allow(clippy::too_many_arguments)]
pub async fn cache_gate_dated(
    store: &DigestStore,
    storage: &Storage,
    key: &str,
    registry: &str,
    bytes: &[u8],
    mode: &QuarantineMode,
    quarantine_secs: i64,
    trusted_first_seen: Option<i64>,
) -> Option<Response> {
    if matches!(mode, QuarantineMode::Off) {
        return None;
    }
    use sha2::Digest;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)));
    cache_gate_digest(
        store,
        storage,
        key,
        registry,
        &digest,
        mode,
        quarantine_secs,
        trusted_first_seen,
    )
    .await
}

/// The first-seen of a cached digest whose record the ledger no longer holds: when NORA
/// wrote the object at `key`, if that is past the prune line. `None` when the digest has a
/// record (it keeps its date), the object cannot be stat'ed, or it was written within
/// [`PRUNE_TTL_SECS`]: inside the ledger's memory a missing record means the quarantine
/// never saw these bytes, and they count from now. The write time is NORA's own clock on
/// the artifact itself (not a listing's age, not an upstream date), and a copy that old
/// did not arrive fresh from the upstream.
pub async fn cached_first_seen(
    store: &DigestStore,
    storage: &Storage,
    key: &str,
    registry: &str,
    digest: &str,
) -> Option<i64> {
    if !matches!(store.check(registry, digest, 0), QuarantineStatus::New) {
        return None;
    }
    let mut written = i64::try_from(storage.stat(key).await?.modified).ok()?;
    // A copy `nora restore` or `nora migrate` made is written now: the source's time stands.
    let carried = store
        .entries
        .read()
        .get(&map_key(WRITTEN, digest))
        .and_then(|entry| entry.written);
    if let Some(at) = carried {
        written = written.min(at);
    }
    (written < now_unix() - PRUNE_TTL_SECS).then_some(written)
}

/// Pseudo-registry of the write times `nora restore` and `nora migrate` carry: one entry per
/// digest of a copied object, `written` when the source store wrote it, `first_seen` the
/// copy. The copy's own write time is the copy's, so [`cached_first_seen`] would date a
/// digest the ledger forgot from the copy and hold it again; the carried time stands in until
/// the copy's own is past the prune line too, when the entry is pruned with it.
const WRITTEN: &str = "written";

/// Whether `key` is a [`WRITTEN`] entry: the copy writes its own ([`CarriedWrites`]).
pub(crate) fn is_written_key(key: &str) -> bool {
    key.strip_prefix(ENTRY_PREFIX)
        .and_then(|rest| rest.strip_prefix(WRITTEN))
        .is_some_and(|rest| rest.starts_with('/'))
}

/// The write times of the objects a restore or migrate copies, by digest, earliest first.
#[derive(Default)]
pub(crate) struct CarriedWrites(HashMap<String, i64>);

impl CarriedWrites {
    /// An object holding `data` that the source store wrote at `written` (unix seconds).
    pub(crate) fn object(&mut self, data: &[u8], written: i64) {
        use sha2::Digest;
        self.note(
            format!("sha256:{}", hex::encode(sha2::Sha256::digest(data))),
            written,
        );
    }

    /// A [`WRITTEN`] entry the source carries from an earlier copy, at `key`. `false` when
    /// `key` is not one; an unparsable one is dropped.
    pub(crate) fn carried(&mut self, key: &str, data: &[u8]) -> bool {
        if !is_written_key(key) {
            return false;
        }
        if let Ok(DigestEntry {
            digest,
            written: Some(at),
            ..
        }) = serde_json::from_slice(data)
        {
            self.note(digest, at);
        }
        true
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn note(&mut self, digest: String, at: i64) {
        self.0
            .entry(digest)
            .and_modify(|w| *w = (*w).min(at))
            .or_insert(at);
    }

    /// Write one [`WRITTEN`] entry per digest into `storage`, `first_seen` now. Returns how
    /// many writes failed.
    pub(crate) async fn write(self, storage: &Storage) -> usize {
        let now = now_unix();
        let todo = self.0.into_iter().filter(|(_, at)| *at < now);
        futures::stream::iter(todo)
            .map(|(digest, at)| async move {
                let entry = DigestEntry {
                    registry: WRITTEN.into(),
                    digest,
                    first_seen: now,
                    upstream: RecordedUrl::new("carried"),
                    written: Some(at),
                };
                let key = entry_key(&entry);
                let Some(body) = entry_body(&entry) else {
                    return 1;
                };
                match storage.put_bytes(&key, body).await {
                    Ok(()) => 0,
                    Err(e) => {
                        error!(key = %key, error = %e, "Failed to write a carried write time");
                        1
                    }
                }
            })
            .buffer_unordered(LOAD_CONCURRENCY)
            .collect::<Vec<usize>>()
            .await
            .into_iter()
            .sum()
    }
}

/// A token already cancelled: no load runs.
fn done_token() -> CancellationToken {
    let token = CancellationToken::new();
    token.cancel();
    token
}

/// 503 for an artifact [`proxy_gate_digest`] cannot judge before the ledger load ends.
fn ledger_loading(registry: &str, digest: &str) -> Response {
    warn!(
        registry = %registry,
        digest = %digest,
        wait_secs = LOAD_WAIT.as_secs(),
        "quarantine: ledger still loading, answered 503"
    );
    let body = serde_json::json!({
        "error": "quarantine_loading",
        "message": "the quarantine ledger is still loading after a restart, or the store did not answer: retry shortly",
        "detail": { "registry": registry, "digest": digest },
    });
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::RETRY_AFTER, LOAD_RETRY_AFTER_SECS.to_string()),
            (header::CONTENT_TYPE, "application/json".to_string()),
        ],
        body.to_string(),
    )
        .into_response()
}

/// Build a generic 403 for a quarantined proxy artifact (non-Docker shape).
///
/// Names the responsible policy (`registry` + `quarantine_ttl_secs` + how much
/// longer the hold lasts) so the client — and an operator reading the body — can
/// tell WHY it was held, not just that it was.
fn quarantine_forbidden(
    registry: &str,
    digest: &str,
    status: &QuarantineStatus,
    quarantine_secs: i64,
) -> Response {
    let remaining = match status {
        QuarantineStatus::New => quarantine_secs,
        QuarantineStatus::Pending { remaining_secs } => *remaining_secs,
        QuarantineStatus::Mature => 0,
    };
    let quarantine_until = now_unix() + remaining;
    let body = serde_json::json!({
        "error": "quarantine",
        "message": format!(
            "held by quarantine policy on registry '{}': artifact must age past the quarantine window before it is served",
            registry
        ),
        "detail": {
            "registry": registry,
            "digest": digest,
            "policy": {
                "control": "quarantine",
                "quarantine_ttl_secs": quarantine_secs,
            },
            "quarantine_until": quarantine_until,
            "remaining_secs": remaining,
        }
    });
    (
        StatusCode::FORBIDDEN,
        [
            (
                HeaderName::from_static("x-nora-quarantine"),
                status.header_value(),
            ),
            (header::CONTENT_TYPE, "application/json"),
        ],
        body.to_string(),
    )
        .into_response()
}

// ============================================================================
// Storage I/O helpers
// ============================================================================

/// The stored body of an entry.
fn entry_body(entry: &DigestEntry) -> Option<Bytes> {
    serde_json::to_vec(entry).ok().map(Bytes::from)
}

/// One per-entry object: `Ok(None)` when missing or unparsable, `Err` when storage failed.
async fn fetch_entry(storage: &Storage, key: &str) -> Result<Option<DigestEntry>, StorageError> {
    match storage.get(key).await {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)
            .map_err(|e| warn!(key = %key, error = %e, "Skipping unparsable quarantine entry"))
            .ok()),
        Err(StorageError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// One per-entry object; `None` when missing or unreadable.
async fn read_entry(storage: &Storage, key: &str) -> Option<DigestEntry> {
    fetch_entry(storage, key).await.unwrap_or_else(|e| {
        warn!(key = %key, error = %e, "Skipping unreadable quarantine entry");
        None
    })
}

/// Take a stored entry into the live map; a date already earlier in memory stays.
fn adopt(entries: &RwLock<HashMap<String, DigestEntry>>, stored: DigestEntry) {
    entries
        .write()
        .entry(map_key(&stored.registry, &stored.digest))
        .and_modify(|live| live.first_seen = live.first_seen.min(stored.first_seen))
        .or_insert(stored);
}

/// Every per-entry object key; `None` (logged) when the listing fails.
async fn list_entries(storage: &Storage) -> Option<HashSet<String>> {
    match storage.list_internal(ENTRY_PREFIX).await {
        Ok(keys) => Some(keys.into_iter().collect()),
        Err(e) => {
            error!(error = %e, "Failed to list quarantine entries, starting empty (fail-open)");
            None
        }
    }
}

/// The snapshot's entries by object key, and whether its objects are known masked;
/// empty and not masked when missing or unreadable.
async fn read_snapshot(storage: &Storage) -> (HashMap<String, DigestEntry>, bool) {
    let snapshot = match storage.get(SNAPSHOT_KEY).await {
        Ok(bytes) => match serde_json::from_slice::<Snapshot>(&bytes) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "Unparsable quarantine snapshot, reading every entry");
                return (HashMap::new(), false);
            }
        },
        Err(StorageError::NotFound) => return (HashMap::new(), false),
        Err(e) => {
            warn!(error = %e, "Unreadable quarantine snapshot, reading every entry");
            return (HashMap::new(), false);
        }
    };
    let masked = snapshot.masked;
    let entries = snapshot
        .entries
        .into_iter()
        .map(|e| (entry_key(&e), e))
        .collect();
    (entries, masked)
}

/// The legacy ledger with each line's upstream masked, as [`RecordedUrl`] reads it; a line
/// that does not parse is kept as it is. `None` when nothing changes.
fn masked_jsonl(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    for line in data.split(|b| *b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json::from_slice::<DigestEntry>(line)
            .ok()
            .and_then(|entry| serde_json::to_vec(&entry).ok())
        {
            Some(masked) => out.extend_from_slice(&masked),
            None => out.extend_from_slice(line),
        }
        out.push(b'\n');
    }
    (out != data).then_some(out)
}

/// Rewrite the legacy ledger masked (1.4.3: an older ledger loses its credential on the
/// first start), through a temp file renamed over it.
async fn mask_legacy(legacy: &Path, data: &[u8]) {
    let Some(masked) = masked_jsonl(data) else {
        return;
    };
    let tmp = legacy.with_extension("jsonl.tmp");
    let written = async {
        tokio::fs::write(&tmp, &masked).await?;
        tokio::fs::rename(&tmp, legacy).await
    }
    .await;
    if let Err(e) = written {
        let _ = tokio::fs::remove_file(&tmp).await;
        error!(path = %legacy.display(), error = %e, "Failed to rewrite the legacy quarantine ledger masked");
    }
}

/// Write every ledger line of `jsonl` (the legacy file format) to its per-entry
/// object, keeping its `first_seen`. The first line of a digest wins, as it did in
/// the file; stale (>90d) lines are dropped. `overwrite` replaces an existing object
/// (a restore: the backup's time wins), otherwise the stored object wins. Keys in
/// `present` cost no request. Returns (entries written, already present, failed).
pub(crate) async fn import_jsonl(
    storage: &Storage,
    jsonl: &[u8],
    present: &HashSet<String>,
    overwrite: bool,
) -> (Vec<DigestEntry>, usize, usize) {
    let cutoff = now_unix() - PRUNE_TTL_SECS;
    let mut seen = HashSet::new();
    let mut todo = Vec::new();
    let mut already = 0;
    for line in jsonl.split(|b| *b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let entry: DigestEntry = match serde_json::from_slice(line) {
            Ok(entry) => entry,
            Err(e) => {
                warn!(error = %e, "Skipping unparsable quarantine line");
                continue;
            }
        };
        let key = entry_key(&entry);
        if entry.first_seen < cutoff || !seen.insert(key.clone()) {
            continue;
        }
        if present.contains(&key) {
            already += 1;
            continue;
        }
        todo.push((key, entry));
    }
    let results: Vec<_> = futures::stream::iter(todo)
        .map(|(key, entry)| async move {
            let result = match entry_body(&entry) {
                Some(body) if overwrite => storage.put_bytes(&key, body).await.map(|()| true),
                Some(body) => storage.put_if_absent(&key, body).await,
                None => Ok(false),
            };
            (key, entry, result)
        })
        .buffer_unordered(LOAD_CONCURRENCY)
        .collect()
        .await;
    let mut written = Vec::new();
    let mut failed = 0;
    for (key, entry, result) in results {
        match result {
            Ok(true) => written.push(entry),
            Ok(false) => already += 1,
            Err(e) => {
                error!(key = %key, error = %e, "Failed to import quarantine entry");
                failed += 1;
            }
        }
    }
    (written, already, failed)
}

/// [`DigestStore::load`]: the map keyed `registry:digest`, and whether it is the whole
/// ledger: false after a failed listing or a listed entry that could not be read.
async fn load_entries(storage: &Storage, legacy: &Path) -> (HashMap<String, DigestEntry>, bool) {
    let Some(mut listed) = list_entries(storage).await else {
        return (HashMap::new(), false);
    };
    // Snapshot entries by object key, plus what the import below writes.
    let (mut known, masked) = read_snapshot(storage).await;

    // Maestra: the ledger was a file on the volume. Imported at every boot while it is
    // there; only lines with no object yet cost a request.
    match tokio::fs::read(legacy).await {
        Ok(data) => {
            let (written, present, failed) = import_jsonl(storage, &data, &listed, false).await;
            mask_legacy(legacy, &data).await;
            info!(
                failed = failed,
                "imported {} quarantine entries from {}, {} already present",
                written.len(),
                legacy.display(),
                present
            );
            for entry in written {
                let key = entry_key(&entry);
                listed.insert(key.clone());
                known.insert(key, entry);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            warn!(path = %legacy.display(), error = %e, "Cannot read legacy quarantine ledger")
        }
    }

    // The listing decides membership: a snapshot entry without its object was
    // pruned by another start. Entries recorded since the snapshot are read here.
    let missing: Vec<String> = listed
        .iter()
        .filter(|k| !known.contains_key(*k))
        .cloned()
        .collect();
    let fetched = missing.len();
    let read: Vec<(String, Option<DigestEntry>)> = futures::stream::iter(missing)
        .map(|key| async move {
            let entry = read_entry(storage, &key).await;
            (key, entry)
        })
        .buffer_unordered(LOAD_CONCURRENCY)
        .collect()
        .await;
    for (key, entry) in read {
        if let Some(entry) = entry {
            known.insert(key, entry);
        }
    }

    // A digest's entry object and its `.dated` move: the earliest date is the entry, and
    // both go once that is past the prune line.
    let cutoff = now_unix() - PRUNE_TTL_SECS;
    let mut by_digest: HashMap<String, (Vec<String>, DigestEntry)> = HashMap::new();
    let mut unread = 0usize;
    for key in listed {
        match known.remove(&key) {
            Some(entry) => {
                let (keys, earliest) = by_digest
                    .entry(map_key(&entry.registry, &entry.digest))
                    .or_insert_with(|| (Vec::new(), entry.clone()));
                keys.push(key);
                if entry.first_seen < earliest.first_seen {
                    *earliest = entry;
                }
            }
            None => unread += 1,
        }
    }
    let mut entries = HashMap::new();
    let mut stale = Vec::new();
    for (digest, (keys, entry)) in by_digest {
        if entry.first_seen < cutoff {
            stale.extend(keys);
        } else {
            entries.insert(digest, entry);
        }
    }
    if unread > 0 {
        error!(
            unread,
            "Quarantine entries could not be read: the ledger is incomplete until a restart"
        );
    }
    let pruned = stale.len();
    futures::stream::iter(stale)
        .map(|key| async move {
            if let Err(e) = storage.delete(&key).await {
                warn!(key = %key, error = %e, "Failed to delete stale quarantine entry");
            }
        })
        .buffer_unordered(LOAD_CONCURRENCY)
        .collect::<Vec<()>>()
        .await;

    // An object an older release wrote may hold the upstream's userinfo: rewrite every one
    // masked once, then the snapshot says so. ponytail: one put per entry on that start only.
    let mut all_masked = true;
    if !masked {
        let mut failed = 0usize;
        let mut writes = Vec::new();
        for entry in entries.values() {
            match entry_body(entry) {
                Some(body) => writes.push((entry_key(entry), entry.digest.clone(), body)),
                None => failed += 1,
            }
        }
        failed += futures::stream::iter(writes)
            .map(|(key, digest, body)| async move {
                match storage.put_bytes(&key, body).await {
                    Ok(()) => 0,
                    Err(e) => {
                        warn!(digest = %digest, error = %e, "Failed to rewrite quarantine entry masked");
                        1
                    }
                }
            })
            .buffer_unordered(LOAD_CONCURRENCY)
            .collect::<Vec<usize>>()
            .await
            .into_iter()
            .sum::<usize>();
        all_masked = failed == 0;
    }

    let snapshot = Snapshot {
        as_of: now_unix(),
        entries: entries.values().cloned().collect(),
        masked: all_masked,
    };
    match serde_json::to_vec(&snapshot) {
        Ok(body) => {
            if let Err(e) = storage.put(SNAPSHOT_KEY, &body).await {
                warn!(error = %e, "Failed to write quarantine snapshot");
            }
        }
        Err(e) => warn!(error = %e, "Failed to encode quarantine snapshot"),
    }

    info!(
        entries = entries.len(),
        fetched = fetched,
        pruned = pruned,
        "Quarantine store loaded"
    );
    (entries, unread == 0)
}

/// Who a quarantine hold met, for `nora_quarantine_holds_total{client}` and the hold log:
/// - `renovate`: a principal listed in `[curation] renovate_principals`; its tag lookups ask
///   for releases nothing runs yet;
/// - `pull_request`: a workload (OIDC) identity whose subject ends in `:pull_request`, the
///   GitHub Actions subject of a pull request run: CI of a change not merged yet;
/// - `laptop`: a token a person minted through Teleport ([`is_person`]): nothing that runs;
/// - `consumer`: anyone else (a node, CI of a branch, a Teleport bot, a token whose owner is
///   not a Teleport identity, an unauthenticated request).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldClient {
    pub class: &'static str,
    /// The authenticated principal (token owner, htpasswd user, OIDC subject); `None` when
    /// unauthenticated. Logged, never a label.
    pub principal: Option<String>,
}

tokio::task_local! {
    /// The [`HoldClient`] of the request being served ([`hold_client_middleware`]).
    static HOLD_CLIENT: HoldClient;
}

/// Whether a token owner is a person's Teleport identity, `teleport:<username>`. Teleport
/// names the user of a Machine ID bot `bot-<bot name>`, so a host or CI job that mints
/// through one stays a consumer. Owners of other sources (an admin mint, a token minted
/// before the prefix) are not read as people: services hold tokens under such names.
fn is_person(owner: &str) -> bool {
    owner
        .strip_prefix(crate::auth::teleport::TELEPORT_OWNER_PREFIX)
        .is_some_and(|user| !user.is_empty() && !user.starts_with("bot-"))
}

/// Classify a request's principal. `workload` is whether an OIDC JWT admitted it: a token
/// owner or htpasswd name is never read as a pull request subject, nor a JWT subject as a
/// token owner.
pub fn classify_client(principal: Option<&str>, workload: bool, renovate: &[String]) -> HoldClient {
    let principal = principal.filter(|p| *p != "anonymous");
    let class = match principal {
        Some(p) if renovate.iter().any(|r| r == p) => "renovate",
        Some(p) if workload && p.ends_with(":pull_request") => "pull_request",
        Some(p) if !workload && is_person(p) => "laptop",
        _ => "consumer",
    };
    HoldClient {
        class,
        principal: principal.map(String::from),
    }
}

/// The [`HoldClient`] of the current request; `consumer` outside one.
pub fn hold_client() -> HoldClient {
    HOLD_CLIENT.try_with(Clone::clone).unwrap_or(HoldClient {
        class: "consumer",
        principal: None,
    })
}

/// Count one hold in `nora_quarantine_holds_total` under the current request's client class.
pub fn count_hold(registry: &str, outcome: &str) -> HoldClient {
    let client = hold_client();
    crate::metrics::QUARANTINE_HOLDS_TOTAL
        .with_label_values(&[registry, outcome, client.class])
        .inc();
    client
}

/// Runs inside the auth layer: classifies the authenticated principal once per request for
/// every quarantine gate the request reaches.
pub async fn hold_client_middleware(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let client = classify_client(
        request
            .extensions()
            .get::<crate::auth::AuthenticatedUser>()
            .map(|u| u.0.as_str()),
        request
            .extensions()
            .get::<crate::auth::WorkloadIdentity>()
            .is_some(),
        &state.config.curation.renovate_principals,
    );
    HOLD_CLIENT.scope(client, next.run(request)).await
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn storage(tmp: &TempDir) -> Storage {
        Storage::new_local(tmp.path().to_str().unwrap())
    }

    /// Wait for the object `record` writes from a spawned task.
    async fn wait_for(storage: &Storage, key: &str) {
        for _ in 0..500 {
            if storage.stat(key).await.is_some() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{key} was never written");
    }

    fn entry(digest: &str, first_seen: i64) -> DigestEntry {
        DigestEntry {
            registry: "docker".into(),
            digest: digest.into(),
            first_seen,
            upstream: "up".into(),
            written: None,
        }
    }

    #[test]
    fn test_quarantine_mode_from_str() {
        assert_eq!(
            "off".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Off
        );
        assert_eq!(
            "observe".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Observe
        );
        assert_eq!(
            "enforce".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Enforce
        );
        // Case insensitive
        assert_eq!(
            "OBSERVE".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Observe
        );
        assert_eq!(
            "ENFORCE".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Enforce
        );
        assert_eq!(
            "Off".parse::<QuarantineMode>().unwrap(),
            QuarantineMode::Off
        );
    }

    #[test]
    fn test_quarantine_mode_rejects_invalid() {
        assert!("anything".parse::<QuarantineMode>().is_err());
        assert!("eforce".parse::<QuarantineMode>().is_err());
        assert!("enabled".parse::<QuarantineMode>().is_err());
        assert!("on".parse::<QuarantineMode>().is_err());
        assert!("".parse::<QuarantineMode>().is_err());
        // Error message includes valid values
        let err = "typo".parse::<QuarantineMode>().unwrap_err();
        assert!(err.contains("off"), "error should list valid values: {err}");
        assert!(
            err.contains("observe"),
            "error should list valid values: {err}"
        );
        assert!(
            err.contains("enforce"),
            "error should list valid values: {err}"
        );
    }

    #[test]
    fn test_quarantine_mode_display_roundtrip() {
        for mode in [
            QuarantineMode::Off,
            QuarantineMode::Observe,
            QuarantineMode::Enforce,
        ] {
            let s = mode.to_string();
            let parsed: QuarantineMode = s.parse().unwrap();
            assert_eq!(mode, parsed);
        }
    }

    #[test]
    fn test_quarantine_mode_default_is_off() {
        assert_eq!(QuarantineMode::default(), QuarantineMode::Off);
    }

    #[tokio::test]
    async fn test_check_unknown_digest_is_new() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));

        let status = store.check("docker", "sha256:abc123", 86400);
        assert_eq!(status, QuarantineStatus::New);
    }

    #[tokio::test]
    async fn test_record_then_check_pending() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));

        store.record("docker", "sha256:abc123", "registry-1.docker.io", None);

        let status = store.check("docker", "sha256:abc123", 86400);
        match status {
            QuarantineStatus::Pending { remaining_secs } => {
                assert!(remaining_secs > 0);
                assert!(remaining_secs <= 86400);
            }
            other => panic!("Expected Pending, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_record_then_check_mature_zero_ttl() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));

        store.record("docker", "sha256:abc123", "registry-1.docker.io", None);

        // TTL=0 → immediately mature
        let status = store.check("docker", "sha256:abc123", 0);
        assert_eq!(status, QuarantineStatus::Mature);
    }

    #[tokio::test]
    async fn test_unrecorded_digest_is_new() {
        // The ledger tracks proxy-fetched content only. A digest that was never
        // proxy-recorded (e.g. a locally-pushed artifact, which is deliberately not
        // recorded) reads as `New`. The cache-serve gate treats `New` as "serve" and
        // blocks only `Pending`, so a local push is served and can never set the
        // first-seen clock for — or mature — a digest on the proxy path.
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));

        let status = store.check("docker", "sha256:never_seen", 86400);
        assert_eq!(status, QuarantineStatus::New);
    }

    #[tokio::test]
    async fn test_record_idempotent() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));

        let entry1 = store.record("docker", "sha256:abc", "upstream1", None);
        let entry2 = store.record("docker", "sha256:abc", "upstream2", None);

        assert_eq!(entry1.first_seen, entry2.first_seen);
        assert_eq!(entry1.upstream, entry2.upstream);
        assert_eq!(store.len(), 1);
    }

    /// An upstream configured with a credential is written down without it, in memory and in
    /// the ledger file; the rest of its URL is kept.
    #[tokio::test]
    async fn the_ledger_names_an_upstream_without_its_credential() {
        let tmp = TempDir::new().unwrap();
        let st = storage(&tmp);
        let store = DigestStore::empty(st.clone());
        let entry = store.record(
            "npm",
            "sha256:abc",
            "https://ci-user:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz?x=1",
            None,
        );
        let named = "https://***@npm.example/pkg/-/pkg-1.0.0.tgz?x=1";
        assert_eq!(entry.upstream.as_str(), named);
        // Maestra: the ledger is the entry object, then the snapshot a start writes.
        let key = entry_key(&entry);
        wait_for(&st, &key).await;
        let written = String::from_utf8(st.get(&key).await.unwrap().to_vec()).unwrap();
        assert!(written.contains(named), "{written}");
        assert!(
            !written.contains("s3cret") && !written.contains("ci-user"),
            "{written}"
        );
        let reloaded = DigestStore::load(st.clone(), tmp.path().to_str().unwrap()).await;
        assert_eq!(reloaded.len(), 1);
        let snapshot = String::from_utf8(st.get(SNAPSHOT_KEY).await.unwrap().to_vec()).unwrap();
        assert!(snapshot.contains(named), "{snapshot}");
        assert!(!snapshot.contains("s3cret"), "{snapshot}");
    }

    /// A ledger written before the credential was masked loses it on the next start: loading
    /// rewrites the file. Maestra: also the entry objects and the snapshot an older release
    /// wrote (no `masked` in its snapshot), and the rewrite is not repeated after it.
    #[tokio::test]
    async fn a_credential_already_in_the_ledger_is_masked_on_load() {
        let tmp = TempDir::new().unwrap();
        let st = storage(&tmp);
        let ledger = tmp.path().join("quarantine.jsonl");
        let line = serde_json::json!({
            "registry": "npm", "digest": "sha256:abc", "first_seen": now_unix(),
            "upstream": "https://ci-user:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz",
        });
        std::fs::write(&ledger, format!("{line}\n")).unwrap();
        let object = serde_json::json!({
            "registry": "docker", "digest": "sha256:def", "first_seen": now_unix(),
            "upstream": "https://ci-user:s3cret@registry.example/v2/app/manifests/1",
        });
        let object_key = ".nora-quarantine/docker/sha256:def";
        st.put(object_key, object.to_string().as_bytes())
            .await
            .unwrap();
        let old_snapshot = serde_json::json!({ "as_of": 0, "entries": [object] });
        st.put(SNAPSHOT_KEY, old_snapshot.to_string().as_bytes())
            .await
            .unwrap();

        let store = DigestStore::load(st.clone(), tmp.path().to_str().unwrap()).await;
        assert_eq!(store.len(), 2);
        let written = std::fs::read_to_string(&ledger).unwrap();
        assert!(
            written.contains("https://***@npm.example/pkg/-/pkg-1.0.0.tgz"),
            "{written}"
        );
        assert!(
            !written.contains("s3cret") && !written.contains("ci-user"),
            "{written}"
        );
        for key in [object_key, ".nora-quarantine/npm/sha256:abc", SNAPSHOT_KEY] {
            let stored = String::from_utf8(st.get(key).await.unwrap().to_vec()).unwrap();
            assert!(
                !stored.contains("s3cret") && !stored.contains("ci-user"),
                "{key}: {stored}"
            );
        }
        let snapshot: Snapshot =
            serde_json::from_slice(&st.get(SNAPSHOT_KEY).await.unwrap()).unwrap();
        assert!(snapshot.masked);
    }

    #[tokio::test]
    async fn test_registry_isolation() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));

        store.record("docker", "sha256:abc", "docker-upstream", None);
        store.record("npm", "sha256:abc", "npmjs.org", None);

        assert_eq!(store.len(), 2);
    }

    #[tokio::test]
    async fn test_trusted_first_seen_matures_old_release() {
        // #750: when a trusted upstream release date is supplied, the artifact's
        // first_seen is that date — so a package released long ago is immediately
        // Mature (served), not held as "new to this mirror".
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));
        let two_years_ago = now_unix() - 2 * 365 * 86400;

        store.record(
            "pypi",
            "sha256:old",
            "files.pythonhosted.org",
            Some(two_years_ago),
        );
        // 14-day TTL: a 2-year-old release is well past it.
        assert_eq!(
            store.check("pypi", "sha256:old", 14 * 86400),
            QuarantineStatus::Mature
        );

        // A freshly-released artifact (date = now) is still held.
        store.record(
            "pypi",
            "sha256:fresh",
            "files.pythonhosted.org",
            Some(now_unix()),
        );
        assert!(matches!(
            store.check("pypi", "sha256:fresh", 14 * 86400),
            QuarantineStatus::Pending { .. }
        ));

        assert_eq!(store.len(), 2);
    }

    /// A new entry the store could not take is written again once the store answers, and
    /// the ledger's older date found then replaces the one in memory (#1649: a pod started
    /// during R2 403s held hashicorp/vault:2.2.1, pushed 22.10, as new for 21 hours).
    #[tokio::test(start_paused = true)]
    async fn a_refused_persist_is_retried_and_adopts_the_ledger_date() {
        let (st, outage) = crate::test_helpers::outage_storage();
        let ttl = 3 * 86400;
        let old = entry("sha256:old", now_unix() - 30 * 86400);
        st.put(&entry_key(&old), &serde_json::to_vec(&old).unwrap())
            .await
            .unwrap();
        // The pod that could not list the ledger knows nothing of it.
        let store = DigestStore::empty(st.clone());
        outage.begin();
        store.record("docker", "sha256:old", "up", None);
        tokio::time::sleep(PERSIST_RETRY_FIRST / 2).await;
        assert!(matches!(
            store.check("docker", "sha256:old", ttl),
            QuarantineStatus::Pending { .. }
        ));
        outage.end();
        tokio::time::sleep(PERSIST_RETRY_FIRST * 2).await;
        assert_eq!(
            store.check("docker", "sha256:old", ttl),
            QuarantineStatus::Mature,
            "the retry found the stored entry"
        );
    }

    /// A legacy `quarantine.jsonl` is imported into storage at boot.
    #[tokio::test]
    async fn test_persistence_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().to_str().unwrap();
        let jsonl_path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let entries = [
            DigestEntry {
                registry: "docker".into(),
                digest: "sha256:aaa".into(),
                first_seen: now,
                upstream: "upstream1".into(),
                written: None,
            },
            DigestEntry {
                registry: "docker".into(),
                digest: "sha256:bbb".into(),
                first_seen: now,
                upstream: "upstream2".into(),
                written: None,
            },
        ];
        {
            let mut file = std::fs::File::create(&jsonl_path).unwrap();
            for e in &entries {
                writeln!(file, "{}", serde_json::to_string(e).unwrap()).unwrap();
            }
            file.flush().unwrap();
        }

        let store = DigestStore::load(storage(&tmp), path).await;
        assert_eq!(store.len(), 2);
        assert_eq!(
            storage(&tmp)
                .list_internal(ENTRY_PREFIX)
                .await
                .unwrap()
                .len(),
            2
        );

        let status = store.check("docker", "sha256:aaa", 86400);
        assert!(matches!(status, QuarantineStatus::Pending { .. }));
    }

    #[tokio::test]
    async fn test_load_empty_dir() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::load(storage(&tmp), tmp.path().to_str().unwrap()).await;
        assert_eq!(store.len(), 0);
    }

    /// "No record" means something only for a ledger read whole: a failed listing or an
    /// unreadable entry leaves the store serving, and not loaded.
    #[tokio::test]
    async fn only_a_ledger_read_whole_is_loaded() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().to_str().unwrap();
        assert!(DigestStore::load(storage(&tmp), path).await.loaded());

        let (failing, outage) = crate::test_helpers::outage_storage();
        outage.fail_listings_of(ENTRY_PREFIX);
        assert!(!DigestStore::load(failing, path).await.loaded());

        storage(&tmp)
            .put(".nora-quarantine/docker/sha256:bad", b"not json")
            .await
            .unwrap();
        assert!(!DigestStore::load(storage(&tmp), path).await.loaded());
    }

    #[tokio::test(start_paused = true)]
    async fn a_background_load_is_loaded_only_when_read_whole() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().to_str().unwrap();
        let whole = DigestStore::load_in_background(storage(&tmp), path);
        for _ in 0..200 {
            if whole.loaded() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(whole.loaded());

        let (failing, outage) = crate::test_helpers::outage_storage();
        outage.fail_listings_of(ENTRY_PREFIX);
        let partial = DigestStore::load_in_background(failing, path);
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!partial.loaded());
    }

    #[tokio::test]
    async fn test_load_corrupt_file_fail_open() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let valid = serde_json::json!({
            "registry": "docker",
            "digest": "sha256:good",
            "first_seen": now,
            "upstream": "up"
        });
        std::fs::write(&path, format!("not json\n{}\ngarbage\n", valid)).unwrap();

        let store = DigestStore::load(storage(&tmp), tmp.path().to_str().unwrap()).await;
        assert_eq!(store.len(), 1);
    }

    #[tokio::test]
    async fn test_prune_stale_entries() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let old_ts = now - (91 * 24 * 3600); // 91 days — stale
        let fresh_ts = now - (10 * 24 * 3600); // 10 days — kept

        let old = serde_json::json!({
            "registry": "docker", "digest": "sha256:old",
            "first_seen": old_ts, "upstream": "up"
        });
        let fresh = serde_json::json!({
            "registry": "docker", "digest": "sha256:fresh",
            "first_seen": fresh_ts, "upstream": "up"
        });
        std::fs::write(&path, format!("{}\n{}\n", old, fresh)).unwrap();

        let store = DigestStore::load(storage(&tmp), tmp.path().to_str().unwrap()).await;
        assert_eq!(store.len(), 1);

        assert!(matches!(
            store.check("docker", "sha256:fresh", 86400),
            QuarantineStatus::Mature
        ));
        assert_eq!(
            store.check("docker", "sha256:old", 86400),
            QuarantineStatus::New
        );
    }

    /// Write `key` and move its write time `days` back.
    async fn cached_days_ago(tmp: &TempDir, key: &str, days: u64) {
        storage(tmp).put(key, b"artifact").await.unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86400);
        std::fs::File::options()
            .write(true)
            .open(tmp.path().join(key))
            .unwrap()
            .set_modified(then)
            .unwrap();
    }

    async fn cache_gate(store: &DigestStore, tmp: &TempDir, key: &str, digest: &str) -> bool {
        let mode = QuarantineMode::Enforce;
        cache_gate_digest(
            store,
            &storage(tmp),
            key,
            "nuget",
            digest,
            &mode,
            14 * 86400,
            None,
        )
        .await
        .is_some()
    }

    /// R4-C05: the ledger forgets a digest 90 days after its first sight. A copy cached for
    /// longer is not first seen again at the next cache hit: its clock is the day NORA
    /// wrote it, so it is served, on this start and after the next one.
    #[tokio::test]
    async fn a_copy_cached_past_the_prune_line_is_not_held_again() {
        let tmp = TempDir::new().unwrap();
        cached_days_ago(&tmp, "nuget/old.nupkg", 100).await;
        for _restart in 0..2 {
            let store = DigestStore::load(storage(&tmp), "/nonexistent").await;
            assert_eq!(
                store.check("nuget", "sha256:old", 14 * 86400),
                QuarantineStatus::New
            );
            assert!(!cache_gate(&store, &tmp, "nuget/old.nupkg", "sha256:old").await);
            assert_eq!(
                store.check("nuget", "sha256:old", 14 * 86400),
                QuarantineStatus::Mature
            );
        }
        // A date past the prune line is never written: nothing for the next start to prune.
        assert!(storage(&tmp)
            .stat(".nora-quarantine/nuget/sha256:old")
            .await
            .is_none());
    }

    /// The other direction: what the quarantine holds stays held on a cache hit. Bytes that
    /// arrived from the upstream now are recorded now, whatever the age of the object the
    /// cache hit names; and a copy with no record inside the ledger's memory (cached before
    /// the quarantine saw it) counts from now, not from its write time.
    #[tokio::test]
    async fn a_cache_hit_does_not_mature_what_the_quarantine_holds() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));
        let mode = QuarantineMode::Enforce;

        cached_days_ago(&tmp, "nuget/fresh.nupkg", 100).await;
        let fetched = proxy_gate_digest(
            &store,
            "nuget",
            "sha256:fresh",
            &mode,
            14 * 86400,
            "https://upstream.example",
            None,
        )
        .await;
        assert!(fetched.is_some(), "first fetched now: held");
        assert!(
            cache_gate(&store, &tmp, "nuget/fresh.nupkg", "sha256:fresh").await,
            "its record keeps its date: the object's age does not replace it"
        );

        cached_days_ago(&tmp, "nuget/unseen.nupkg", 30).await;
        assert!(
            cache_gate(&store, &tmp, "nuget/unseen.nupkg", "sha256:unseen").await,
            "no record within the ledger's 90 days: counted from now"
        );
        assert!(
            cache_gate(&store, &tmp, "nuget/missing.nupkg", "sha256:missing").await,
            "no object to date it by: counted from now"
        );
        assert!(matches!(
            store.check("nuget", "sha256:unseen", 14 * 86400),
            QuarantineStatus::Pending { .. }
        ));
    }

    /// While the boot-time ledger load runs, an enforcing cache hit on a copy with no record
    /// in memory yet waits for the load: a 403 for a digest the ledger holds as mature would
    /// fail a restore for up to `LOAD_DEADLINE`. Past `LOAD_WAIT` it answers 503 with
    /// Retry-After and records nothing; it is never served unchecked. Observe never waits.
    #[tokio::test(start_paused = true)]
    async fn an_enforcing_cache_hit_waits_for_the_ledger_load() {
        let tmp = TempDir::new().unwrap();
        cached_days_ago(&tmp, "nuget/known.nupkg", 30).await;
        let store = Arc::new(DigestStore::empty(storage(&tmp)));
        let load = store.begin_load(LOAD_WAIT);
        let gate = |mode: QuarantineMode| {
            let (store, st) = (Arc::clone(&store), storage(&tmp));
            async move {
                cache_gate_digest(
                    &store,
                    &st,
                    "nuget/known.nupkg",
                    "nuget",
                    "sha256:known",
                    &mode,
                    14 * 86400,
                    None,
                )
                .await
            }
        };

        let started = tokio::time::Instant::now();
        let resp = gate(QuarantineMode::Enforce)
            .await
            .expect("not served unchecked");
        assert!(started.elapsed() >= LOAD_WAIT, "waited the whole bound");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()[header::RETRY_AFTER],
            LOAD_RETRY_AFTER_SECS.to_string()
        );
        assert!(store.is_empty(), "a 503 records nothing");

        let started = tokio::time::Instant::now();
        assert!(gate(QuarantineMode::Observe).await.is_none());
        assert_eq!(
            started.elapsed(),
            std::time::Duration::ZERO,
            "observe waits for nothing"
        );
        store.entries.write().clear();

        let pending = tokio::spawn(gate(QuarantineMode::Enforce));
        tokio::time::sleep(LOAD_WAIT / 2).await;
        assert!(!pending.is_finished(), "waits for the load");
        let mut known = entry("sha256:known", now_unix() - 30 * 86400);
        known.registry = "nuget".into();
        store
            .entries
            .write()
            .insert(map_key("nuget", "sha256:known"), known);
        load.cancel();
        assert!(
            pending.await.unwrap().is_none(),
            "the ledger's date serves it"
        );
    }

    /// The proxy path the same: bytes fetched now whose digest the loading ledger may hold as
    /// mature (a copy GC deleted, an uncached blob of an old image) wait for the load and get
    /// 503 past the bound, never a 403. A trusted date past the TTL needs no ledger.
    #[tokio::test(start_paused = true)]
    async fn an_enforcing_proxy_fetch_waits_for_the_ledger_load() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(DigestStore::empty(storage(&tmp)));
        let load = store.begin_load(LOAD_WAIT);
        let ttl = 14 * 86400;
        let gate = |mode: QuarantineMode, digest: &'static str, trusted: Option<i64>| {
            let store = Arc::clone(&store);
            async move { proxy_gate_digest(&store, "nuget", digest, &mode, ttl, "up", trusted).await }
        };

        let started = tokio::time::Instant::now();
        let resp = gate(QuarantineMode::Enforce, "sha256:known", None)
            .await
            .expect("not served unchecked");
        assert!(started.elapsed() >= LOAD_WAIT, "waited the whole bound");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
        assert!(store.is_empty(), "a 503 records nothing");

        let started = tokio::time::Instant::now();
        let old = now_unix() - 30 * 86400;
        assert!(gate(QuarantineMode::Enforce, "sha256:dated", Some(old))
            .await
            .is_none());
        assert!(gate(QuarantineMode::Observe, "sha256:seen", None)
            .await
            .is_none());
        assert_eq!(
            started.elapsed(),
            std::time::Duration::ZERO,
            "neither waits"
        );

        let pending = tokio::spawn(gate(QuarantineMode::Enforce, "sha256:known", None));
        tokio::time::sleep(LOAD_WAIT / 2).await;
        assert!(!pending.is_finished(), "waits for the load");
        let mut known = entry("sha256:known", old);
        known.registry = "nuget".into();
        store
            .entries
            .write()
            .insert(map_key("nuget", "sha256:known"), known);
        load.cancel();
        assert!(
            pending.await.unwrap().is_none(),
            "the ledger's date serves it"
        );
    }

    /// A load that ended without the whole ledger leaves digests with no record in memory
    /// that the ledger holds. An enforcing gate reads that digest's own entry, once: found,
    /// its date decides and stays in memory; missing, the digest is new as before; a store
    /// that cannot answer is a 503 with Retry-After, never a 403 and never the artifact.
    /// An observing gate reads nothing (its record's write reads the stored entry back).
    #[tokio::test(start_paused = true)]
    async fn an_incomplete_ledger_reads_the_digest_entry() {
        let (st, ops) = crate::test_helpers::op_counting_storage();
        let old = now_unix() - 30 * 86400;
        let mut known = entry("sha256:known", old);
        known.registry = "nuget".into();
        st.put(&entry_key(&known), &entry_body(&known).unwrap())
            .await
            .unwrap();
        let store = DigestStore::empty(st.clone());
        store.set_loaded(false);
        let ttl = 14 * 86400;
        let gate = |mode: QuarantineMode, digest: &'static str| {
            let store = &store;
            async move { proxy_gate_digest(store, "nuget", digest, &mode, ttl, "up", None).await }
        };
        let key = ".nora-quarantine/nuget/sha256:known";

        ops.reset();
        assert!(gate(QuarantineMode::Observe, "sha256:known")
            .await
            .is_none());
        assert_eq!(ops.calls("get", key), 0, "the observing gate reads nothing");
        // Its record() writes the digest from a spawned task, which finds the stored object
        // and reads it back for the ledger's date. Counted with the enforcing gate below,
        // that read made "read once" fail whenever the task ran first (CI on 16.11.2026).
        // The paused clock moves only while no task or blocking hash runs.
        for _ in 0..500 {
            if store.check("nuget", "sha256:known", ttl) == QuarantineStatus::Mature {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            store.check("nuget", "sha256:known", ttl),
            QuarantineStatus::Mature,
            "the record adopts the stored date"
        );
        assert_eq!(ops.calls("get", key), 1, "by one read of the stored entry");
        ops.reset();
        store.entries.write().clear();

        assert!(
            gate(QuarantineMode::Enforce, "sha256:known")
                .await
                .is_none(),
            "the stored date serves it"
        );
        assert_eq!(
            store.check("nuget", "sha256:known", ttl),
            QuarantineStatus::Mature
        );
        assert!(gate(QuarantineMode::Enforce, "sha256:known")
            .await
            .is_none());
        assert_eq!(ops.calls("get", key), 1, "read once, then from memory");

        let resp = gate(QuarantineMode::Enforce, "sha256:unseen")
            .await
            .expect("no entry: held as before");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// The same read on a store that does not answer: 503 with Retry-After, nothing recorded.
    #[tokio::test(start_paused = true)]
    async fn an_unreadable_entry_of_an_incomplete_ledger_is_a_503() {
        let (st, outage) = crate::test_helpers::outage_storage();
        let store = DigestStore::empty(st);
        store.set_loaded(false);
        outage.fail_reads_of("sha256:broken");
        let resp = proxy_gate_digest(
            &store,
            "nuget",
            "sha256:broken",
            &QuarantineMode::Enforce,
            14 * 86400,
            "up",
            None,
        )
        .await
        .expect("never served unchecked");
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()[header::RETRY_AFTER],
            LOAD_RETRY_AFTER_SECS.to_string()
        );
        assert!(store.is_empty(), "a 503 records nothing");
    }

    /// A background load signals its end, so a waiting cache hit is released.
    #[tokio::test]
    async fn a_background_load_releases_the_cache_gate_when_it_ends() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::load_in_background(storage(&tmp), "/nonexistent");
        assert!(store.wait_for_load().await);
        assert!(store.loaded());
        assert!(DigestStore::empty(storage(&tmp)).wait_for_load().await);
    }

    #[test]
    fn test_quarantine_status_header_values() {
        assert_eq!(QuarantineStatus::New.header_value(), "new");
        assert_eq!(
            QuarantineStatus::Pending {
                remaining_secs: 100
            }
            .header_value(),
            "pending"
        );
        assert_eq!(QuarantineStatus::Mature.header_value(), "mature");
    }

    #[tokio::test]
    async fn test_import_keeps_one_object_per_digest() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("quarantine.jsonl");

        let now = now_unix();
        let first = serde_json::json!({
            "registry": "docker", "digest": "sha256:dup",
            "first_seen": now - 100, "upstream": "up"
        });
        let later = serde_json::json!({
            "registry": "docker", "digest": "sha256:dup",
            "first_seen": now, "upstream": "up"
        });
        std::fs::write(&path, format!("{}\n{}\n{}\n", first, later, later)).unwrap();

        let store = DigestStore::load(storage(&tmp), tmp.path().to_str().unwrap()).await;
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.record("docker", "sha256:dup", "x", None).first_seen,
            now - 100,
            "the first line of a digest wins"
        );
        assert_eq!(
            storage(&tmp)
                .list_internal(ENTRY_PREFIX)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    /// (a) A recorded entry outlives the process: a store loaded later over the same
    /// storage holds it with the same first-seen.
    #[tokio::test]
    async fn test_record_survives_a_new_store() {
        let tmp = TempDir::new().unwrap();
        let first_seen = now_unix() - 3600;
        let store = DigestStore::empty(storage(&tmp));
        store.record("npm", "sha256:aa", "registry.npmjs.org", Some(first_seen));
        wait_for(&storage(&tmp), ".nora-quarantine/npm/sha256:aa").await;
        drop(store);

        let reloaded = DigestStore::load(storage(&tmp), "/nonexistent").await;
        assert_eq!(reloaded.len(), 1);
        assert_eq!(
            reloaded
                .record("npm", "sha256:aa", "other", None)
                .first_seen,
            first_seen
        );
        // A third start reads it from the snapshot the second one wrote.
        assert!(storage(&tmp).stat(SNAPSHOT_KEY).await.is_some());
        let third = DigestStore::load(storage(&tmp), "/nonexistent").await;
        assert_eq!(
            third.record("npm", "sha256:aa", "other", None).first_seen,
            first_seen
        );
    }

    /// A registry date found after NORA's own clock started a digest outlives the process,
    /// also once a boot snapshot holds the clock's date (#1649); one past the prune line
    /// leaves no record, as a digest recorded with it has none.
    #[tokio::test]
    async fn a_backdate_survives_a_restart() {
        let tmp = TempDir::new().unwrap();
        let now = now_unix();
        let store = DigestStore::empty(storage(&tmp));
        for digest in ["sha256:aa", "sha256:bb"] {
            store.record("docker", digest, "up", None);
            wait_for(&storage(&tmp), &format!(".nora-quarantine/docker/{digest}")).await;
        }
        let booted = DigestStore::load(storage(&tmp), "/nonexistent").await;
        assert!(storage(&tmp).stat(SNAPSHOT_KEY).await.is_some());
        drop(booted);

        let dated = now - 30 * 86400;
        let moved = store.backdate("docker", "sha256:aa", dated, true).unwrap();
        assert_eq!(moved.first_seen, dated);
        let long_ago = now - PRUNE_TTL_SECS - 86400;
        store.backdate("docker", "sha256:bb", long_ago, true);
        for digest in ["sha256:aa", "sha256:bb"] {
            wait_for(
                &storage(&tmp),
                &format!(".nora-quarantine/docker/{digest}.dated"),
            )
            .await;
        }

        let reloaded = DigestStore::load(storage(&tmp), "/nonexistent").await;
        assert_eq!(
            reloaded.check("docker", "sha256:aa", 3 * 86400),
            QuarantineStatus::Mature
        );
        assert_eq!(
            reloaded.check("docker", "sha256:bb", 3 * 86400),
            QuarantineStatus::New
        );
        assert!(storage(&tmp)
            .stat(".nora-quarantine/docker/sha256:bb")
            .await
            .is_none());
        // The next start reads the date from its snapshot and the object again.
        let third = DigestStore::load(storage(&tmp), "/nonexistent").await;
        assert_eq!(
            third.record("docker", "sha256:aa", "up", None).first_seen,
            dated
        );
    }

    /// A move that is not persisted (an admitted manifest's children) stays in memory.
    #[tokio::test]
    async fn a_memory_backdate_writes_nothing() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));
        let holders = store.storage.holders();
        store.record("docker", "sha256:aa", "up", None);
        wait_for(&storage(&tmp), ".nora-quarantine/docker/sha256:aa").await;
        store.backdate("docker", "sha256:aa", 1, false);
        // Every write the store started has ended: a persisted move would be on disk.
        crate::test_helpers::background_writes_done(&store.storage, holders).await;
        assert!(storage(&tmp)
            .stat(".nora-quarantine/docker/sha256:aa.dated")
            .await
            .is_none());
    }

    /// Two replicas record the same digest: the first object wins, and the
    /// second replica adopts its first-seen.
    #[tokio::test]
    async fn test_second_writer_adopts_the_stored_first_seen() {
        let tmp = TempDir::new().unwrap();
        let early = now_unix() - 5 * 86400;
        let a = DigestStore::empty(storage(&tmp));
        a.record("docker", "sha256:bb", "up", Some(early));
        wait_for(&storage(&tmp), ".nora-quarantine/docker/sha256:bb").await;

        let b = DigestStore::empty(storage(&tmp));
        b.record("docker", "sha256:bb", "up", None);
        for _ in 0..500 {
            if b.check("docker", "sha256:bb", 86400) == QuarantineStatus::Mature {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the second store never adopted the stored first-seen");
    }

    /// (b) The boot import runs at every start: a second run writes nothing and
    /// the original first-seen stays, also after a later re-recording.
    #[tokio::test]
    async fn test_boot_import_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_str().unwrap();
        let original = now_unix() - 2 * 86400;
        std::fs::write(
            tmp.path().join(LEDGER_FILE),
            format!(
                "{}\n",
                serde_json::to_string(&entry("sha256:cc", original)).unwrap()
            ),
        )
        .unwrap();

        let first = DigestStore::load(storage(&tmp), dir).await;
        assert_eq!(first.len(), 1);
        drop(first);
        let second = DigestStore::load(storage(&tmp), dir).await;
        assert_eq!(second.len(), 1);
        assert_eq!(
            second.record("docker", "sha256:cc", "x", None).first_seen,
            original
        );
        assert_eq!(
            storage(&tmp).list_internal(ENTRY_PREFIX).await.unwrap(),
            vec![".nora-quarantine/docker/sha256:cc".to_string()]
        );

        // Not even a conditional write: the key is listed already.
        let listed = list_entries(&storage(&tmp)).await.unwrap();
        let data = std::fs::read(tmp.path().join(LEDGER_FILE)).unwrap();
        let (written, present, failed) = import_jsonl(&storage(&tmp), &data, &listed, false).await;
        assert_eq!((written.len(), present, failed), (0, 1, 0));
        // Without the listing, put_if_absent keeps the stored object.
        let newer = entry("sha256:cc", now_unix());
        let line = serde_json::to_vec(&newer).unwrap();
        let (written, present, _) =
            import_jsonl(&storage(&tmp), &line, &HashSet::new(), false).await;
        assert_eq!((written.len(), present), (0, 1));
        let stored = read_entry(&storage(&tmp), ".nora-quarantine/docker/sha256:cc").await;
        assert_eq!(stored.unwrap().first_seen, original);
    }

    /// (c) A start prunes entries past 90 days: the object goes, and so does the
    /// snapshot line.
    #[tokio::test]
    async fn test_prune_deletes_object_and_snapshot_omits_it() {
        let tmp = TempDir::new().unwrap();
        let st = storage(&tmp);
        let now = now_unix();
        for e in [
            entry("sha256:old", now - 91 * 86400),
            entry("sha256:new", now),
        ] {
            st.put(&entry_key(&e), &serde_json::to_vec(&e).unwrap())
                .await
                .unwrap();
        }

        let store = DigestStore::load(st.clone(), "/nonexistent").await;
        assert_eq!(store.len(), 1);
        assert!(st
            .stat(".nora-quarantine/docker/sha256:old")
            .await
            .is_none());
        assert!(st
            .stat(".nora-quarantine/docker/sha256:new")
            .await
            .is_some());
        let snapshot: Snapshot =
            serde_json::from_slice(&st.get(SNAPSHOT_KEY).await.unwrap()).unwrap();
        let digests: Vec<_> = snapshot.entries.iter().map(|e| e.digest.as_str()).collect();
        assert_eq!(digests, vec!["sha256:new"]);
    }

    #[tokio::test]
    async fn test_empty_store_is_empty() {
        let tmp = TempDir::new().unwrap();
        let store = DigestStore::empty(storage(&tmp));
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn test_digest_entry_serialization() {
        let entry = DigestEntry {
            registry: "docker".to_string(),
            digest: "sha256:abc".to_string(),
            first_seen: 1700000000,
            upstream: "registry-1.docker.io".into(),
            written: None,
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert!(json.contains("\"registry\":\"docker\""));
        assert!(json.contains("\"first_seen\":1700000000"));

        let parsed: DigestEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.digest, "sha256:abc");
    }

    /// Every line of an old ledger loses its credential on load, not only the first: the
    /// rewrite keeps none of the users or passwords any line carried.
    #[tokio::test]
    async fn every_credential_already_in_the_ledger_is_masked_on_load() {
        let tmp = TempDir::new().unwrap();
        let ledger = tmp.path().join("quarantine.jsonl");
        let now = now_unix();
        let mut text = String::new();
        for (digest, user) in [("sha256:aaa", "first-user"), ("sha256:bbb", "second-user")] {
            let line = serde_json::json!({
                "registry": "npm", "digest": digest, "first_seen": now,
                "upstream": format!("https://{user}:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz"),
            });
            text.push_str(&format!("{line}\n"));
        }
        std::fs::write(&ledger, text).unwrap();
        let st = storage(&tmp);
        let store = DigestStore::load(st.clone(), tmp.path().to_str().unwrap()).await;
        assert_eq!(store.len(), 2);
        let written = std::fs::read_to_string(&ledger).unwrap();
        assert!(!written.contains("s3cret"), "{written}");
        assert!(!written.contains("-user"), "{written}");
        for key in st.list_internal(ENTRY_PREFIX).await.unwrap() {
            let stored = String::from_utf8(st.get(&key).await.unwrap().to_vec()).unwrap();
            assert!(
                !stored.contains("s3cret") && !stored.contains("-user"),
                "{key}: {stored}"
            );
        }
    }
    /// Each line of a ledger is loaded as the log has its URL, whatever the lines around it
    /// hold: userinfo masked up to its last `@`, a URL without userinfo kept as it is; the
    /// rewritten file and a new record alike.
    #[tokio::test]
    async fn every_ledger_line_is_loaded_with_its_upstream_masked() {
        let rows = [
            (
                "sha256:a1",
                "https://ci-user:s3cret@npm.example/pkg/-/pkg-1.0.0.tgz",
                "https://***@npm.example/pkg/-/pkg-1.0.0.tgz",
            ),
            (
                "sha256:a2",
                "https://npm.example/pkg/-/pkg-2.0.0.tgz",
                "https://npm.example/pkg/-/pkg-2.0.0.tgz",
            ),
            (
                "sha256:a3",
                "https://ci-user:p@ss@w0rd@npm.example/pkg",
                "https://***@npm.example/pkg",
            ),
            ("sha256:a4", "registry-1.docker.io", "registry-1.docker.io"),
            (
                "sha256:a5",
                "http://only-user@127.0.0.1:4873/pkg",
                "http://***@127.0.0.1:4873/pkg",
            ),
            (
                "sha256:a6",
                "https://second:s3cret@npm.example/x?q=a@b",
                "https://***@npm.example/x?q=a@b",
            ),
        ];
        let secrets = ["s3cret", "ci-user", "p@ss", "w0rd", "only-user", "second"];
        let now = now_unix();
        for reversed in [false, true] {
            let mut lines: Vec<_> = rows.iter().collect();
            if reversed {
                lines.reverse();
            }
            let tmp = TempDir::new().unwrap();
            let ledger = tmp.path().join("quarantine.jsonl");
            let text: String = lines
                .iter()
                .map(|(digest, upstream, _)| {
                    let line = serde_json::json!({
                        "registry": "npm", "digest": digest, "first_seen": now,
                        "upstream": upstream,
                    });
                    format!("{line}\n")
                })
                .collect();
            std::fs::write(&ledger, text).unwrap();
            let store = DigestStore::load(storage(&tmp), tmp.path().to_str().unwrap()).await;
            assert_eq!(store.len(), rows.len());
            for (digest, upstream, recorded) in rows {
                // A digest already recorded answers its entry as loaded.
                let entry = store.record("npm", digest, "unused", None);
                assert_eq!(
                    entry.upstream.as_str(),
                    recorded,
                    "{upstream}, reversed: {reversed}"
                );
            }
            let written = std::fs::read_to_string(&ledger).unwrap();
            for secret in secrets {
                assert!(!written.contains(secret), "{secret} in {written}");
            }
            for (_, upstream, _) in rows {
                let entry = store.record("npm", &format!("new:{upstream}"), upstream, None);
                for secret in secrets {
                    assert!(!entry.upstream.as_str().contains(secret), "{entry:?}");
                }
            }
        }
    }

    #[test]
    fn a_hold_is_classed_by_who_asked() {
        let renovate = vec!["renovate-bot".to_string()];
        let class = |p: Option<&str>, workload| classify_client(p, workload, &renovate);
        assert_eq!(
            class(Some("renovate-bot"), false),
            HoldClient {
                class: "renovate",
                principal: Some("renovate-bot".into())
            }
        );
        assert_eq!(
            class(Some("repo:myorg/app:pull_request"), true).class,
            "pull_request"
        );
        // A person's Teleport identity.
        assert_eq!(
            class(Some("teleport:alice"), false),
            HoldClient {
                class: "laptop",
                principal: Some("teleport:alice".into())
            }
        );
        // `renovate_principals` wins over it.
        let renovate_person = vec!["teleport:alice".to_string()];
        assert_eq!(
            classify_client(Some("teleport:alice"), false, &renovate_person).class,
            "renovate"
        );
        // Consumers: Teleport bots (hosts, CI), an OIDC subject spelled like a person, other
        // workloads, owners that are not Teleport identities.
        for (principal, workload) in [
            ("teleport:bot-asbo-ro", false),
            ("teleport:", false),
            ("teleport:alice", true),
            ("repo:myorg/app:ref:refs/heads/main", true),
            ("owner:team:project:web:environment:production", true),
            ("spiffe://teleport.example.com/svc/indexer", true),
            ("alice", false),
            ("bot-asbo-ro", false),
            ("admin", false),
        ] {
            assert_eq!(
                class(Some(principal), workload).class,
                "consumer",
                "{principal}"
            );
        }
        // Only a JWT subject says pull request: a token owner of that spelling does not.
        assert_eq!(
            class(Some("repo:myorg/app:pull_request"), false).class,
            "consumer"
        );
        // Unauthenticated, however the principal is spelled.
        assert_eq!(
            class(None, false),
            HoldClient {
                class: "consumer",
                principal: None
            }
        );
        let anonymous = vec!["anonymous".to_string()];
        assert_eq!(
            classify_client(Some("anonymous"), false, &anonymous),
            HoldClient {
                class: "consumer",
                principal: None
            }
        );
        // Outside a request.
        assert_eq!(hold_client().class, "consumer");
    }

    /// The ledger line and the snapshot keep the bytes NORA wrote before its dates left chrono
    /// (1.4.6 sync head): whole unix seconds, and an old line reads back to the same instants.
    #[test]
    fn a_ledger_line_and_snapshot_keep_their_stored_spelling() {
        let entry = DigestEntry {
            registry: "docker".into(),
            digest: "sha256:aa".into(),
            first_seen: 1_700_000_000,
            upstream: RecordedUrl::new("https://registry-1.docker.io"),
            written: Some(1_699_999_000),
        };
        let line = r#"{"registry":"docker","digest":"sha256:aa","first_seen":1700000000,"upstream":"https://registry-1.docker.io","written":1699999000}"#;
        assert_eq!(serde_json::to_string(&entry).unwrap(), line);
        let read: DigestEntry = serde_json::from_str(line).unwrap();
        assert_eq!(
            (read.first_seen, read.written),
            (1_700_000_000, Some(1_699_999_000))
        );
        let unwritten: DigestEntry = serde_json::from_str(
            r#"{"registry":"npm","digest":"sha256:bb","first_seen":0,"upstream":""}"#,
        )
        .unwrap();
        assert_eq!((unwritten.first_seen, unwritten.written), (0, None));

        let snapshot = Snapshot {
            as_of: 1_700_000_001,
            entries: vec![entry],
            masked: true,
        };
        let stored = format!(r#"{{"as_of":1700000001,"entries":[{line}],"masked":true}}"#);
        assert_eq!(serde_json::to_string(&snapshot).unwrap(), stored);
        let read: Snapshot = serde_json::from_str(&stored).unwrap();
        assert_eq!(
            (read.as_of, read.entries[0].first_seen),
            (1_700_000_001, 1_700_000_000)
        );
    }
}
