//! Garbage Collection — orphan detection for all registries.
//!
//! Mark-and-sweep approach:
//! 1. Collect candidate keys (blobs, checksums) per registry
//! 2. Determine which are referenced by parent artifacts
//! 3. Unreferenced = orphans → delete (or dry-run report)
//!
//! Registry-specific strategies:
//! - **Docker**: blobs not referenced by any manifest (config/layers/manifests)
//! - **Maven/npm/PyPI**: checksum sidecar files (.md5/.sha1/.sha256/.sha512)
//!   without a corresponding primary artifact
//! - **Go**: incomplete versions (missing .info or .zip from the expected set)
//! - **Cargo**: cross-check between index entries and .crate files
//! - **Raw**: no orphan detection (no version/reference model)

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use prometheus::{
    register_histogram, register_int_counter, register_int_gauge, Histogram, IntCounter, IntGauge,
};
use tracing::{info, warn};

use crate::storage::{FileMeta, Storage};
use crate::validation::ends_with_ci;
use crate::PublishLocks;

// ============================================================================
// Prometheus metrics
// ============================================================================

pub static GC_BLOBS_REMOVED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_blobs_removed_total",
        "Total orphaned blobs/files removed by GC"
    )
    .expect("gc_blobs_removed metric")
});

pub static GC_BYTES_FREED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!("nora_gc_bytes_freed_total", "Total bytes freed by GC")
        .expect("gc_bytes_freed metric")
});

pub static GC_DURATION: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!(
        "nora_gc_duration_seconds",
        "Duration of GC runs in seconds",
        vec![0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, 300.0]
    )
    .expect("gc_duration metric")
});

pub static GC_LAST_RUN: LazyLock<IntGauge> = LazyLock::new(|| {
    register_int_gauge!(
        "nora_gc_last_run_timestamp",
        "Unix timestamp of last GC run"
    )
    .expect("gc_last_run metric")
});

pub static GC_METADATA_PHANTOMS: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_metadata_phantoms_total",
        "Total phantom version entries cleaned from metadata"
    )
    .expect("gc_metadata_phantoms metric")
});

pub static GC_PROXY_CACHE_EVICTED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_proxy_cache_evicted_total",
        "Total proxy-cached files evicted by size-based GC"
    )
    .expect("gc_proxy_cache_evicted metric")
});

pub static GC_PROXY_CACHE_BYTES_FREED: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_proxy_cache_bytes_freed_total",
        "Total bytes freed by proxy-cache eviction"
    )
    .expect("gc_proxy_cache_bytes_freed metric")
});

pub static GC_STAT_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_stat_failures_total",
        "Orphans GC could not stat (kept, age unknown) — nonzero means GC may be unable to reclaim space; alert on it"
    )
    .expect("gc_stat_failures metric")
});

pub static GC_DOCKER_MARK_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_docker_mark_failures_total",
        "Docker GC sweeps skipped because manifest reachability could not be established"
    )
    .expect("gc_docker_mark_failures metric")
});

pub static GC_LIST_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_list_failures_total",
        "Listings GC could not read; everything they cover was kept for the pass. Nonzero means GC is not reclaiming that space; alert on it"
    )
    .expect("gc_list_failures metric")
});

pub static GC_DELETE_FAILURES: LazyLock<IntCounter> = LazyLock::new(|| {
    register_int_counter!(
        "nora_gc_delete_failures_total",
        "Deletes GC or proxy-cache eviction attempted that the store refused; the object is still there"
    )
    .expect("gc_delete_failures metric")
});

/// A listing GC decides from, with the size and time the listing itself carries. `None` when
/// the store could not answer: the caller then keeps everything under `prefix` (fail-closed),
/// and the failure is counted in `nora_gc_list_failures_total`.
type Listed = Option<Vec<(String, crate::storage::FileMeta)>>;

async fn gc_list_meta(storage: &Storage, prefix: &str) -> Listed {
    match storage.list_with_meta(prefix).await {
        Ok(entries) => Some(entries),
        Err(e) => {
            tracing::error!("GC: listing {prefix} failed, keeping what it covers: {e}");
            GC_LIST_FAILURES.inc();
            None
        }
    }
}

/// [`gc_list_meta`] for a walk that needs only the keys; a failed listing is empty.
async fn gc_list(storage: &Storage, prefix: &str) -> Vec<String> {
    storage.list(prefix).await.unwrap_or_else(|e| {
        tracing::error!("GC: listing {prefix} failed, keeping what it covers: {e}");
        GC_LIST_FAILURES.inc();
        Vec::new()
    })
}

// ============================================================================
// Blobs a client was just told exist (R4-C06)
// ============================================================================

/// Docker blob keys a `HEAD` or a mount confirmed to a client, with the time. A client told
/// "this layer exists" skips its upload and references the layer from a manifest it has not
/// pushed yet, so to GC the blob is as live as one written at that moment: the sweep treats a
/// confirmation younger than `grace_secs` like an mtime younger than it. In memory, so it
/// covers one process; a sweep in another one (a second replica, the other pod of a rollout,
/// `nora gc --apply`) is held off by the storage handshake ([`durably_confirmed`]).
static CONFIRMED_BLOBS: LazyLock<parking_lot::Mutex<HashMap<String, Instant>>> =
    LazyLock::new(Default::default);

/// Storage half of a confirmation (A030): `<prefix><key>` says a client was told `key` exists.
/// A sweep in any process skips a blob whose marker is younger than the grace.
const GC_CONFIRMED_PREFIX: &str = ".nora-gc-confirmed/";
/// `<prefix><key>` says a sweep is about to delete `key`: a confirmation that sees it answers
/// "absent".
pub(crate) const GC_DELETING_PREFIX: &str = ".nora-gc-deleting/";
/// An intent older than this is a crashed sweep's: confirmations ignore it, and a sweep that
/// took half of it between its intent and its delete keeps the blob.
const GC_INTENT_TTL_SECS: u64 = 300;

/// Keys whose storage confirmation this process wrote, with the time: one write per key per
/// half grace, which keeps the marker younger than the grace for every sweep that reads it.
static MARKED_BLOBS: LazyLock<parking_lot::Mutex<HashMap<String, Instant>>> =
    LazyLock::new(Default::default);

/// The first of `keys` that exists, with its metadata.
async fn stat_first<'k>(storage: &Storage, keys: &[&'k str]) -> Option<(&'k str, FileMeta)> {
    for key in keys {
        if let Some(meta) = storage.stat(key).await {
            return Some((key, meta));
        }
    }
    None
}

/// The cross-process half of [`confirm_blob`] for `key`. Write the
/// confirmation marker first, then look for a sweep's intent, then at the blob again; the
/// sweep writes its intent first, then reads the marker. On a strongly consistent store one of
/// the two sees the other: the sweep keeps the blob, or this answers "absent" and the client
/// uploads the layer or its push is refused. A blob of any age is marked: an explicit blob
/// `DELETE` in another process ignores the age, and refuses a marked blob (R57).
async fn durably_confirmed(storage: &Storage, key: &str, grace_secs: u64) -> bool {
    let marked = MARKED_BLOBS.lock().get(key).copied();
    if marked.is_some_and(|at| at.elapsed().as_secs() < grace_secs / 2) {
        return true;
    }
    let at = Instant::now();
    let marker = format!("{GC_CONFIRMED_PREFIX}{key}");
    if let Err(e) = storage
        .put(&marker, now_unix_secs().to_string().as_bytes())
        .await
    {
        warn!("GC: cannot record the confirmation of {key}, answering absent: {e}");
        return false;
    }
    match marker_written(storage, &format!("{GC_DELETING_PREFIX}{key}")).await {
        Ok(Some(at)) if now_unix_secs().saturating_sub(at) < GC_INTENT_TTL_SECS => return false,
        Ok(_) => {}
        Err(e) => {
            warn!("GC: cannot read the delete intent of {key}, answering absent: {e}");
            return false;
        }
    }
    if storage.stat(key).await.is_none() {
        return false;
    }
    MARKED_BLOBS.lock().insert(key.to_string(), at);
    true
}

/// The existence check behind a blob `HEAD`, a mount or a manifest push: the first of `keys`
/// that exists, so that the GC sweep cannot delete a blob the client is told exists. Each key
/// is recorded under its publish lock BEFORE the check: the sweep of this process deletes under
/// the same lock, so it either sees the record and keeps the blob, or has already deleted it
/// and the check answers "absent". A sweep in another process is held off by the storage
/// handshake ([`durably_confirmed`]). A key that turns out absent is forgotten again, so the
/// set holds only existing blobs, and the maintenance tick drops records older than the grace
/// ([`forget_old_confirmations`]). With `gc.enabled` off nothing is recorded, so a
/// `nora gc --apply` beside such a server is not safe.
pub(crate) async fn confirm_blob(
    gc: &crate::config::GcConfig,
    storage: &Storage,
    publish_locks: &PublishLocks,
    keys: &[&str],
) -> Option<FileMeta> {
    if !gc.enabled {
        return stat_first(storage, keys).await.map(|(_, meta)| meta);
    }
    let at = Instant::now();
    let mut first: Vec<&str> = Vec::new();
    for key in keys {
        let lock = crate::acquire_publish_lock(publish_locks, key);
        let _guard = lock.lock().await;
        if CONFIRMED_BLOBS.lock().insert(key.to_string(), at).is_none() {
            first.push(key);
        }
    }
    let found = match stat_first(storage, keys).await {
        Some((key, meta)) if durably_confirmed(storage, key, gc.grace_secs).await => Some(meta),
        _ => None,
    };
    if found.is_none() {
        // Forget only what this call recorded for the first time and nobody refreshed since.
        // `None` is also what a failed stat answers: it must not take away the confirmation
        // an earlier or a concurrent request gave a client.
        let mut confirmed = CONFIRMED_BLOBS.lock();
        for key in first {
            if confirmed.get(key) == Some(&at) {
                confirmed.remove(key);
            }
        }
    }
    found
}

/// The artifact an orphan sidecar belongs to (checksum, npm `.meta`, npm provenance), for the
/// last look before its delete.
fn sidecar_primary(key: &str) -> Option<&str> {
    if let Some(primary) = crate::registry::npm::origin_primary(key) {
        return Some(primary);
    }
    let packages = ["maven/", "npm/", "pypi/"];
    if packages.iter().any(|p| key.starts_with(p)) && is_orphanable_sidecar(key) {
        return primary_key_for_sidecar(key);
    }
    None
}

/// Drop the confirmations older than `grace_secs`: the sweep no longer honours them.
pub(crate) fn forget_old_confirmations(grace_secs: u64) {
    CONFIRMED_BLOBS
        .lock()
        .retain(|_, at| at.elapsed().as_secs() < grace_secs);
    MARKED_BLOBS
        .lock()
        .retain(|_, at| at.elapsed().as_secs() < grace_secs / 2);
}

/// When the handshake marker `marker` was written: `None` when it is absent, an error when the
/// store does not answer (R36). `stat` finds nothing on a failed read too, so a read decides,
/// as in [`eviction_pending`]; one the read finds counts as written now, which keeps the blob
/// on both sides of the handshake.
async fn marker_written(
    storage: &Storage,
    marker: &str,
) -> Result<Option<u64>, crate::storage::StorageError> {
    if let Some(meta) = storage.stat(marker).await {
        return Ok(Some(meta.modified));
    }
    match storage.get(marker).await {
        Err(crate::storage::StorageError::NotFound) => Ok(None),
        Err(e) => Err(e),
        Ok(_) => Ok(Some(now_unix_secs())),
    }
}

/// The sweep half of the handshake (see [`durably_confirmed`]) for a Docker blob, called
/// under its publish lock after the deleter wrote its [`Intent`]: whether a client in any
/// process was told within the grace that it exists. A confirmation the store does not answer
/// for is an error, which keeps the blob.
async fn confirmed_in_storage(
    storage: &Storage,
    key: &str,
    grace_secs: u64,
) -> Result<bool, crate::storage::StorageError> {
    let at = marker_written(storage, &format!("{GC_CONFIRMED_PREFIX}{key}")).await?;
    Ok(at.is_some_and(|at| now_unix_secs().saturating_sub(at) < grace_secs))
}

/// A deleter's intent on `key` (`<GC_DELETING_PREFIX><key>`): written before its checks and
/// dropped after its delete. One deleter at a time holds it (a sweep, an eviction or a blob
/// `DELETE`, in any process): a second one neither overwrites nor drops it while the first
/// one's delete may be pending, so pushes and imports keep seeing it until that delete ends.
struct Intent {
    path: String,
    body: String,
    at: Instant,
}

impl Intent {
    /// Write it, unless another deleter's intent younger than the TTL is there (`None`). One
    /// past the TTL (a crashed deleter's, or one from before intents named their writer) is
    /// taken over by compare-and-swap.
    async fn write(
        storage: &Storage,
        key: &str,
    ) -> Result<Option<Self>, crate::storage::StorageError> {
        let path = format!("{GC_DELETING_PREFIX}{key}");
        let body = format!("{} {}", now_unix_secs(), uuid::Uuid::new_v4());
        let bytes = || axum::body::Bytes::from(body.clone());
        let at = Instant::now();
        if storage.put_if_absent(&path, bytes()).await? {
            return Ok(Some(Self { path, body, at }));
        }
        let (held, version) = match storage.get_versioned(&path).await {
            Ok(found) => found,
            Err(crate::storage::StorageError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let written = std::str::from_utf8(&held)
            .ok()
            .and_then(|held| held.split(' ').next()?.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if now_unix_secs().saturating_sub(written) < GC_INTENT_TTL_SECS {
            return Ok(None);
        }
        let taken = storage
            .put_if_version(&path, bytes(), Some(&version))
            .await?;
        Ok(taken.then_some(Self { path, body, at }))
    }

    /// Remove it while it is still this deleter's: within half the TTL nobody else can have
    /// taken it (the margin is for the clocks of other processes); later it is read first. One
    /// that stays is ignored after its TTL and purged once its blob is gone.
    // ponytail: a late drop reads, then deletes; a takeover between the two is still removed.
    // A conditional delete would close it.
    async fn drop(self, storage: &Storage) {
        if self.at.elapsed().as_secs() >= GC_INTENT_TTL_SECS / 2 {
            match storage.get(&self.path).await {
                Ok(body) if body.as_ref() == self.body.as_bytes() => {}
                Ok(_) | Err(crate::storage::StorageError::NotFound) => return,
                Err(e) => {
                    warn!("GC: cannot read the intent {}, it expires: {e}", self.path);
                    return;
                }
            }
        }
        if let Err(e) = storage.delete(&self.path).await {
            warn!(
                "GC: deleting the intent {} failed, it expires: {e}",
                self.path
            );
        }
    }
}

/// `delete`, run while the intent written at `at` still holds off pushes and imports: `None`
/// once three quarters of its TTL are gone, so no request of it is sent near the time those
/// begin to ignore the intent.
async fn within_intent<T>(at: Instant, delete: impl std::future::Future<Output = T>) -> Option<T> {
    let left = Duration::from_secs(GC_INTENT_TTL_SECS * 3 / 4).saturating_sub(at.elapsed());
    tokio::time::timeout(left, delete).await.ok()
}

/// The error of a delete that did not run: the caller keeps the blob and may retry.
fn not_now(what: &str) -> crate::storage::StorageError {
    crate::storage::StorageError::Io(std::io::Error::other(what.to_string()))
}

/// Run `delete`, an explicit delete of the Docker blob copies `keys`, unless a client of any
/// process was told within the grace that one exists (R37): the sweep's handshake for each
/// key, then the delete. `Ok(None)` when a copy is confirmed; an error when the store does
/// not answer for a confirmation, or the handshake took half the intent TTL. Either keeps the
/// blob. No intent stays.
pub(crate) async fn delete_unless_confirmed<T>(
    storage: &Storage,
    keys: &[&str],
    grace_secs: u64,
    delete: impl std::future::Future<Output = T>,
) -> Result<Option<T>, crate::storage::StorageError> {
    let at = Instant::now();
    let mut intents = Vec::new();
    let mut confirmed = Ok(false);
    for key in keys {
        match Intent::write(storage, key).await {
            Ok(Some(intent)) => intents.push(intent),
            Ok(None) => {
                confirmed = Err(not_now("another delete of this blob is pending"));
                break;
            }
            Err(e) => {
                confirmed = Err(e);
                break;
            }
        }
        confirmed = confirmed_in_storage(storage, key, grace_secs).await;
        if !matches!(confirmed, Ok(false)) {
            break;
        }
    }
    let outcome = match confirmed {
        Ok(false) if at.elapsed().as_secs() < GC_INTENT_TTL_SECS / 2 => within_intent(at, delete)
            .await
            .map(Some)
            .ok_or_else(|| not_now("the blob delete outlasted its intent")),
        Ok(false) => Err(not_now("the delete handshake took half the intent TTL")),
        Ok(true) => Ok(None),
        Err(e) => Err(e),
    };
    for intent in intents {
        intent.drop(storage).await;
    }
    outcome
}

/// Remove the handshake markers nobody reads any more: a confirmation older than the grace or
/// an intent older than its TTL, once its blob is gone. A marker of a blob that is still there
/// stays: nothing could stop a push re-writing it between this look and the delete, and an old
/// one is ignored by both sides.
async fn purge_gc_markers(storage: &Storage, grace_secs: u64) {
    for (prefix, max_age) in [
        (GC_CONFIRMED_PREFIX, grace_secs),
        (GC_DELETING_PREFIX, GC_INTENT_TTL_SECS),
    ] {
        let markers = match storage.list_internal(prefix).await {
            Ok(markers) => markers,
            Err(e) => {
                warn!("GC: listing {prefix} failed, its markers stay: {e}");
                GC_LIST_FAILURES.inc();
                continue;
            }
        };
        for marker in markers {
            let Some(meta) = storage.stat(&marker).await else {
                continue;
            };
            let Some(blob) = marker.strip_prefix(prefix) else {
                continue;
            };
            if now_unix_secs().saturating_sub(meta.modified) >= max_age
                && storage.stat(blob).await.is_none()
            {
                if let Err(e) = storage.delete(&marker).await {
                    warn!("GC: deleting the marker {marker} failed: {e}");
                }
            }
        }
    }
}

/// Whether `key` was confirmed to a client within `grace_secs`. Read under the key's publish
/// lock, the answer holds until the lock is released.
pub(crate) fn recently_confirmed(key: &str, grace_secs: u64) -> bool {
    CONFIRMED_BLOBS
        .lock()
        .get(key)
        .is_some_and(|at| at.elapsed().as_secs() < grace_secs)
}

// ============================================================================
// GC Result
// ============================================================================

pub struct GcResult {
    pub total_candidates: usize,
    pub orphaned: usize,
    pub deleted: usize,
    pub bytes_freed: u64,
    pub orphan_keys: Vec<String>,
    pub duration_secs: f64,
    /// Registries with data but no GC orphan detection (name, file_count)
    pub uncovered: Vec<(String, usize)>,
    /// Phantom version entries cleaned from metadata files (npm/PyPI)
    pub metadata_phantoms_removed: usize,
    /// Orphans skipped because they were younger than the grace period —
    /// protected from the write-vs-GC race (#584). Benign: collected next pass.
    pub skipped_recent: usize,
    /// Orphans kept because their age could not be determined (stat failed).
    /// Nonzero is a warning sign: GC may be unable to make progress (disk grows
    /// silently). Tracked separately from `skipped_recent` and metered via
    /// `nora_gc_stat_failures_total` so it can be alerted on.
    pub stat_failures: usize,
    /// Docker objects were kept because the manifest graph could not be read: every Docker
    /// object on a listing or read error, only the affected repositories when a stored
    /// manifest is not a JSON object.
    pub docker_mark_failed: bool,
    /// Proxy-cache eviction result (#866).
    pub proxy_cache_eviction: ProxyCacheEviction,
}

impl GcResult {
    /// Whether the pass took anything out of the store: orphans, metadata phantoms or
    /// proxy-cache files. In a dry run the counters are what would go, so the caller asks
    /// only of a pass that applied.
    pub fn removed_anything(&self) -> bool {
        self.deleted > 0
            || self.metadata_phantoms_removed > 0
            || self.proxy_cache_eviction.evicted_files > 0
    }
}

// ============================================================================
// Main GC entry point
// ============================================================================

/// Current wall-clock time as a Unix timestamp (seconds). Returns 0 if the
/// clock is before the epoch, which makes every file look "in the future" and
/// thus protected by the grace check — a safe (fail-closed) degradation.
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
pub async fn run_gc(
    storage: &Storage,
    publish_locks: &PublishLocks,
    dry_run: bool,
    grace_secs: u64,
    npm_is_proxy: bool,
    go_is_proxy: bool,
    proxy_cache_max_bytes: u64,
    curation: &crate::curation::CurationEngine,
) -> GcResult {
    let start = Instant::now();
    info!(
        "Starting garbage collection (dry_run={}, grace_secs={})",
        dry_run, grace_secs
    );

    let mut all_orphans: Vec<String> = Vec::new();
    let mut total_candidates = 0usize;
    // Ages are judged as of the start of the pass, before the mark: a blob a push checked
    // after this moment and found younger than the grace is younger than it here too.
    let now = now_unix_secs();

    // Docker orphan detection (existing logic)
    let docker_result = detect_docker_orphans(storage).await;
    total_candidates += docker_result.total;
    let docker_mark_failed = docker_result.failed;
    all_orphans.extend(docker_result.orphans);

    // npm/ and pypi/ are listed once for the whole pass: sidecar detection, the metadata
    // phantom check and proxy-cache eviction all decide from these two listings.
    let npm_listed = gc_list_meta(storage, "npm/").await;
    let pypi_listed = gc_list_meta(storage, "pypi/").await;

    // Checksum orphan detection (Maven, npm, PyPI)
    let checksum_result = detect_checksum_orphans(storage, &npm_listed, &pypi_listed).await;
    total_candidates += checksum_result.total;
    all_orphans.extend(checksum_result.orphans);

    // npm cache provenance sidecars (internal prefix, hidden from list())
    let origin_result = detect_origin_orphans(storage, &npm_listed).await;
    total_candidates += origin_result.total;
    all_orphans.extend(origin_result.orphans);

    // Go incomplete version detection. A Go proxy caches each file a client asks for under
    // its own key, and the go tool routinely asks for `.info`/`.mod` alone, so with an
    // upstream a version without its `.zip` is a normal cache entry, not a leftover.
    if !go_is_proxy {
        let go_result = detect_go_incomplete_versions(storage).await;
        total_candidates += go_result.total;
        all_orphans.extend(go_result.orphans);
    }

    // Cargo index/crate cross-check
    let cargo_result = detect_cargo_orphans(storage).await;
    total_candidates += cargo_result.total;
    all_orphans.extend(cargo_result.orphans);

    info!(
        "Found {} orphans out of {} candidates",
        all_orphans.len(),
        total_candidates
    );

    // Sort orphans: delete blobs before manifests so that if GC is interrupted
    // mid-run, we only leave harmless orphan blobs — never broken manifests
    // pointing to already-deleted blobs (#305).
    all_orphans.sort_by(|a, b| {
        let a_is_manifest = a.contains("/manifests/");
        let b_is_manifest = b.contains("/manifests/");
        a_is_manifest.cmp(&b_is_manifest)
    });

    let mut deleted = 0usize;
    let mut bytes_freed = 0u64;
    let mut skipped_recent = 0usize;
    let mut stat_failures = 0usize;
    let mut delete_failures = 0u64;

    for key in &all_orphans {
        // Grace period (#584): never reap an orphan whose backing file is
        // younger than `grace_secs`. A blob written by an in-flight push whose
        // referencing manifest PUT has not landed yet looks orphaned but is
        // live — reaping it would strand the about-to-be-written manifest on a
        // missing layer. This is the canonical defence for the write-vs-GC race
        // (the manifest's key does not exist yet, so no lock can serialise
        // against it — only wall-clock age can). Applied to dry-run too, so the
        // preview matches what `--apply` would actually remove.
        //
        // Fail-closed: if the age cannot be determined (stat returned None),
        // keep the artifact rather than risk reaping a live one, and count it
        // separately (`stat_failures`) — a nonzero count means GC may be unable
        // to make progress, which is alertable.
        //
        // The age is read under the key's publish lock, the one a write of the key, a blob
        // `HEAD` and a mount take ([`confirm_blob`]): what was written or confirmed to a client
        // before this point is seen here, and nothing can be between the check and the delete.
        let lock = crate::acquire_publish_lock(publish_locks, key);
        let _guard = lock.lock().await;
        let Some(meta) = storage.stat(key).await else {
            warn!("GC: cannot stat {}, keeping it (age unknown)", key);
            stat_failures += 1;
            continue;
        };
        if (grace_secs > 0 && now.saturating_sub(meta.modified) < grace_secs)
            || recently_confirmed(key, grace_secs)
        {
            skipped_recent += 1;
            continue;
        }
        // A sidecar was judged orphan because the listing did not hold its artifact. A
        // listing can leave an entry out (the local backend skips a file whose metadata it
        // cannot read) and the artifact can have been stored since: one look at the artifact
        // itself before the delete, and a sidecar whose artifact answers is live.
        if let Some(primary) = sidecar_primary(key) {
            if storage.stat(primary).await.is_some() {
                skipped_recent += 1;
                continue;
            }
        }

        // A Docker object a client of another process was told exists (A030): the intent is
        // written first, the confirmation read second (see `durably_confirmed`).
        let docker = key.starts_with("docker/");
        let intent_at = Instant::now();
        let mut intent = None;
        if docker {
            if !dry_run {
                match Intent::write(storage, key).await {
                    Ok(Some(written)) => intent = Some(written),
                    Ok(None) => {
                        info!("GC: another delete of {key} is pending, this pass leaves it");
                        skipped_recent += 1;
                        continue;
                    }
                    Err(e) => {
                        warn!("GC: cannot record the delete of {key}, it stays: {e}");
                        delete_failures += 1;
                        continue;
                    }
                }
            }
            let confirmed = confirmed_in_storage(storage, key, grace_secs).await;
            if !matches!(confirmed, Ok(false)) {
                match confirmed {
                    Err(e) => {
                        warn!("GC: cannot read the confirmation of {key}, it stays: {e}");
                        delete_failures += 1;
                    }
                    _ => skipped_recent += 1,
                }
                if let Some(intent) = intent {
                    intent.drop(storage).await;
                }
                continue;
            }
        }

        if dry_run {
            bytes_freed += meta.size;
            info!("[dry-run] Would delete: {} ({} bytes)", key, meta.size);
            continue;
        }
        // Confirmations ignore an intent older than its TTL: a sweep that stalled that long
        // keeps the blob rather than delete it unseen.
        if intent.is_some() && intent_at.elapsed().as_secs() >= GC_INTENT_TTL_SECS / 2 {
            warn!("GC: the delete of {key} stalled past half the intent TTL, it stays");
            skipped_recent += 1;
            if let Some(intent) = intent {
                intent.drop(storage).await;
            }
            continue;
        }

        let delete = match intent {
            Some(_) => within_intent(intent_at, storage.delete(key))
                .await
                .unwrap_or_else(|| Err(not_now("the delete outlasted its intent"))),
            None => storage.delete(key).await,
        };
        match delete {
            Ok(()) => {
                deleted += 1;
                bytes_freed += meta.size;
                info!("Deleted: {}", key);
            }
            Err(e) => {
                warn!("GC: deleting {} failed, it stays: {}", key, e);
                delete_failures += 1;
            }
        }
        if let Some(intent) = intent {
            intent.drop(storage).await;
        }
    }
    GC_DELETE_FAILURES.inc_by(delete_failures);
    if !dry_run {
        purge_gc_markers(storage, grace_secs).await;
    }

    if skipped_recent > 0 {
        info!(
            "Skipped {} orphan(s) younger than grace ({}s) — likely in-flight uploads",
            skipped_recent, grace_secs
        );
    }
    if stat_failures > 0 {
        warn!(
            "GC could not stat {} orphan(s); kept them (age unknown). GC may be unable to reclaim space",
            stat_failures
        );
        GC_STAT_FAILURES.inc_by(stat_failures as u64);
    }

    if !dry_run {
        info!("Deleted {} orphans, freed {} bytes", deleted, bytes_freed);
        GC_BLOBS_REMOVED.inc_by(deleted as u64);
        GC_BYTES_FREED.inc_by(bytes_freed);
    }

    // Metadata phantom cleanup (npm/PyPI) — acquires per-key publish_lock
    // to prevent lost-update race with concurrent publish (#529).
    let metadata_phantoms_removed = detect_and_clean_metadata_phantoms(
        storage,
        publish_locks,
        dry_run,
        npm_is_proxy,
        &npm_listed,
        &pypi_listed,
    )
    .await;
    if metadata_phantoms_removed > 0 {
        if !dry_run {
            GC_METADATA_PHANTOMS.inc_by(metadata_phantoms_removed as u64);
        }
        info!(
            "Metadata phantoms {}: {}",
            if dry_run { "detected" } else { "cleaned" },
            metadata_phantoms_removed
        );
    }

    // Proxy-cache eviction (#866): size-based LRU for proxy-cached rpm/deb and
    // Hugging Face files, NuGet packages and npm tarballs (see `evict_proxy_cache`).
    let proxy_cache_eviction = evict_proxy_cache(
        storage,
        publish_locks,
        proxy_cache_max_bytes,
        dry_run,
        curation,
        &npm_listed,
        &pypi_listed,
    )
    .await;

    // Detect registries with data but no GC coverage
    // Raw has no version model and no reference graph — nothing to GC by design
    // Terraform/Pub/Ansible/NuGet have no orphan graph (NuGet's proxy cache is
    // size-bounded by the eviction above), but we track them so the GC report shows
    // data exists outside coverage
    let mut uncovered = Vec::new();
    for prefix in [
        "raw/",
        "terraform/",
        "pub/",
        "ansible/",
        "nuget/",
        "gems/",
        "conan/",
        "rpm/",
        "deb/",
        "cpan/",
        "helm/",
        "apk/",
        "github/",
        "hashicorp/",
        "composer/",
    ] {
        let count = gc_list(storage, prefix).await.len();
        if count > 0 {
            let name = prefix.trim_end_matches('/').to_string();
            uncovered.push((name, count));
        }
    }

    let duration = start.elapsed().as_secs_f64();
    GC_DURATION.observe(duration);
    GC_LAST_RUN.set(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
    );

    GcResult {
        total_candidates,
        orphaned: all_orphans.len(),
        deleted,
        bytes_freed,
        orphan_keys: all_orphans,
        duration_secs: duration,
        uncovered,
        metadata_phantoms_removed,
        skipped_recent,
        stat_failures,
        docker_mark_failed,
        proxy_cache_eviction,
    }
}

// ============================================================================
// Docker orphan detection
// ============================================================================

struct DetectionResult {
    total: usize,
    orphans: Vec<String>,
}

struct DockerDetectionResult {
    total: usize,
    orphans: Vec<String>,
    failed: bool,
    /// Bytes of reference strings the mark graph held (R13: not the documents).
    #[cfg(test)]
    retained_bytes: usize,
}

/// Longest reference a stored manifest key can carry: a sha512 digest (`sha512:` + 128 hex);
/// tags are at most 128 characters. A longer string never names a stored object.
const MAX_MARK_REF_LEN: usize = 7 + 128;

/// A reference string the mark phase keeps: digest-shaped and no longer than a digest. Only
/// such strings can name a stored blob or digest manifest, so dropping the rest leaves the
/// mark unchanged and keeps padding out of the retained graph.
fn mark_digest(digest: &str) -> Option<String> {
    (digest.len() <= MAX_MARK_REF_LEN && is_digest_ref(digest)).then(|| digest.to_string())
}

/// Extract config.digest + layers[].digest into `referenced`, and
/// manifests[].digest (manifest list entries) into `sub_manifests`.
fn collect_manifest_refs(
    json: &serde_json::Value,
    referenced: &mut HashSet<String>,
    sub_manifests: &mut HashSet<String>,
) {
    // config digest
    if let Some(digest) = json
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|v| v.as_str())
    {
        referenced.extend(mark_digest(digest));
    }
    // Image layers and OCI artifact blobs.
    for field in ["layers", "blobs"] {
        if let Some(layers) = json.get(field).and_then(|v| v.as_array()) {
            for layer in layers {
                if let Some(digest) = layer.get("digest").and_then(|v| v.as_str()) {
                    referenced.extend(mark_digest(digest));
                }
            }
        }
    }
    // Docker schema 1 uses fsLayers[].blobSum.
    if let Some(layers) = json.get("fsLayers").and_then(|v| v.as_array()) {
        for layer in layers {
            if let Some(digest) = layer.get("blobSum").and_then(|v| v.as_str()) {
                referenced.extend(mark_digest(digest));
            }
        }
    }
    // manifest list / image index: sub-manifest digests
    if let Some(manifests) = json.get("manifests").and_then(|v| v.as_array()) {
        for m in manifests {
            if let Some(digest) = m.get("digest").and_then(|v| v.as_str()) {
                sub_manifests.extend(mark_digest(digest));
            }
        }
    }
}

/// What the mark walk needs of one stored manifest. The parsed document is dropped as soon
/// as it is read, so a pass holds one document at a time, not the whole registry.
#[derive(Default)]
struct ManifestRefs {
    blobs: HashSet<String>,
    children: HashSet<String>,
    subject: Option<String>,
}

#[cfg(test)]
impl ManifestRefs {
    /// Bytes of the reference strings kept for one manifest: what the mark retains of it.
    fn retained_bytes(&self) -> usize {
        self.blobs
            .iter()
            .chain(&self.children)
            .chain(&self.subject)
            .map(String::len)
            .sum()
    }
}

/// The un-namespaced legacy form of a namespaced repository (`docker/docker.io/x` ->
/// `docker/x`), which the serve path falls back to; None when the two are the same.
/// strip_docker_namespace only drops a leading registry host (a first segment containing
/// '.'), so genuinely distinct repositories do not collide and #984 isolation holds.
fn legacy_docker_repo(repo: &str) -> Option<String> {
    repo.strip_prefix("docker/")
        .map(|name| {
            format!(
                "docker/{}",
                crate::registry::docker::strip_docker_namespace(name)
            )
        })
        .filter(|legacy| legacy.as_str() != repo)
}

/// True if `ref_name` is a digest reference (sha256:… or sha512:…), not a tag.
fn is_digest_ref(ref_name: &str) -> bool {
    ref_name.starts_with("sha256:") || ref_name.starts_with("sha512:")
}

async fn detect_docker_orphans(storage: &Storage) -> DockerDetectionResult {
    let keys = match storage.list("docker/").await {
        Ok(keys) => keys,
        Err(_) => return docker_mark_failure(0, "cannot list Docker objects"),
    };

    let mut blobs: Vec<String> = Vec::new();
    let mut all_manifest_keys: Vec<String> = Vec::new();

    for key in &keys {
        if key.contains("/blobs/") {
            blobs.push(key.clone());
        } else if key.contains("/manifests/")
            && ends_with_ci(key, ".json")
            && !ends_with_ci(key, ".meta.json")
            && !ends_with_ci(key, ".stats.json")
        {
            all_manifest_keys.push(key.clone());
        }
    }

    let total = blobs.len();
    let mut manifests: HashMap<String, ManifestRefs> = HashMap::new();
    let mut referrers: HashMap<String, Vec<String>> = HashMap::new();
    let mut pending = Vec::new();
    // Repositories (and their legacy un-namespaced forms) holding a stored manifest that is
    // not a JSON object. Their graph is incomplete, so none of their objects is swept; every
    // other repository is still marked, since all edges stay inside one repository.
    let mut tainted: HashSet<String> = HashSet::new();

    // Read the entire manifest set before marking. Untagged manifests may be
    // subject-bearing referrers; a failed read leaves an incomplete graph, never
    // evidence that their layers are unreferenced.
    for key in &all_manifest_keys {
        let data = match storage.get(key).await {
            Ok(data) => data,
            Err(_) => return docker_mark_failure(total, key),
        };
        let Some((repo, filename)) = key.rsplit_once("/manifests/") else {
            return docker_mark_failure(total, key);
        };
        let json: serde_json::Value = match serde_json::from_slice::<serde_json::Value>(&data) {
            Ok(json) if json.is_object() => json,
            _ => {
                warn!(
                    key,
                    "GC: Docker manifest is not a JSON object; keeping every object of its repository"
                );
                GC_DOCKER_MARK_FAILURES.inc();
                tainted.extend(legacy_docker_repo(repo));
                tainted.insert(repo.to_string());
                continue;
            }
        };
        let ref_name = filename.strip_suffix(".json").unwrap_or(filename);
        if !is_digest_ref(ref_name) {
            use sha2::Digest;
            pending.push(key.clone());
            // A tagged manifest and its content-addressed aliases are roots,
            // including when only the tag file is present in local fixtures.
            pending.push(format!(
                "{repo}/manifests/sha256:{}.json",
                hex::encode(sha2::Sha256::digest(&data))
            ));
            pending.push(format!(
                "{repo}/manifests/sha512:{}.json",
                hex::encode(sha2::Sha512::digest(&data))
            ));
        }
        let mut refs = ManifestRefs::default();
        collect_manifest_refs(&json, &mut refs.blobs, &mut refs.children);
        // A subject may name a tag (at most 128 characters), so only the length is bounded.
        refs.subject = json
            .get("subject")
            .and_then(|subject| subject.get("digest"))
            .and_then(|digest| digest.as_str())
            .filter(|digest| digest.len() <= MAX_MARK_REF_LEN)
            .map(str::to_string);
        if let Some(subject) = &refs.subject {
            referrers
                .entry(format!("{repo}/manifests/{subject}.json"))
                .or_default()
                .push(key.clone());
        }
        manifests.insert(key.clone(), refs);
    }

    // Walk to a fixed point rather than imposing an index-depth limit. Both
    // forward index/subject edges and reverse subject->referrer edges stay in
    // their repository: the same digest in another repository is a separate
    // object. The visited set also terminates subject/index cycles.
    let mut reachable = HashSet::new();
    let mut referenced_blobs = HashSet::new();
    while let Some(key) = pending.pop() {
        if !reachable.insert(key.clone()) {
            continue;
        }
        if let Some(children) = referrers.get(&key) {
            pending.extend(children.iter().cloned());
        }
        let Some(refs) = manifests.get(&key) else {
            continue; // A virtual content-addressed alias of a tagged manifest.
        };
        let Some((repo, _)) = key.rsplit_once("/manifests/") else {
            return docker_mark_failure(total, &key);
        };
        // A referenced blob may be stored under this repository's key or, for a
        // namespaced repository, under the un-namespaced legacy key that the serve
        // path falls back to (storage_get_reader_with_fallback). Protect both so GC keeps
        // a blob the server would still serve.
        let legacy_repo = legacy_docker_repo(repo);
        for digest in &refs.blobs {
            referenced_blobs.insert(format!("{repo}/blobs/{digest}"));
            if let Some(ref legacy) = legacy_repo {
                referenced_blobs.insert(format!("{legacy}/blobs/{digest}"));
            }
        }
        for digest in &refs.children {
            let child_key = format!("{repo}/manifests/{digest}.json");
            // A child absent from local storage is not corruption: a pull-through
            // cache holds only the platforms clients actually pulled, so a cached
            // multi-arch index routinely lists children that were never fetched.
            // Skip it rather than abort — its own blobs are absent too, and any
            // blob it shares with a present sibling stays reachable through that
            // sibling. Aborting here would stop GC from ever collecting on a cache
            // that holds any partial index. A manifest that IS present but cannot
            // be read still aborts the sweep; one that does not parse keeps its
            // whole repository (handled when reading it).
            if manifests.contains_key(&child_key) {
                pending.push(child_key);
            }
        }
        if let Some(subject) = &refs.subject {
            pending.push(format!("{repo}/manifests/{subject}.json"));
        }
    }

    // Only unreachable digest manifests and their sidecars may be swept.
    let meta_sidecars: HashSet<&String> = keys
        .iter()
        .filter(|k| k.contains("/manifests/") && ends_with_ci(k, ".meta.json"))
        .collect();
    // #1114: the pull-stats sidecar is reaped with its digest manifest too.
    let stats_sidecars: HashSet<&String> = keys
        .iter()
        .filter(|k| k.contains("/manifests/") && ends_with_ci(k, ".stats.json"))
        .collect();
    let mut orphan_digest_manifests: Vec<String> = Vec::new();
    for key in &all_manifest_keys {
        let filename = key.rsplit('/').next().unwrap_or("");
        let ref_name = filename.strip_suffix(".json").unwrap_or(filename);
        if is_digest_ref(ref_name) && !reachable.contains(key) {
            orphan_digest_manifests.push(key.clone());
            // Reap the .meta.json sidecar with its manifest (#949): it is
            // invisible to detection on its own, so it would leak forever.
            if let Some(stem) = key.strip_suffix(".json") {
                let sidecar = format!("{stem}.meta.json");
                if meta_sidecars.contains(&sidecar) {
                    orphan_digest_manifests.push(sidecar);
                }
                // #1114: reap the .stats.json pull-stats sidecar with it too.
                let stats_sidecar = format!("{stem}.stats.json");
                if stats_sidecars.contains(&stats_sidecar) {
                    orphan_digest_manifests.push(stats_sidecar);
                }
            }
        }
    }

    // Nothing of a repository whose graph is incomplete is swept.
    let untainted = |key: &String, separator: &str| {
        !key.rsplit_once(separator)
            .is_some_and(|(repo, _)| tainted.contains(repo))
    };
    let mut orphans: Vec<String> = blobs
        .into_iter()
        .filter(|key| !referenced_blobs.contains(key) && untainted(key, "/blobs/"))
        .collect();

    // Append orphaned digest manifests — they will be sorted after blobs by
    // the caller (run_gc's #305 invariant: blobs before manifests).
    orphans.extend(
        orphan_digest_manifests
            .into_iter()
            .filter(|key| untainted(key, "/manifests/")),
    );

    DockerDetectionResult {
        total,
        orphans,
        failed: !tainted.is_empty(),
        #[cfg(test)]
        retained_bytes: manifests.values().map(ManifestRefs::retained_bytes).sum(),
    }
}

fn docker_mark_failure(total: usize, key: &str) -> DockerDetectionResult {
    warn!(
        key,
        "GC: cannot establish Docker manifest reachability; keeping all Docker objects"
    );
    GC_DOCKER_MARK_FAILURES.inc();
    DockerDetectionResult {
        total,
        orphans: Vec::new(),
        failed: true,
        #[cfg(test)]
        retained_bytes: 0,
    }
}

// ============================================================================
// Checksum orphan detection (Maven, npm, PyPI)
// ============================================================================

const CHECKSUM_EXTENSIONS: &[&str] = &[".md5", ".sha1", ".sha256", ".sha512"];

pub(crate) fn is_checksum_sidecar(key: &str) -> bool {
    CHECKSUM_EXTENSIONS.iter().any(|ext| ends_with_ci(key, ext))
}

fn primary_key_for_checksum(key: &str) -> Option<&str> {
    for ext in CHECKSUM_EXTENSIONS {
        if let Some(primary) = key.strip_suffix(ext) {
            return Some(primary);
        }
    }
    None
}

/// Revalidation validator sidecars (`<key>.meta`, #596) are produced ONLY for
/// npm metadata, so the orphan rule is scoped to the npm prefix — otherwise a
/// Maven artifact that legitimately ends in `.meta` could be false-deleted.
fn is_meta_sidecar(key: &str) -> bool {
    key.starts_with("npm/") && ends_with_ci(key, ".meta")
}

/// True for any sidecar whose orphan rule is "primary artifact absent".
fn is_orphanable_sidecar(key: &str) -> bool {
    is_checksum_sidecar(key) || is_meta_sidecar(key)
}

/// Primary artifact key a sidecar belongs to (checksum or `.meta`).
fn primary_key_for_sidecar(key: &str) -> Option<&str> {
    if is_meta_sidecar(key) {
        return key.strip_suffix(".meta");
    }
    primary_key_for_checksum(key)
}

/// npm cache provenance sidecars (#1055) whose cached object is gone. They live under
/// an internal prefix that `list()` hides, so they are walked separately.
///
/// "Gone" is read off the `npm/` listing of the pass, never a `stat` per sidecar: `stat`
/// cannot tell an absent object from a failed call, and a sidecar judged orphan on a timed-out
/// HEAD leaves its tarball outside proxy-cache eviction for good. No listing, no orphans.
async fn detect_origin_orphans(storage: &Storage, npm_listed: &Listed) -> DetectionResult {
    use crate::registry::npm::{origin_key, origin_primary};
    let Some(npm_listed) = npm_listed else {
        return DetectionResult {
            total: 0,
            orphans: Vec::new(),
        };
    };
    let sidecars = match storage.list_internal(&origin_key("npm/")).await {
        Ok(sidecars) => sidecars,
        Err(e) => {
            tracing::error!("GC: listing npm provenance sidecars failed: {}", e);
            GC_LIST_FAILURES.inc();
            Vec::new()
        }
    };
    let present: HashSet<&str> = npm_listed.iter().map(|(key, _)| key.as_str()).collect();
    let total = sidecars.len();
    let orphans = sidecars
        .into_iter()
        .filter(|sidecar| origin_primary(sidecar).is_some_and(|p| !present.contains(p)))
        .collect();
    DetectionResult { total, orphans }
}

/// Checksum and `.meta` sidecars whose primary artifact is absent from the same listing that
/// produced the sidecar (see [`detect_origin_orphans`] for why not a `stat`). A prefix whose
/// listing failed contributes nothing.
async fn detect_checksum_orphans(
    storage: &Storage,
    npm_listed: &Listed,
    pypi_listed: &Listed,
) -> DetectionResult {
    let maven = gc_list(storage, "maven/").await;
    let mut total = 0;
    let mut orphans = Vec::new();
    let listings: [Vec<&str>; 3] = [
        maven.iter().map(String::as_str).collect(),
        (npm_listed.iter().flatten().map(|(k, _)| k.as_str())).collect(),
        (pypi_listed.iter().flatten().map(|(k, _)| k.as_str())).collect(),
    ];
    for keys in listings {
        let present: HashSet<&str> = keys.iter().copied().collect();
        for key in keys {
            if !is_orphanable_sidecar(key) {
                continue;
            }
            total += 1;
            if primary_key_for_sidecar(key).is_some_and(|primary| !present.contains(primary)) {
                orphans.push(key.to_string());
            }
        }
    }
    DetectionResult { total, orphans }
}

// ============================================================================
// Go incomplete version detection
// ============================================================================

/// Go modules store 3 files per version: .info, .mod, .zip
/// If any file is missing, the remaining files are orphaned (partial upload or failed delete).
async fn detect_go_incomplete_versions(storage: &Storage) -> DetectionResult {
    let keys = gc_list(storage, "go/").await;
    let mut versions: HashMap<String, Vec<String>> = HashMap::new();

    for key in &keys {
        // Pattern: go/{module}/@v/{version}.{info|mod|zip}
        if let Some(at_v_pos) = key.find("/@v/") {
            let file = &key[at_v_pos + 4..];
            let version_base = file
                .strip_suffix(".info")
                .or_else(|| file.strip_suffix(".mod"))
                .or_else(|| file.strip_suffix(".zip"));
            if let Some(ver) = version_base {
                let version_key = format!("{}/@v/{}", &key[..at_v_pos], ver);
                versions.entry(version_key).or_default().push(key.clone());
            }
        }
    }

    let total = versions.values().map(|v| v.len()).sum();
    let mut orphans = Vec::new();
    for (version_key, files) in &versions {
        // A complete version has at least .info and .zip (.mod is optional for some modules)
        let has_info = files.iter().any(|f| ends_with_ci(f, ".info"));
        let has_zip = files.iter().any(|f| ends_with_ci(f, ".zip"));
        if !has_info || !has_zip {
            info!(
                "Go incomplete version: {} (has {} of 3 expected files)",
                version_key,
                files.len()
            );
            orphans.extend(files.clone());
        }
    }

    DetectionResult { total, orphans }
}

// ============================================================================
// Cargo index/crate cross-check
// ============================================================================

/// Cargo stores .crate files and index entries separately.
/// Orphan = index entry without .crate file, or .crate without index entry.
async fn detect_cargo_orphans(storage: &Storage) -> DetectionResult {
    let keys = gc_list(storage, "cargo/").await;
    let mut crate_files: HashSet<String> = HashSet::new(); // names with a .crate
    let mut crate_keys: Vec<String> = Vec::new();
    // Names any index key speaks for: the index, NORA's upstream copy, the assembled index, an
    // entry. A .crate is kept while one of them names its crate.
    let mut indexed: HashSet<String> = HashSet::new();
    // cargo/index/<prefix>/<name>, with its crate's name
    let mut index_keys: Vec<(String, String)> = Vec::new();
    let mut index_entry_keys: Vec<String> = Vec::new(); // per-version cargo/index-entries/ (#39)

    // cargo/index-upstream/<prefix>/<name> (NORA's copy of an upstream's index) and
    // cargo/index-assembled/<prefix>/<name> (the index NORA assembled from entries): collected
    // with the crate, like its index.
    let mut per_crate_keys: Vec<(String, String)> = Vec::new();
    // cargo/_names/<canon>: the spelling a crate was published under, kept while any stored name has
    // that canon. `_names` cannot be a crate (a crate name starts with a letter or digit), so no
    // crate's files share the prefix.
    let mut name_records: Vec<(String, String)> = Vec::new();

    for key in &keys {
        if let Some(canon) = key
            .strip_prefix("cargo/_names/")
            .filter(|canon| is_crate_name(canon))
        {
            name_records.push((key.clone(), canon.to_string()));
            continue;
        }
        let per_crate = key
            .strip_prefix("cargo/index-upstream/")
            .or_else(|| key.strip_prefix("cargo/index-assembled/"));
        if let Some(rest) = per_crate {
            if let Some(name) = rest.rsplit('/').next().filter(|n| is_crate_name(n)) {
                per_crate_keys.push((key.clone(), name.to_string()));
                indexed.insert(name.to_string());
            }
        } else if let Some(rest) = key.strip_prefix("cargo/index-entries/") {
            // cargo/index-entries/<prefix>/<name>/<version>.json — the scan-regenerate source of truth
            index_entry_keys.push(key.clone());
            if let Some(name) = rest.rsplit('/').nth(1).filter(|n| is_crate_name(n)) {
                indexed.insert(name.to_string());
            }
        } else if let Some(rest) = key.strip_prefix("cargo/index/") {
            // cargo/index/<prefix>/<name>; the prefix is one segment for one- and two-letter names
            if let Some(name) = rest.rsplit('/').next().filter(|n| is_crate_name(n)) {
                index_keys.push((key.clone(), name.to_string()));
                indexed.insert(name.to_string());
            }
        } else if ends_with_ci(key, ".crate") {
            // cargo/name/version/name-version.crate
            let parts: Vec<&str> = key
                .strip_prefix("cargo/")
                .unwrap_or(key)
                .split('/')
                .collect();
            if parts.len() >= 2 {
                crate_files.insert(parts[0].to_string());
                crate_keys.push(key.clone());
            }
        }
    }

    let total = crate_keys.len() + index_keys.len() + per_crate_keys.len() + name_records.len();
    let mut orphans = Vec::new();

    // An upstream copy or an assembled index of a crate with no .crate stored, like its index.
    for (key, name) in &per_crate_keys {
        if !crate_files.contains(name) {
            info!("Cargo orphan index: {} (no .crate files)", key);
            orphans.push(key.clone());
        }
    }

    // Index entries without any .crate files
    for (key, name) in &index_keys {
        if !crate_files.contains(name) {
            info!("Cargo orphan index: {} (no .crate files)", key);
            orphans.push(key.clone());
            // Also remove the per-version entry keys for this fully-deleted crate (#39
            // layout), else a later publish's regenerate would resurrect index lines that
            // point at missing .crate files.
            let entries_prefix = format!(
                "{}/",
                key.replacen("cargo/index/", "cargo/index-entries/", 1)
            );
            for ek in &index_entry_keys {
                if ek.starts_with(&entries_prefix) {
                    orphans.push(ek.clone());
                }
            }
        }
    }

    // .crate files no index key names
    for key in &crate_keys {
        let parts: Vec<&str> = key
            .strip_prefix("cargo/")
            .unwrap_or(key)
            .split('/')
            .collect();
        if parts.len() >= 2 && !indexed.contains(parts[0]) {
            info!("Cargo orphan crate: {} (no index entry)", key);
            orphans.push(key.clone());
        }
    }

    // A name record no stored name has the canon of: its crate is gone (here, or in this pass).
    let removed: HashSet<&String> = orphans.iter().collect();
    let live: HashSet<String> = crate_keys
        .iter()
        .filter(|key| !removed.contains(key))
        .filter_map(|key| key.strip_prefix("cargo/")?.split('/').next())
        .map(crate::registry::canonical_crate_name)
        .chain(
            index_keys
                .iter()
                .chain(per_crate_keys.iter())
                .filter(|(key, _)| !removed.contains(key))
                .map(|(_, name)| crate::registry::canonical_crate_name(name)),
        )
        .collect();
    for (key, canon) in &name_records {
        if !live.contains(canon) {
            info!("Cargo orphan name record: {} (no crate of that name)", key);
            orphans.push(key.clone());
        }
    }

    DetectionResult { total, orphans }
}

/// A crate name as the registry accepts it: letters, digits, `-` and `_`. A key whose last segment
/// is not one (a file NORA keeps beside the index) speaks for no crate.
fn is_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

// ============================================================================
// Metadata phantom detection (npm/PyPI)
// ============================================================================

/// Detect and clean phantom version entries from npm/PyPI metadata files.
///
/// When GC/retention deletes version tarballs, the metadata.json may still
/// reference those deleted versions. This function:
/// 1. Lists all existing tarballs for each package
/// 2. Reads metadata.json and checks which versions have no tarball
/// 3. Removes phantom entries (and rewrites metadata.json if not dry_run)
async fn detect_and_clean_metadata_phantoms(
    storage: &Storage,
    publish_locks: &PublishLocks,
    dry_run: bool,
    npm_is_proxy: bool,
    npm_listed: &Listed,
    pypi_listed: &Listed,
) -> usize {
    let mut total_removed = 0usize;

    // npm metadata cleanup — skip when npm is configured as a proxy (#925).
    // Proxy metadata is upstream-authoritative: absence of a local tarball is
    // expected (on-demand caching), not an orphan signal.
    if npm_is_proxy {
        info!("GC: skipping npm phantom cleanup (proxy mode — tarballs are cached on demand)");
    }
    if !npm_is_proxy {
        let mut npm_meta_keys: Vec<String> = Vec::new();
        let mut npm_tarball_keys: HashSet<String> = HashSet::new();

        for (key, _) in npm_listed.iter().flatten() {
            if ends_with_ci(key, "/metadata.json") {
                npm_meta_keys.push(key.clone());
            } else if key.contains("/tarballs/") {
                npm_tarball_keys.insert(key.clone());
            }
        }

        for meta_key in &npm_meta_keys {
            if let Some(removed) =
                clean_npm_metadata(storage, publish_locks, meta_key, &npm_tarball_keys, dry_run)
                    .await
            {
                total_removed += removed;
            }
        }
    }

    // PyPI metadata cleanup
    let mut pypi_meta_keys: Vec<String> = Vec::new();
    let mut pypi_file_keys: HashSet<String> = HashSet::new();

    for (key, _) in pypi_listed.iter().flatten() {
        if ends_with_ci(key, "/metadata.json") {
            pypi_meta_keys.push(key.clone());
        } else if !ends_with_ci(key, ".sha256")
            && !ends_with_ci(key, ".md5")
            && !ends_with_ci(key, ".sha1")
            && !ends_with_ci(key, ".sha512")
        {
            pypi_file_keys.insert(key.clone());
        }
    }

    for meta_key in &pypi_meta_keys {
        if let Some(removed) =
            clean_pypi_metadata(storage, publish_locks, meta_key, &pypi_file_keys, dry_run).await
        {
            total_removed += removed;
        }
    }

    total_removed
}

/// Clean phantom versions from a single npm metadata.json.
///
/// npm metadata has `versions` and `time` objects keyed by version string.
/// A phantom = a version key with no corresponding tarball in storage.
///
/// `all_tarball_keys` is the listing taken at the start of the pass, while the metadata is
/// read now, under the package lock: a version published in between is in the metadata and
/// not in the listing. So the listing only nominates candidates; each is confirmed against a
/// listing of the package's tarballs taken under the lock, and when that listing fails nothing
/// is removed.
async fn clean_npm_metadata(
    storage: &Storage,
    publish_locks: &PublishLocks,
    meta_key: &str,
    all_tarball_keys: &HashSet<String>,
    dry_run: bool,
) -> Option<usize> {
    // LOCK ORDER: cleanup_lock (held by caller) → publish_lock (acquired here).
    // Serialize with npm publish to prevent lost-update race (#529).
    let lock = crate::acquire_publish_lock(publish_locks, meta_key);
    let _guard = lock.lock().await;

    let data = storage.get(meta_key).await.ok()?;
    let mut json: serde_json::Value = serde_json::from_slice(&data).ok()?;

    // Extract package name from key: npm/{name}/metadata.json
    let package_name = meta_key
        .strip_prefix("npm/")?
        .strip_suffix("/metadata.json")?;

    let versions = json.get("versions")?.as_object()?.clone();
    // npm tarballs: npm/{name}/tarballs/{name}-{version}.tgz
    // For scoped packages @scope/name, tarball uses just "name" part
    let name_part = package_name.rsplit('/').next().unwrap_or(package_name);
    let tarball_key =
        |version: &str| format!("npm/{package_name}/tarballs/{name_part}-{version}.tgz");
    let mut phantoms: Vec<String> = versions
        .keys()
        .filter(|version| !all_tarball_keys.contains(&tarball_key(version)))
        .cloned()
        .collect();

    if phantoms.is_empty() {
        return Some(0);
    }
    let tarballs_prefix = format!("npm/{package_name}/tarballs/");
    let fresh: HashSet<String> = match storage.list(&tarballs_prefix).await {
        Ok(keys) => keys.into_iter().collect(),
        Err(e) => {
            warn!("GC: listing {tarballs_prefix} failed, npm metadata left as is: {e}");
            GC_LIST_FAILURES.inc();
            return None;
        }
    };
    phantoms.retain(|version| !fresh.contains(&tarball_key(version)));
    if phantoms.is_empty() {
        return Some(0);
    }

    let count = phantoms.len();
    for phantom in &phantoms {
        info!(
            "[metadata-gc] npm {}: phantom version {} (no tarball)",
            package_name, phantom
        );
    }

    if !dry_run {
        // Remove phantom entries from versions object
        if let Some(versions_obj) = json.get_mut("versions").and_then(|v| v.as_object_mut()) {
            for phantom in &phantoms {
                versions_obj.remove(phantom.as_str());
            }
        }
        // Remove corresponding time entries
        if let Some(time_obj) = json.get_mut("time").and_then(|v| v.as_object_mut()) {
            for phantom in &phantoms {
                time_obj.remove(phantom.as_str());
            }
        }
        // Also delete the per-version index key (the scan-regenerate source of truth, #39) so a
        // later publish's regenerate does not re-add the phantom from disk.
        for phantom in &phantoms {
            let version_key = format!("npm/{}/versions/{}.json", package_name, phantom);
            let _ = storage.delete(&version_key).await;
        }
        // Rewrite metadata
        if let Ok(new_data) = serde_json::to_vec(&json) {
            if let Err(e) = storage.put(meta_key, &new_data).await {
                tracing::warn!(key = %meta_key, error = %e, "Failed to rewrite npm metadata after phantom cleanup");
            }
        }
    }

    Some(count)
}

/// Clean phantom releases from a single PyPI metadata.json.
///
/// PyPI metadata has `releases` keyed by version, each containing an array of files.
/// A phantom = a version key where none of the referenced files exist in storage.
async fn clean_pypi_metadata(
    storage: &Storage,
    publish_locks: &PublishLocks,
    meta_key: &str,
    all_file_keys: &HashSet<String>,
    dry_run: bool,
) -> Option<usize> {
    // LOCK ORDER: cleanup_lock (held by caller) → publish_lock (acquired here).
    // Serialize with any future metadata writers (#529).
    let lock = crate::acquire_publish_lock(publish_locks, meta_key);
    let _guard = lock.lock().await;

    let data = storage.get(meta_key).await.ok()?;
    let mut json: serde_json::Value = serde_json::from_slice(&data).ok()?;

    // Extract package name from key: pypi/{name}/metadata.json
    let package_name = meta_key
        .strip_prefix("pypi/")?
        .strip_suffix("/metadata.json")?;

    let releases = json.get("releases")?.as_object()?.clone();
    let mut phantoms: Vec<String> = Vec::new();
    // As in `clean_npm_metadata`: the pass listing nominates, a listing under the lock confirms.
    let mut fresh: Option<HashSet<String>> = None;

    for (ver_key, files_val) in &releases {
        let files = match files_val.as_array() {
            Some(arr) => arr,
            None => {
                phantoms.push(ver_key.clone());
                continue;
            }
        };

        // Check if ANY file from this release exists in storage
        let has_file = files.iter().any(|f| {
            if let Some(filename) = f.get("filename").and_then(|v| v.as_str()) {
                let file_key = format!("pypi/{}/{}", package_name, filename);
                all_file_keys.contains(&file_key)
            } else {
                false
            }
        });

        if !has_file && !files.is_empty() {
            if fresh.is_none() {
                let prefix = format!("pypi/{package_name}/");
                match storage.list(&prefix).await {
                    Ok(keys) => fresh = Some(keys.into_iter().collect()),
                    Err(e) => {
                        warn!("GC: listing {prefix} failed, PyPI metadata left as is: {e}");
                        GC_LIST_FAILURES.inc();
                        return None;
                    }
                }
            }
            let landed = files.iter().any(|f| {
                let name = f.get("filename").and_then(|v| v.as_str());
                name.zip(fresh.as_ref()).is_some_and(|(name, fresh)| {
                    fresh.contains(&format!("pypi/{package_name}/{name}"))
                })
            });
            if !landed {
                phantoms.push(ver_key.clone());
            }
        }
    }

    if phantoms.is_empty() {
        return Some(0);
    }

    let count = phantoms.len();
    for phantom in &phantoms {
        info!(
            "[metadata-gc] pypi {}: phantom release {} (no files)",
            package_name, phantom
        );
    }

    if !dry_run {
        if let Some(releases_obj) = json.get_mut("releases").and_then(|v| v.as_object_mut()) {
            for phantom in &phantoms {
                releases_obj.remove(phantom.as_str());
            }
        }
        if let Ok(new_data) = serde_json::to_vec(&json) {
            if let Err(e) = storage.put(meta_key, &new_data).await {
                tracing::warn!(key = %meta_key, error = %e, "Failed to rewrite PyPI metadata after phantom cleanup");
            }
        }
    }

    Some(count)
}

// ============================================================================
// Proxy-cache eviction (#866)
// ============================================================================

/// Result of proxy-cache eviction.
#[derive(Debug, Clone, Default)]
pub struct ProxyCacheEviction {
    /// Total proxy-cached bytes before eviction.
    pub total_bytes: u64,
    /// Number of files evicted.
    pub evicted_files: usize,
    /// Bytes freed by eviction.
    pub bytes_freed: u64,
}

/// Index files that must never be evicted — they are regenerated indexes,
/// not proxy-cached packages.
fn is_index_file(key: &str) -> bool {
    // rpm: repodata/
    if key.contains("/repodata/") {
        return true;
    }
    // deb: Packages, Packages.gz, Release, InRelease, etc.
    let filename = key.rsplit('/').next().unwrap_or(key);
    matches!(
        filename,
        "Packages"
            | "Packages.gz"
            | "Packages.bz2"
            | "Packages.xz"
            | "Release"
            | "Release.gpg"
            | "InRelease"
    )
}

/// Remove what a cached PyPI file `key` brings along: its `.sha256`/`.metadata`
/// sidecars, the hash markers of both (`pypi-sha256/<project>/<file>[.metadata]/`)
/// and its provenance marker, so neither the index nor the next GC sees it.
async fn evict_pypi_companions(storage: &Storage, key: &str) {
    let Some((project, file)) = key.strip_prefix("pypi/").and_then(|r| r.split_once('/')) else {
        return;
    };
    let mut doomed = vec![
        format!("{key}.sha256"),
        format!("{key}.metadata"),
        crate::registry::npm::origin_key(key),
    ];
    let markers = crate::registry::PYPI_HASH_MARKER_PREFIX;
    for marked in [file.to_string(), format!("{file}.metadata")] {
        if let Ok(keys) = storage.list(&format!("{markers}{project}/{marked}/")).await {
            doomed.extend(keys);
        }
    }
    for k in doomed {
        let _ = storage.delete(&k).await;
    }
}

/// Evict proxy-cached artifacts when their total size exceeds `max_bytes`.
///
/// Proxy-cached files are:
/// - files under `rpm/` or `deb/` that have NO corresponding `.nora-meta/`
///   sidecar (hosted packages have one), are NOT themselves under `.nora-meta/`
///   and are NOT index files (repodata/, Packages, Release, etc.);
/// - NuGet `.nupkg`/`.nuspec` files under `nuget/flatcontainer/` of ids that are not
///   hosted: pushed packages live under `nuget/hosted/<id>/<ver>/`, and an imported one,
///   stored in the flat container, has its marker or records at `nuget/hosted/<id>/`;
/// - npm tarballs with a cache provenance sidecar (#1055): only an upstream
///   fetch writes one, a publish does not;
/// - PyPI files with a provenance marker (C22), likewise written only by an
///   upstream fetch; an uploaded file never has one;
/// - every file under `hf/`: the Hugging Face format is pull-through only, with no
///   hosted files, sidecars or indexes (#579), so a repo named `repodata` is no index.
/// - every chart under `helm/charts/`: the Helm format is pull-through only; its
///   cached upstream indexes live under `helm/index/` and are not evicted.
/// - every asset under `github/releases/`: GitHub Releases are pull-through only;
///   release records under `github/meta/` are not evicted. The same for
///   `hashicorp/releases/` and `hashicorp/meta/`.
///
/// A package in `curation.internal_namespaces` is never fetched upstream, so a
/// copy of one is the only copy: it is never evicted.
///
/// Eviction order: oldest by mtime first (LRU approximation; immutable files
/// are never re-written, so mtime ≈ "least recently cached").
async fn evict_proxy_cache(
    storage: &Storage,
    publish_locks: &PublishLocks,
    max_bytes: u64,
    dry_run: bool,
    curation: &crate::curation::CurationEngine,
    npm_listed: &Listed,
    pypi_listed: &Listed,
) -> ProxyCacheEviction {
    use crate::curation::{is_internal_namespace, RegistryType};
    use crate::registry::npm::{origin_key, origin_primary};
    if max_bytes == 0 {
        return ProxyCacheEviction::default();
    }

    let mut proxy_files: Vec<(String, u64, u64)> = Vec::new(); // (key, size, mtime)
    let mut sidecar_covered: HashSet<String> = HashSet::new();

    for prefix in [
        "rpm/",
        "deb/",
        "hf/",
        "helm/charts/",
        "apk/pkgs/",
        "github/releases/",
        "hashicorp/releases/",
    ] {
        let entries = match storage.list_with_meta(prefix).await {
            Ok(e) => e,
            Err(e) => {
                tracing::error!("GC proxy-cache: list_with_meta({prefix}) failed: {e}");
                continue;
            }
        };

        // First pass: collect sidecar-covered paths
        for (key, _meta) in &entries {
            // {registry}/{repo}/.nora-meta/{path}.json → covers {registry}/{repo}/{path}
            if let Some(rest) = key.strip_prefix(prefix) {
                if let Some((repo, meta_rest)) = rest.split_once("/.nora-meta/") {
                    if let Some(pkg_path) = meta_rest.strip_suffix(".json") {
                        let covered = format!("{prefix}{repo}/{pkg_path}");
                        sidecar_covered.insert(covered);
                    }
                }
            }
        }

        // Second pass: identify proxy-only files
        for (key, meta) in &entries {
            if prefix == "hf/"
                || prefix == "helm/charts/"
                || prefix == "apk/pkgs/"
                || prefix == "github/releases/"
                || prefix == "hashicorp/releases/"
            {
                proxy_files.push((key.clone(), meta.size, meta.modified));
                continue;
            }
            // Skip .nora-meta/ entries themselves
            if key.contains("/.nora-meta/") {
                continue;
            }
            // Skip index files
            if is_index_file(key) {
                continue;
            }
            // Skip hosted files (have sidecar)
            if sidecar_covered.contains(key) {
                continue;
            }
            proxy_files.push((key.clone(), meta.size, meta.modified));
        }
    }

    // Imported ids: the import marker `nuget/hosted/<id>/imported` or a record
    // `nuget/hosted/<id>/<ver>.json` (two segments; the pushed feed's files have three).
    // Their flat-container copy is the only one, so an unreadable listing skips NuGet.
    let imported: Option<HashSet<String>> = match storage.list("nuget/hosted/").await {
        Ok(keys) => Some(
            keys.iter()
                .filter_map(|key| key.strip_prefix("nuget/hosted/")?.split_once('/'))
                .filter(|(_, rest)| {
                    *rest == "imported" || (rest.ends_with(".json") && !rest.contains('/'))
                })
                .map(|(id, _)| id.to_string())
                .collect(),
        ),
        Err(e) => {
            tracing::error!("GC proxy-cache: list(nuget/hosted/) failed, NuGet skipped: {e}");
            None
        }
    };
    if let Some(imported) = imported {
        match storage.list_with_meta("nuget/flatcontainer/").await {
            Ok(entries) => {
                for (key, meta) in entries {
                    let Some(id) = key
                        .strip_prefix("nuget/flatcontainer/")
                        .and_then(|rest| rest.split('/').next())
                    else {
                        continue;
                    };
                    // index.json and sidecars are metadata, refreshed on their own.
                    let package = key.ends_with(".nupkg") || key.ends_with(".nuspec");
                    if package
                        && !imported.contains(id)
                        && !is_internal_namespace(curation, RegistryType::Nuget, id)
                    {
                        proxy_files.push((key, meta.size, meta.modified));
                    }
                }
            }
            Err(e) => {
                tracing::error!("GC proxy-cache: list_with_meta(nuget/flatcontainer/) failed: {e}")
            }
        }
    }

    match storage.list_internal(&origin_key("npm/")).await {
        Ok(sidecars) => {
            let cached: HashSet<&str> = sidecars
                .iter()
                .filter_map(|sidecar| origin_primary(sidecar))
                .filter(|key| key.contains("/tarballs/"))
                .collect();
            // A tarball whose version document exists was published or imported: a record left
            // beside it never makes it cache.
            let published: HashSet<&str> = npm_listed
                .iter()
                .flatten()
                .map(|(key, _)| key.as_str())
                .filter(|key| key.contains("/versions/"))
                .collect();
            for (key, meta) in npm_listed.iter().flatten() {
                if crate::registry::npm::imported_version_key(key)
                    .is_some_and(|v| published.contains(v.as_str()))
                {
                    continue;
                }
                let Some(name) = key
                    .strip_prefix("npm/")
                    .and_then(|rest| rest.split_once("/tarballs/"))
                    .map(|(name, _)| name)
                else {
                    continue;
                };
                if cached.contains(key.as_str())
                    && !is_internal_namespace(curation, RegistryType::Npm, name)
                {
                    proxy_files.push((key.clone(), meta.size, meta.modified));
                }
            }
        }
        Err(e) => tracing::error!("GC proxy-cache: listing npm provenance sidecars failed: {e}"),
    }

    // PyPI files cached from an upstream carry a provenance marker (C22); uploaded
    // files share the key space but never have one. A file recorded as a project's own
    // (`pypi-own/<project>/files/<file>`) is an upload or an import whatever marker a
    // cached copy left: an unreadable record listing skips PyPI for this pass.
    let own: Option<HashSet<String>> = match storage.list(crate::registry::PYPI_OWN_PREFIX).await {
        Ok(keys) => Some(
            keys.iter()
                .filter_map(|k| k.strip_prefix(crate::registry::PYPI_OWN_PREFIX))
                .filter_map(|rest| rest.split_once("/files/"))
                .map(|(project, file)| format!("pypi/{project}/{file}"))
                .collect(),
        ),
        Err(e) => {
            tracing::error!("GC proxy-cache: list(pypi-own/) failed, PyPI skipped: {e}");
            None
        }
    };
    let markers = match own {
        Some(_) => storage.list_internal(&origin_key("pypi/")).await,
        None => Ok(Vec::new()),
    };
    match markers {
        Ok(markers) => {
            let own = own.unwrap_or_default();
            let cached: HashSet<&str> = markers
                .iter()
                .filter_map(|m| m.strip_prefix(crate::registry::npm::ORIGINS_PREFIX))
                .filter(|key| key.starts_with("pypi/") && !own.contains(*key))
                .collect();
            for (key, meta) in pypi_listed.iter().flatten() {
                let project = key.split('/').nth(1).unwrap_or_default();
                if cached.contains(key.as_str())
                    && !is_internal_namespace(curation, RegistryType::PyPI, project)
                {
                    proxy_files.push((key.clone(), meta.size, meta.modified));
                }
            }
        }
        Err(e) => tracing::error!("GC proxy-cache: listing pypi provenance markers failed: {e}"),
    }

    evict_oldest(
        storage,
        publish_locks,
        proxy_files,
        max_bytes,
        dry_run,
        "Proxy-cache",
    )
    .await
}

/// Whether the npm tarball or PyPI file at `key` is still the proxy fill its provenance record
/// names: no version document (npm) or own-file record (PyPI) claims it, and its pin is the
/// digest the record cached. A copy the store reports without a pin, or a record without a
/// digest (npm's from before digests is one line), is taken at the record's word as before.
/// Anything the store does not answer, a pin read included, keeps it. Keys of other formats are
/// not asked: they stay at their `listed` size.
async fn still_cached(storage: &Storage, key: &str, listed: u64) -> Recheck {
    use crate::storage::StorageError;
    let npm = key.starts_with("npm/");
    let claim = if npm {
        crate::registry::npm::imported_version_key(key)
    } else if let Some((project, file)) = key.strip_prefix("pypi/").and_then(|r| r.split_once('/'))
    {
        Some(crate::registry::pypi_own_file_key(project, file))
    } else {
        return Recheck::Cached(listed);
    };
    if let Some(claim) = claim {
        match storage.get(&claim).await {
            Err(StorageError::NotFound) => {}
            Ok(_) => return Recheck::NotCache,
            Err(_) => return Recheck::Unanswered,
        }
    }
    let record = match storage.get(&crate::registry::npm::origin_key(key)).await {
        Ok(record) => record,
        Err(StorageError::NotFound) => return Recheck::NotCache,
        Err(_) => return Recheck::Unanswered,
    };
    // npm: `<origin>\n<sha256>`; PyPI: `<sha256>`.
    let record = String::from_utf8_lossy(&record);
    let cached = if npm {
        record.split_once('\n').map(|(_, digest)| digest.trim())
    } else {
        Some(record.trim())
    }
    .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()));
    if let Some(cached) = cached {
        match storage.try_pin(key).await {
            Ok(Some(pin)) if pin != cached => return Recheck::NotCache,
            Ok(_) => {}
            Err(_) => return Recheck::Unanswered,
        }
    }
    // The size now: a fill may have replaced the listed copy with one of another size.
    match storage.stat(key).await {
        Some(meta) => Recheck::Cached(meta.size),
        None => Recheck::Unanswered,
    }
}

/// What [`still_cached`] found under the lock.
enum Recheck {
    /// Still the proxy fill, this many bytes now.
    Cached(u64),
    /// Claimed or replaced: not cache any more.
    NotCache,
    /// The store did not answer: kept, but still counted as cache.
    Unanswered,
}

/// Whether a sweep in another process is evicting `key` now (its intent is younger than the
/// TTL): `nora import` asks after it commits an npm tarball or PyPI file, and fails the artifact
/// rather than leave it to a delete that may have passed its checks first. The sweep writes its
/// intent before those checks, so one of the two sees the other. An intent the store does not
/// answer for counts as pending: `stat` finds nothing on a failed read too, so a read decides.
pub(crate) async fn eviction_pending(storage: &Storage, key: &str) -> bool {
    let intent = format!("{GC_DELETING_PREFIX}{key}");
    match storage.stat(&intent).await {
        Some(m) => now_unix_secs().saturating_sub(m.modified) < GC_INTENT_TTL_SECS,
        None => !matches!(
            storage.get(&intent).await,
            Err(crate::storage::StorageError::NotFound)
        ),
    }
}

/// Whether `key`, just committed by `nora import`, is under or past a sweep's eviction: its
/// intent is fresh, or the key is gone already (a pass that deleted it and dropped its intent
/// before the import looked).
pub(crate) async fn evicted_under_import(storage: &Storage, key: &str) -> bool {
    eviction_pending(storage, key).await || storage.stat(key).await.is_none()
}

/// Evict `proxy_files` (key, size, mtime) oldest-first until their total is within
/// `max_bytes`. `what` names the cache in the log line.
async fn evict_oldest(
    storage: &Storage,
    publish_locks: &PublishLocks,
    mut proxy_files: Vec<(String, u64, u64)>,
    max_bytes: u64,
    dry_run: bool,
    what: &str,
) -> ProxyCacheEviction {
    use crate::registry::npm::origin_key;
    let total_bytes: u64 = proxy_files.iter().map(|(_, s, _)| s).sum();

    if total_bytes <= max_bytes {
        return ProxyCacheEviction {
            total_bytes,
            evicted_files: 0,
            bytes_freed: 0,
        };
    }

    // Sort by mtime ascending (oldest first) for LRU eviction
    proxy_files.sort_by_key(|&(_, _, mtime)| mtime);

    let mut bytes_freed = 0u64;
    let mut evicted = 0usize;
    let mut failed = 0u64;
    let mut kept = 0usize;
    let mut unanswered = 0usize;
    let mut bytes_to_free = total_bytes - max_bytes;

    for (key, size, _mtime) in &proxy_files {
        if bytes_freed >= bytes_to_free {
            break;
        }
        let lock = crate::acquire_publish_lock(publish_locks, key);
        let _guard = lock.lock().await;
        // A `nora import` in another process takes no lock of this one: the intent, written
        // before the checks, is what it looks for after its commit (see `eviction_pending`).
        let handshake = !dry_run && (key.starts_with("npm/") || key.starts_with("pypi/"));
        let intent_at = Instant::now();
        let intent = if handshake {
            match Intent::write(storage, key).await {
                Ok(Some(intent)) => Some(intent),
                Ok(None) => {
                    info!("proxy-cache: another eviction of {key} is pending, this pass leaves it");
                    continue;
                }
                Err(e) => {
                    warn!("proxy-cache: cannot record the eviction of {key}, it stays: {e}");
                    failed += 1;
                    continue;
                }
            }
        } else {
            None
        };
        // Asked again under the lock, so a publish, upload or import that landed after the
        // listing is never what is deleted, nor what a dry run lists.
        let current = match still_cached(storage, key, *size).await {
            Recheck::Cached(current) => current,
            recheck => {
                // No longer cache: its bytes leave the total the cap is measured against. An
                // unanswered one may still be cache, so the others still make up for it.
                if matches!(recheck, Recheck::NotCache) {
                    info!("proxy-cache: {} is published or replaced, kept", key);
                    kept += 1;
                    bytes_to_free = bytes_to_free.saturating_sub(*size);
                } else {
                    warn!("proxy-cache: the store did not answer the checks of {key}, it stays");
                    unanswered += 1;
                }
                if let Some(intent) = intent {
                    intent.drop(storage).await;
                }
                continue;
            }
        };
        // The cache holds `current` bytes under this key now, not the listed `size`.
        bytes_to_free = bytes_to_free.saturating_add(current).saturating_sub(*size);
        if bytes_freed >= bytes_to_free {
            if let Some(intent) = intent {
                intent.drop(storage).await;
            }
            break;
        }
        if dry_run {
            info!("[dry-run] proxy-cache evict: {} ({} bytes)", key, current);
        } else {
            // An import that does not see an intent this old may have committed unseen.
            if intent.is_some() && intent_at.elapsed().as_secs() >= GC_INTENT_TTL_SECS / 2 {
                warn!(
                    "proxy-cache: the eviction of {key} stalled past half the intent TTL, it stays"
                );
                if let Some(intent) = intent {
                    intent.drop(storage).await;
                }
                continue;
            }
            // Only a delete the store confirmed frees anything: a refused one is not counted,
            // so the loop goes on to the next file and the totals say what is really gone.
            let deleted = match intent {
                Some(_) => within_intent(intent_at, storage.delete(key))
                    .await
                    .unwrap_or_else(|| Err(not_now("the eviction outlasted its intent"))),
                None => storage.delete(key).await,
            };
            if deleted.is_ok() {
                info!("proxy-cache evicted: {} ({} bytes)", key, current);
                if key.starts_with("npm/") {
                    let _ = storage.delete(&origin_key(key)).await;
                }
                if key.starts_with("pypi/") {
                    evict_pypi_companions(storage, key).await;
                }
            }
            // After the companions too: an import that commits meanwhile still sees it.
            if let Some(intent) = intent {
                intent.drop(storage).await;
            }
            if let Err(e) = deleted {
                warn!("proxy-cache: evicting {} failed, it stays: {}", key, e);
                failed += 1;
                continue;
            }
        }
        bytes_freed += current;
        evicted += 1;
    }
    GC_DELETE_FAILURES.inc_by(failed);

    if !dry_run && evicted > 0 {
        GC_PROXY_CACHE_EVICTED.inc_by(evicted as u64);
        GC_PROXY_CACHE_BYTES_FREED.inc_by(bytes_freed);
    }

    info!(
        "{} eviction{}: {} files, {} bytes freed, {} published or replaced kept, {} unanswered kept (was {} / cap {})",
        what,
        if dry_run { " (dry-run)" } else { "" },
        evicted,
        bytes_freed,
        kept,
        unanswered,
        total_bytes,
        max_bytes
    );

    ProxyCacheEviction {
        total_bytes,
        evicted_files: evicted,
        bytes_freed,
    }
}

/// Evict proxy-cached Docker blobs when their total size exceeds `max_bytes`
/// (`[gc] docker_proxy_cache_max_bytes`), oldest-cached first like
/// [`evict_proxy_cache`]. A proxied image is stored under `docker/<namespace>/`, the
/// resolved namespace of its upstream; a pushed one under `docker/<name>/`, so only
/// keys below a configured upstream namespace are candidates, and only their blobs
/// (manifests are small and the tag revalidation reads them). An evicted layer is
/// fetched from the upstream again on its next pull.
pub async fn evict_docker_proxy_cache(
    storage: &Storage,
    publish_locks: &PublishLocks,
    max_bytes: u64,
    namespaces: &[String],
    dry_run: bool,
) -> ProxyCacheEviction {
    if max_bytes == 0 || namespaces.is_empty() {
        return ProxyCacheEviction::default();
    }
    let prefixes: Vec<String> = namespaces
        .iter()
        .map(|ns| format!("docker/{ns}/"))
        .collect();
    let entries = match storage.list_with_meta("docker/").await {
        Ok(e) => e,
        Err(e) => {
            tracing::error!("GC docker proxy-cache: list_with_meta(docker/) failed: {e}");
            return ProxyCacheEviction::default();
        }
    };
    let proxy_files = entries
        .into_iter()
        // `docker/<ns>/<repo…>/blobs/…`: a repository after the namespace, so a pushed image
        // named like the namespace (`docker/<ns>/blobs/…`) is never taken for a proxied one.
        .filter(|(key, _)| {
            prefixes.iter().any(|p| {
                key.strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.contains("/blobs/"))
            })
        })
        .map(|(key, meta)| (key, meta.size, meta.modified))
        .collect();
    evict_oldest(
        storage,
        publish_locks,
        proxy_files,
        max_bytes,
        dry_run,
        "Docker proxy-cache",
    )
    .await
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn no_curation() -> crate::curation::CurationEngine {
        crate::curation::CurationEngine::new(crate::config::CurationConfig::default())
    }

    /// R4-T04: the local directory and the in-process object store (the S3 code path), for the
    /// tests whose rules do not depend on a file's age. The directory lives as long as the
    /// returned guard.
    pub(super) fn both_backends() -> [(Option<tempfile::TempDir>, Storage); 2] {
        let dir = tempfile::tempdir().unwrap();
        let local = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let object = Storage::from_backend(std::sync::Arc::new(
            crate::storage::ObjectStorage::in_memory(),
        ));
        [(Some(dir), local), (None, object)]
    }

    /// `evict_proxy_cache` as a pass calls it: from fresh listings of `npm/` and `pypi/`.
    async fn evict_proxy_cache(
        storage: &Storage,
        publish_locks: &PublishLocks,
        max_bytes: u64,
        dry_run: bool,
        curation: &crate::curation::CurationEngine,
    ) -> ProxyCacheEviction {
        let npm = gc_list_meta(storage, "npm/").await;
        let pypi = gc_list_meta(storage, "pypi/").await;
        super::evict_proxy_cache(
            storage,
            publish_locks,
            max_bytes,
            dry_run,
            curation,
            &npm,
            &pypi,
        )
        .await
    }

    fn test_publish_locks() -> PublishLocks {
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()))
    }

    #[test]
    fn test_gc_result_defaults() {
        let result = GcResult {
            total_candidates: 0,
            orphaned: 0,
            deleted: 0,
            bytes_freed: 0,
            orphan_keys: vec![],
            duration_secs: 0.0,
            uncovered: vec![],
            metadata_phantoms_removed: 0,
            skipped_recent: 0,
            stat_failures: 0,
            docker_mark_failed: false,
            proxy_cache_eviction: ProxyCacheEviction::default(),
        };
        assert_eq!(result.total_candidates, 0);
        assert!(result.orphan_keys.is_empty());
    }

    #[test]
    fn test_is_checksum_sidecar() {
        assert!(is_checksum_sidecar("foo.md5"));
        assert!(is_checksum_sidecar("foo.sha1"));
        assert!(is_checksum_sidecar("foo.sha256"));
        assert!(is_checksum_sidecar("foo.sha512"));
        assert!(!is_checksum_sidecar("foo.jar"));
        assert!(!is_checksum_sidecar("foo.pom"));
        assert!(!is_checksum_sidecar("foo.tgz"));
    }

    #[test]
    fn test_primary_key_for_checksum() {
        assert_eq!(primary_key_for_checksum("a.jar.sha256"), Some("a.jar"));
        assert_eq!(primary_key_for_checksum("a.pom.md5"), Some("a.pom"));
        assert_eq!(primary_key_for_checksum("a.tgz.sha1"), Some("a.tgz"));
        assert_eq!(primary_key_for_checksum("a.jar"), None);
    }

    // -- Docker GC tests --

    #[tokio::test]
    async fn test_gc_docker_keeps_subject_referrers() {
        for (_dir, storage) in both_backends() {
            test_gc_docker_keeps_subject_referrers_on(storage).await;
        }
    }

    async fn test_gc_docker_keeps_subject_referrers_on(storage: Storage) {
        use sha2::Digest;
        let image =
            serde_json::json!({"config":{"digest":"sha256:image-config"},"layers":[]}).to_string();
        let digest = format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(image.as_bytes()))
        );
        storage
            .put("docker/proof/manifests/release.json", image.as_bytes())
            .await
            .unwrap();
        let image_key = format!("docker/proof/manifests/{digest}.json");
        storage.put(&image_key, image.as_bytes()).await.unwrap();
        let attestation_key = "docker/proof/manifests/sha256:attestation.json";
        let attestation = serde_json::json!({
            "artifactType":"application/vnd.in-toto+json",
            "subject":{"digest":digest},
            "layers":[{"digest":"sha256:provenance"}]
        });
        storage
            .put(attestation_key, attestation.to_string().as_bytes())
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:image-config", b"config")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:provenance", b"provenance")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:unused", b"unused")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.deleted, 1, "only the unrelated orphan is deleted");
        assert!(storage.get(&image_key).await.is_ok());
        assert!(storage.get(attestation_key).await.is_ok());
        assert!(storage
            .get("docker/proof/blobs/sha256:provenance")
            .await
            .is_ok());
        assert!(storage
            .get("docker/proof/blobs/sha256:unused")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_gc_docker_failed_manifest_read_aborts_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let key = "docker/proof/manifests/release.json";
        storage
            .put(key, br#"{"layers":[{"digest":"sha256:required"}]}"#)
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:required", b"required")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:unused", b"unused")
            .await
            .unwrap();
        // Change the bytes without their integrity pin: the real storage GET fails.
        std::fs::write(
            dir.path().join(key),
            br#"{"layers":[{"digest":"sha256:changed"}]}"#,
        )
        .unwrap();
        assert!(storage.get(key).await.is_err());

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            result.deleted, 0,
            "an incomplete mark must not sweep Docker objects"
        );
        assert!(result.docker_mark_failed);
        assert!(storage
            .get("docker/proof/blobs/sha256:required")
            .await
            .is_ok());
        assert!(storage
            .get("docker/proof/blobs/sha256:unused")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_docker_invalid_manifest_aborts_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put("docker/proof/manifests/release.json", b"invalid JSON")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:required", b"required")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            result.deleted, 0,
            "unparseable manifests cannot prove blobs are unused"
        );
        assert!(result.docker_mark_failed);
        assert!(storage
            .get("docker/proof/blobs/sha256:required")
            .await
            .is_ok());
    }

    /// Audit A028: a stored manifest that is not a JSON object keeps every object of its own
    /// repository (and of its legacy un-namespaced form), while the other repositories are
    /// still marked and swept.
    #[tokio::test]
    async fn test_gc_docker_invalid_manifest_scoped_to_its_repo() {
        for (_dir, storage) in both_backends() {
            for (key, body) in [
                ("docker/bad/manifests/x.json", &b"[]"[..]),
                // Unreachable but in a tainted repository: kept.
                (
                    "docker/bad/manifests/sha256:dangling.json",
                    br#"{"layers":[]}"#,
                ),
                ("docker/bad/blobs/sha256:kept", b"kept"),
                ("docker/docker.io/other/manifests/y.json", b"null"),
                ("docker/docker.io/other/blobs/sha256:kept", b"kept"),
                // The legacy form of a tainted namespaced repository is kept too.
                ("docker/other/blobs/sha256:legacy", b"legacy"),
                (
                    "docker/victim/manifests/release.json",
                    br#"{"layers":[{"digest":"sha256:live"}]}"#,
                ),
                ("docker/victim/blobs/sha256:live", b"live"),
                ("docker/victim/blobs/sha256:unused", b"unused"),
                (
                    "docker/victim/manifests/sha256:stale.json",
                    br#"{"layers":[]}"#,
                ),
            ] {
                storage.put(key, body).await.unwrap();
            }

            let result = run_gc(
                &storage,
                &test_publish_locks(),
                false,
                0,
                false,
                false,
                0,
                &no_curation(),
            )
            .await;

            assert!(result.docker_mark_failed);
            assert_eq!(result.deleted, 2, "{:?}", result.orphan_keys);
            for gone in [
                "docker/victim/blobs/sha256:unused",
                "docker/victim/manifests/sha256:stale.json",
            ] {
                assert!(storage.get(gone).await.is_err(), "{gone} is swept");
            }
            for kept in [
                "docker/bad/manifests/x.json",
                "docker/bad/manifests/sha256:dangling.json",
                "docker/bad/blobs/sha256:kept",
                "docker/docker.io/other/manifests/y.json",
                "docker/docker.io/other/blobs/sha256:kept",
                "docker/other/blobs/sha256:legacy",
                "docker/victim/manifests/release.json",
                "docker/victim/blobs/sha256:live",
            ] {
                assert!(storage.get(kept).await.is_ok(), "{kept} is kept");
            }
        }
    }

    /// Audit A029: the mark phase keeps only digest-shaped references, so a string that
    /// cannot name a stored object is never retained.
    #[test]
    fn test_collect_manifest_refs_keeps_only_digests() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let long = format!("sha512:{}", "b".repeat(128));
        let padding = format!("sha256:{}", "0".repeat(1 << 20));
        let manifest = serde_json::json!({
            "config": {"digest": digest},
            "layers": [{"digest": padding}, {"digest": "not-a-digest"}, {"digest": long}],
            "fsLayers": [{"blobSum": "x".repeat(1 << 20)}],
            "manifests": [{"digest": padding}, {"digest": "latest"}],
        });
        let mut blobs = HashSet::new();
        let mut children = HashSet::new();
        collect_manifest_refs(&manifest, &mut blobs, &mut children);
        assert_eq!(blobs, HashSet::from([digest, long]));
        assert!(children.is_empty());
    }

    /// Audit A029: a manifest padded close to the size cap marks like any other: the real
    /// image keeps its blobs, the orphan is reported and the mark does not fail.
    #[tokio::test]
    async fn test_gc_docker_padded_manifest_is_not_retained() {
        for (_dir, storage) in both_backends() {
            let pad = format!("[{}0]", "0,".repeat(2 << 20));
            let padded = format!(r#"{{"schemaVersion":2,"pad":{pad}}}"#);
            let subject = "s".repeat(4096);
            let referrer = format!(
                r#"{{"schemaVersion":2,"subject":{{"digest":"{subject}"}},"layers":[{{"digest":"sha256:{}"}}]}}"#,
                "c".repeat(1 << 20)
            );
            for (key, body) in [
                ("docker/pad/manifests/padded.json", padded.as_bytes()),
                ("docker/pad/manifests/sha256:referrer.json", referrer.as_bytes()),
                (
                    "docker/app/manifests/v1.json",
                    &br#"{"schemaVersion":2,"config":{"digest":"sha256:cfg"},"layers":[{"digest":"sha256:layer"}]}"#[..],
                ),
                ("docker/app/blobs/sha256:cfg", b"cfg"),
                ("docker/app/blobs/sha256:layer", b"layer"),
                ("docker/app/blobs/sha256:orphan", b"orphan"),
            ] {
                storage.put(key, body).await.unwrap();
            }

            let result = run_gc(
                &storage,
                &test_publish_locks(),
                true,
                0,
                false,
                false,
                0,
                &no_curation(),
            )
            .await;

            assert!(!result.docker_mark_failed);
            assert_eq!(
                result.orphan_keys,
                [
                    "docker/app/blobs/sha256:orphan",
                    "docker/pad/manifests/sha256:referrer.json"
                ]
            );
        }
    }

    /// Audit A029 (review R13): the mark graph holds the references of each manifest, not the
    /// manifest. Manifests of megabytes leave only their digest-shaped references behind.
    #[tokio::test]
    async fn test_gc_docker_mark_retains_references_not_documents() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        let mut expected = 0;
        for i in 0..4 {
            let config = format!("sha256:{i:064}");
            let layer = format!("sha512:{i:0128}");
            expected += config.len() + layer.len();
            let manifest = serde_json::json!({
                "schemaVersion": 2,
                "config": {"digest": config, "annotations": "p".repeat(1 << 20)},
                "layers": [{"digest": layer}, {"digest": format!("sha256:{}", "0".repeat(1 << 20))}],
                "pad": vec![0; 1 << 18],
            });
            storage
                .put(
                    &format!("docker/big/manifests/v{i}.json"),
                    manifest.to_string().as_bytes(),
                )
                .await
                .unwrap();
        }
        let result = detect_docker_orphans(&storage).await;
        assert!(!result.failed);
        assert_eq!(result.retained_bytes, expected);
    }

    #[tokio::test]
    async fn test_gc_docker_traverses_nested_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for (name, child) in [
            ("release", "sha256:level1"),
            ("sha256:level1", "sha256:level2"),
            ("sha256:level2", "sha256:image"),
        ] {
            let manifest = serde_json::json!({"manifests":[{"digest":child}]}).to_string();
            storage
                .put(
                    &format!("docker/proof/manifests/{name}.json"),
                    manifest.as_bytes(),
                )
                .await
                .unwrap();
        }
        storage
            .put(
                "docker/proof/manifests/sha256:image.json",
                br#"{"layers":[{"digest":"sha256:required"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:required", b"required")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            result.deleted, 0,
            "index depth must not make reachable layers collectible"
        );
    }

    #[tokio::test]
    async fn test_gc_docker_references_are_repository_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "docker/live/manifests/release.json",
                br#"{"layers":[{"digest":"sha256:shared"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/live/blobs/sha256:shared", b"same content")
            .await
            .unwrap();
        storage
            .put("docker/unused/blobs/sha256:shared", b"same content")
            .await
            .unwrap();

        run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert!(storage.get("docker/live/blobs/sha256:shared").await.is_ok());
        assert!(storage
            .get("docker/unused/blobs/sha256:shared")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_gc_docker_missing_index_child_does_not_abort_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "docker/proof/manifests/release.json",
                br#"{"manifests":[{"digest":"sha256:missing"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:unused", b"unused")
            .await
            .unwrap();
        // A child the index lists but local storage does not hold — e.g. a
        // platform a pull-through cache never fetched — is not corruption and must
        // not abort the sweep. The absent child has no present blobs of its own,
        // so an unreferenced blob stays collectible and marking does not fail.
        // (A manifest that IS present but cannot be read or parsed still aborts:
        // see test_gc_docker_invalid_manifest_aborts_sweep and
        // test_gc_docker_failed_manifest_read_aborts_sweep.)
        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert!(!result.docker_mark_failed);
        assert_eq!(result.deleted, 1, "the unreferenced blob is collectible");
        assert!(storage
            .get("docker/proof/blobs/sha256:unused")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_gc_docker_subject_cycles_terminate_and_orphan_groups_are_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for (repo, tagged) in [("live", true), ("unused", false)] {
            let a = br#"{"subject":{"digest":"sha256:b"},"layers":[{"digest":"sha256:layer-a"}]}"#;
            let b = br#"{"subject":{"digest":"sha256:a"},"layers":[{"digest":"sha256:layer-b"}]}"#;
            storage
                .put(&format!("docker/{repo}/manifests/sha256:a.json"), a)
                .await
                .unwrap();
            storage
                .put(&format!("docker/{repo}/manifests/sha256:b.json"), b)
                .await
                .unwrap();
            if tagged {
                storage
                    .put(&format!("docker/{repo}/manifests/release.json"), a)
                    .await
                    .unwrap();
            }
            storage
                .put(&format!("docker/{repo}/blobs/sha256:layer-a"), b"a")
                .await
                .unwrap();
            storage
                .put(&format!("docker/{repo}/blobs/sha256:layer-b"), b"b")
                .await
                .unwrap();
        }
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_gc(
                &storage,
                &test_publish_locks(),
                false,
                0,
                false,
                false,
                0,
                &no_curation(),
            ),
        )
        .await
        .unwrap();
        assert!(!result.docker_mark_failed);
        assert_eq!(
            result.deleted, 4,
            "only the unrooted subject group is deleted"
        );
        for suffix in [
            "manifests/sha256:a.json",
            "manifests/sha256:b.json",
            "blobs/sha256:layer-a",
            "blobs/sha256:layer-b",
        ] {
            assert!(storage.get(&format!("docker/live/{suffix}")).await.is_ok());
            assert!(storage
                .get(&format!("docker/unused/{suffix}"))
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn test_gc_docker_keeps_schema1_layers_and_artifact_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        storage
            .put(
                "docker/proof/manifests/legacy.json",
                br#"{"schemaVersion":1,"fsLayers":[{"blobSum":"sha256:legacy"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/proof/manifests/artifact.json",
                br#"{"blobs":[{"digest":"sha256:artifact"}]}"#,
            )
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:legacy", b"legacy")
            .await
            .unwrap();
        storage
            .put("docker/proof/blobs/sha256:artifact", b"artifact")
            .await
            .unwrap();
        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.deleted, 0);
    }

    #[tokio::test]
    async fn test_gc_empty_storage() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.total_candidates, 0);
        assert_eq!(result.orphaned, 0);
        assert_eq!(result.deleted, 0);
    }

    #[tokio::test]
    async fn test_gc_docker_no_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:configabc"},
            "layers": [{"digest": "sha256:layer111", "size": 100}]
        });
        storage
            .put(
                "docker/test/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:configabc", b"config-data")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:layer111", b"layer-data")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 0);
    }

    #[tokio::test]
    async fn test_gc_docker_finds_orphans_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:configabc"},
            "layers": [{"digest": "sha256:layer111", "size": 100}]
        });
        storage
            .put(
                "docker/test/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:configabc", b"config-data")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:layer111", b"layer-data")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:orphan999", b"orphan-data")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 0);
        assert!(result.orphan_keys[0].contains("orphan999"));
        // Orphan still exists (dry run)
        assert!(storage
            .get("docker/test/blobs/sha256:orphan999")
            .await
            .is_ok());
    }

    /// Regression for #584: a freshly-written orphan blob must NOT be deleted —
    /// it may be a layer from an in-flight push whose manifest PUT has not
    /// landed yet, and deleting it would strand that manifest on a missing
    /// layer. With a non-zero grace the orphan is detected but protected; with
    /// grace=0 (read-only maintenance window) it is collected. Drives the real
    /// `run_gc` delete path.
    #[tokio::test]
    async fn test_gc_grace_protects_recent_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // An unreferenced (orphan) blob, just written → mtime ≈ now.
        storage
            .put("docker/test/blobs/sha256:fresh000", b"in-flight-layer")
            .await
            .unwrap();

        // Generous grace: the orphan is detected but must NOT be deleted.
        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            3600,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1, "orphan should be detected");
        assert_eq!(
            result.deleted, 0,
            "recent orphan must be protected by grace"
        );
        assert_eq!(result.skipped_recent, 1);
        assert!(
            storage
                .get("docker/test/blobs/sha256:fresh000")
                .await
                .is_ok(),
            "blob from a possible in-flight push must survive (#584)"
        );

        // Dry-run honors grace too, so the preview matches `--apply`: a
        // protected orphan is reported as skipped, not as "would delete".
        let preview = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            3600,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(preview.skipped_recent, 1);
        assert_eq!(
            preview.bytes_freed, 0,
            "dry-run must not count a grace-protected orphan"
        );

        // grace=0 (no concurrent writes): the same orphan is now collected.
        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.deleted, 1, "grace=0 deletes the orphan");
        assert!(storage
            .get("docker/test/blobs/sha256:fresh000")
            .await
            .is_err());
    }

    /// #610 (hardening for #584): an orphan whose mtime is in the FUTURE (clock
    /// skew, or a file copied with a forward timestamp) must be protected, not
    /// deleted. The grace check uses `saturating_sub`, so `now - future` is 0
    /// (< grace) — never a wrap-around that would make it look ancient.
    #[tokio::test]
    async fn test_gc_grace_protects_future_mtime_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());

        let key = "docker/test/blobs/sha256:future00";
        storage.put(key, b"x").await.unwrap();

        // Backdate-forward the file's mtime to one hour ahead.
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(data.join(key))
            .unwrap()
            .set_modified(future)
            .unwrap();

        // A short grace: a normal old orphan would be deleted, but a future
        // mtime must still be treated as "too young" and kept.
        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            60,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            result.skipped_recent, 1,
            "future-mtime orphan must be protected (saturating_sub)"
        );
        assert_eq!(result.deleted, 0);
        assert!(storage.get(key).await.is_ok());
    }

    /// #610: the grace period applies uniformly to all orphan classes, not just
    /// Docker blobs. A freshly-written non-Docker orphan (here a Maven checksum
    /// sidecar with no primary artifact) must also be protected.
    #[tokio::test]
    async fn test_gc_grace_protects_non_docker_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // A checksum sidecar with no primary artifact → orphan (checksum class).
        let key = "maven/com/example/1.0/old.jar.sha256";
        storage.put(key, b"deadbeef").await.unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            3600,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1, "checksum orphan should be detected");
        assert_eq!(
            result.deleted, 0,
            "young non-docker orphan must be protected"
        );
        assert_eq!(result.skipped_recent, 1);
        assert!(storage.get(key).await.is_ok());
    }

    /// #610: a backend whose `stat` always returns `None`, to drive GC's
    /// fail-closed "age unknown → keep and count" branch. `list("docker/")`
    /// surfaces a single orphan blob; the rest of the surface is unused on this
    /// code path, so the other methods are inert stubs.
    struct StatNoneBackend {
        orphan: String,
    }

    #[async_trait::async_trait]
    impl crate::storage::StorageBackend for StatNoneBackend {
        async fn stat(&self, _key: &str) -> Option<crate::storage::FileMeta> {
            None
        }
        async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
            Ok(if prefix == "docker/" {
                vec![self.orphan.clone()]
            } else {
                Vec::new()
            })
        }
        async fn put(&self, _key: &str, _data: &[u8], _sha256: &str) -> crate::storage::Result<()> {
            Ok(())
        }
        async fn get(
            &self,
            _key: &str,
        ) -> crate::storage::Result<(axum::body::Bytes, Option<String>)> {
            Err(crate::storage::StorageError::NotFound)
        }
        async fn pin(&self, _key: &str) -> Option<String> {
            None
        }
        async fn delete(&self, _key: &str) -> crate::storage::Result<()> {
            Ok(())
        }
        async fn health_check(&self) -> bool {
            true
        }
        async fn total_size(&self) -> u64 {
            0
        }
        fn backend_name(&self) -> &'static str {
            "stat-none-test"
        }
        async fn put_from_path(
            &self,
            _key: &str,
            _src: &std::path::Path,
            _sha256: Option<&str>,
        ) -> crate::storage::Result<()> {
            Ok(())
        }
        async fn get_reader(
            &self,
            _key: &str,
        ) -> crate::storage::Result<(
            u64,
            Option<String>,
            std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
        )> {
            Err(crate::storage::StorageError::NotFound)
        }
        async fn copy(
            &self,
            _src: &str,
            _dst: &str,
            _sha256: Option<&str>,
        ) -> crate::storage::Result<()> {
            Err(crate::storage::StorageError::NotFound)
        }
    }

    /// #610 (hardening for #584): an orphan whose age cannot be determined
    /// (`stat` returns `None`) is FAIL-CLOSED — kept (never reaped) and counted
    /// in `stat_failures`, which feeds `nora_gc_stat_failures_total` so operators
    /// can alert on GC being unable to reclaim space.
    #[tokio::test]
    async fn test_gc_stat_failure_keeps_orphan_and_counts() {
        let before = GC_STAT_FAILURES.get();
        let storage = Storage::from_backend(std::sync::Arc::new(StatNoneBackend {
            orphan: format!("docker/lib/blobs/sha256:{}", "a".repeat(64)),
        }));

        // grace=0 would collect any normal orphan; the un-stattable one must
        // still survive because its age is unknown.
        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;

        assert_eq!(result.orphaned, 1, "the blob is detected as an orphan");
        assert_eq!(
            result.deleted, 0,
            "an orphan that cannot be stat'd must be kept (fail-closed)"
        );
        assert_eq!(
            result.stat_failures, 1,
            "the kept orphan is counted as a stat failure"
        );
        // The per-run count feeds the global counter. A strict `>` over the
        // pre-run value stays robust against other tests touching the same
        // monotonic metric (they only ever add).
        assert!(
            GC_STAT_FAILURES.get() > before,
            "nora_gc_stat_failures_total must increment"
        );
    }

    /// #610 (hardening for #584): the GC delete path and a concurrent publish to
    /// the same key serialise through `publish_lock` — never a torn write, panic
    /// or deadlock. This races `run_gc(grace=0, false)` (which reaps orphans under the
    /// lock) against a writer re-putting the same keys under the SAME locks.
    /// Non-deterministic by nature; it asserts only that every key ends in a
    /// clean terminal state.
    #[tokio::test]
    async fn test_gc_concurrent_push_and_gc_stay_consistent() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let locks = test_publish_locks();

        let keys: Vec<String> = (0..16)
            .map(|i| format!("docker/race/blobs/sha256:race{:04}", i))
            .collect();
        for k in &keys {
            storage.put(k, b"orphan").await.unwrap();
        }

        let writer = {
            let storage = storage.clone();
            let locks = locks.clone();
            let keys = keys.clone();
            async move {
                for k in &keys {
                    let lock = crate::acquire_publish_lock(&locks, k);
                    let _guard = lock.lock().await;
                    let _ = storage.put(k, b"rewritten-by-concurrent-push").await;
                }
            }
        };

        let curation = no_curation();
        let (_gc, ()) = tokio::join!(
            run_gc(&storage, &locks, false, 0, false, false, 0, &curation),
            writer
        );

        // Every key is either reaped by GC or present with exactly one of the two
        // intended bodies — atomic writes guarantee no partial/torn content.
        for k in &keys {
            if let Ok(bytes) = storage.get(k).await {
                assert!(
                    bytes.as_ref() == b"orphan"
                        || bytes.as_ref() == b"rewritten-by-concurrent-push",
                    "key {k} has a torn body: {:?}",
                    bytes
                );
            }
        }
    }

    /// #596: a `.meta` validator sidecar is reaped when its npm metadata body is
    /// gone (orphan), kept when the body is present, and — crucially — a Maven
    /// artifact ending in `.meta` is NOT treated as a sidecar (no false delete).
    #[tokio::test]
    async fn test_gc_meta_sidecar_orphan_rule_is_npm_scoped() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Orphan npm .meta (no primary body) → reaped.
        storage
            .put("npm/orphan/metadata.json.meta", br#"{"etag":"v1"}"#)
            .await
            .unwrap();
        // npm .meta WITH its primary body → kept.
        storage
            .put("npm/live/metadata.json", b"body")
            .await
            .unwrap();
        storage
            .put("npm/live/metadata.json.meta", br#"{"etag":"v2"}"#)
            .await
            .unwrap();
        // Maven artifact literally ending in .meta, no primary → must NOT be a
        // sidecar candidate (false-delete guard).
        storage
            .put("maven/com/x/1.0/thing.meta", b"real-artifact")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert!(result.deleted >= 1);

        assert!(
            storage.get("npm/orphan/metadata.json.meta").await.is_err(),
            "orphan npm .meta must be reaped"
        );
        assert!(
            storage.get("npm/live/metadata.json.meta").await.is_ok(),
            "npm .meta with a live body must be kept"
        );
        assert!(
            storage.get("maven/com/x/1.0/thing.meta").await.is_ok(),
            "a Maven .meta artifact must never be treated as a sidecar"
        );
    }

    /// npm provenance sidecars (#1055) follow the `.meta` rule although `list()` hides
    /// them: one whose object is gone is reaped, a live one is kept.
    #[tokio::test]
    async fn test_gc_reaps_orphan_origin_sidecars() {
        for (_dir, storage) in both_backends() {
            test_gc_reaps_orphan_origin_sidecars_on(storage).await;
        }
    }

    async fn test_gc_reaps_orphan_origin_sidecars_on(storage: Storage) {
        use crate::registry::npm::origin_key;
        let gone = origin_key("npm/gone/tarballs/gone-1.0.0.tgz");
        let live = origin_key("npm/live/tarballs/live-1.0.0.tgz");
        storage.put(&gone, b"npm:https://r.example").await.unwrap();
        storage
            .put("npm/live/tarballs/live-1.0.0.tgz", b"tgz")
            .await
            .unwrap();
        storage.put(&live, b"npm:https://r.example").await.unwrap();

        run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;

        assert!(storage.get(&gone).await.is_err());
        assert!(storage.get(&live).await.is_ok());
        assert!(storage
            .get("npm/live/tarballs/live-1.0.0.tgz")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_docker_deletes_orphans() {
        for (_dir, storage) in both_backends() {
            test_gc_docker_deletes_orphans_on(storage).await;
        }
    }

    async fn test_gc_docker_deletes_orphans_on(storage: Storage) {
        let manifest = serde_json::json!({
            "config": {"digest": "sha256:configabc"},
            "layers": []
        });
        storage
            .put(
                "docker/test/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:configabc", b"config")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:orphan1", b"orphan")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 1);
        assert!(result.bytes_freed > 0);
        assert!(storage
            .get("docker/test/blobs/sha256:orphan1")
            .await
            .is_err());
        assert!(storage
            .get("docker/test/blobs/sha256:configabc")
            .await
            .is_ok());
    }

    /// The digest-named alias of a tag manifest is a root: pull-by-digest must
    /// keep working after GC (#949). Orphaned digest manifests take their
    /// .meta.json sidecar with them instead of leaking it.
    #[tokio::test]
    async fn test_gc_keeps_tag_manifest_digest_alias_and_reaps_sidecars() {
        for (_dir, storage) in both_backends() {
            test_gc_keeps_tag_manifest_digest_alias_and_reaps_sidecars_on(storage).await;
        }
    }

    async fn test_gc_keeps_tag_manifest_digest_alias_and_reaps_sidecars_on(storage: Storage) {
        use sha2::Digest;

        let manifest = serde_json::json!({
            "config": {"digest": "sha256:cfg"},
            "layers": []
        })
        .to_string();
        let digest = format!(
            "sha256:{}",
            hex::encode(sha2::Sha256::digest(manifest.as_bytes()))
        );
        let alias_key = format!("docker/test/manifests/{digest}.json");
        let alias_meta_key = format!("docker/test/manifests/{digest}.meta.json");

        storage
            .put("docker/test/manifests/latest.json", manifest.as_bytes())
            .await
            .unwrap();
        storage.put(&alias_key, manifest.as_bytes()).await.unwrap();
        storage.put(&alias_meta_key, b"{}").await.unwrap();
        storage
            .put("docker/test/blobs/sha256:cfg", b"cfg")
            .await
            .unwrap();

        // Untagged digest manifest: orphan, and its sidecars must go with it —
        // both the .meta.json and the #1114 .stats.json pull-stats sidecar.
        storage
            .put("docker/test/manifests/sha256:dead.json", b"{}")
            .await
            .unwrap();
        storage
            .put("docker/test/manifests/sha256:dead.meta.json", b"{}")
            .await
            .unwrap();
        storage
            .put(
                "docker/test/manifests/sha256:dead.stats.json",
                b"{\"downloads\":9,\"last_pulled\":1}",
            )
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.deleted, 3);
        assert!(storage.get(&alias_key).await.is_ok());
        assert!(storage.get(&alias_meta_key).await.is_ok());
        assert!(storage
            .get("docker/test/manifests/sha256:dead.json")
            .await
            .is_err());
        assert!(storage
            .get("docker/test/manifests/sha256:dead.meta.json")
            .await
            .is_err());
        assert!(
            storage
                .get("docker/test/manifests/sha256:dead.stats.json")
                .await
                .is_err(),
            "the orphan manifest's .stats.json sidecar must be reaped with it"
        );
    }

    /// an orphan digest manifest WITHOUT a .meta.json (best-effort
    /// meta write failed) still has its .stats.json reaped with it.
    #[tokio::test]
    async fn gc_reaps_stats_sidecar_without_meta() {
        for (_dir, storage) in both_backends() {
            gc_reaps_stats_sidecar_without_meta_on(storage).await;
        }
    }

    async fn gc_reaps_stats_sidecar_without_meta_on(storage: Storage) {
        storage
            .put("docker/t/manifests/sha256:dead.json", b"{}")
            .await
            .unwrap();
        storage
            .put(
                "docker/t/manifests/sha256:dead.stats.json",
                b"{\"downloads\":1,\"last_pulled\":1}",
            )
            .await
            .unwrap();
        run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert!(storage
            .get("docker/t/manifests/sha256:dead.stats.json")
            .await
            .is_err());
    }

    /// Manifest list (image index) tag transitively protects sub-manifest blobs.
    #[tokio::test]
    async fn test_gc_manifest_list_references() {
        for (_dir, storage) in both_backends() {
            test_gc_manifest_list_references_on(storage).await;
        }
    }

    async fn test_gc_manifest_list_references_on(storage: Storage) {
        // Manifest list (image index) references two sub-manifests by digest.
        let manifest = serde_json::json!({
            "manifests": [
                {"digest": "sha256:platformA", "size": 100},
                {"digest": "sha256:platformB", "size": 200}
            ]
        });
        // Sub-manifests (stored as digest-keyed files) reference actual blobs.
        let sub_a = serde_json::json!({
            "config": {"digest": "sha256:cfg_a"},
            "layers": [{"digest": "sha256:layer_a", "size": 50}]
        });
        let sub_b = serde_json::json!({
            "config": {"digest": "sha256:cfg_b"},
            "layers": [{"digest": "sha256:layer_b", "size": 60}]
        });
        storage
            .put(
                "docker/multi/manifests/latest.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:platformA.json",
                sub_a.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:platformB.json",
                sub_b.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_a", b"cfg-a")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_a", b"layer-a")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_b", b"cfg-b")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_b", b"layer-b")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 0);
    }

    // -- #655: Tag-rooted Docker GC tests --

    /// #655 (part 2): Two tags with different blobs — all blobs are tag-reachable,
    /// no orphans detected.
    #[tokio::test]
    async fn test_gc_tag_rooted_no_orphans_for_tagged_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest_a = serde_json::json!({
            "config": {"digest": "sha256:cfg_a"},
            "layers": [{"digest": "sha256:layer_a", "size": 100}]
        });
        let manifest_b = serde_json::json!({
            "config": {"digest": "sha256:cfg_b"},
            "layers": [{"digest": "sha256:layer_b", "size": 200}]
        });
        storage
            .put(
                "docker/repo/manifests/v1.json",
                manifest_a.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/repo/manifests/v2.json",
                manifest_b.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:cfg_a", b"config-a")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:layer_a", b"layer-a")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:cfg_b", b"config-b")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:layer_b", b"layer-b")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;
        assert_eq!(result.orphans.len(), 0, "all blobs are tag-referenced");
    }

    /// #655 (part 2): Re-pushing a tag with new content makes the OLD digest
    /// manifest and its exclusive blobs orphaned.
    #[tokio::test]
    async fn test_gc_tag_rooted_repush_orphans_old_blobs() {
        for (_dir, storage) in both_backends() {
            test_gc_tag_rooted_repush_orphans_old_blobs_on(storage).await;
        }
    }

    async fn test_gc_tag_rooted_repush_orphans_old_blobs_on(storage: Storage) {
        // Simulate: tag "latest" was pushed with content A, then re-pushed with B.
        // After re-push, the tag manifest points to B's content. The old digest
        // manifest (sha256:old_digest) still exists alongside B.

        let old_manifest = serde_json::json!({
            "config": {"digest": "sha256:old_config"},
            "layers": [{"digest": "sha256:old_layer", "size": 100}]
        });
        let new_manifest = serde_json::json!({
            "config": {"digest": "sha256:new_config"},
            "layers": [{"digest": "sha256:new_layer", "size": 200}]
        });

        // Current tag points to new content
        storage
            .put(
                "docker/repo/manifests/latest.json",
                new_manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        // Old digest manifest lingers from previous push
        storage
            .put(
                "docker/repo/manifests/sha256:old_digest.json",
                old_manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        // New digest manifest (current)
        storage
            .put(
                "docker/repo/manifests/sha256:new_digest.json",
                new_manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();

        // Blobs for both versions
        storage
            .put("docker/repo/blobs/sha256:old_config", b"old-cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:old_layer", b"old-layer")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:new_config", b"new-cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:new_layer", b"new-layer")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;

        // Old blobs (old_config, old_layer) are orphaned because only the tag
        // manifest (latest.json) is consulted, and it references new_* blobs.
        let orphan_blobs: Vec<&String> = result
            .orphans
            .iter()
            .filter(|k| k.contains("/blobs/"))
            .collect();
        assert_eq!(orphan_blobs.len(), 2, "old config + old layer are orphaned");
        assert!(
            orphan_blobs.iter().any(|k| k.contains("old_config")),
            "old config blob must be orphaned"
        );
        assert!(
            orphan_blobs.iter().any(|k| k.contains("old_layer")),
            "old layer blob must be orphaned"
        );

        // New blobs must NOT be orphaned
        assert!(
            !result.orphans.iter().any(|k| k.contains("new_config")),
            "new config blob must be kept"
        );
        assert!(
            !result.orphans.iter().any(|k| k.contains("new_layer")),
            "new layer blob must be kept"
        );

        // The old digest manifest itself should be detected as orphaned
        let orphan_manifests: Vec<&String> = result
            .orphans
            .iter()
            .filter(|k| k.contains("/manifests/"))
            .collect();
        assert_eq!(
            orphan_manifests.len(),
            2,
            "both orphan digest manifests (old + new, new is not tag-reachable as sub-manifest)"
        );
        assert!(
            orphan_manifests
                .iter()
                .any(|k| k.contains("sha256:old_digest")),
            "old digest manifest must be orphaned"
        );
    }

    /// #655 (part 2): A manifest list tag transitively protects sub-manifests'
    /// blobs. Digest-keyed sub-manifests referenced by the index are resolved
    /// in step 3 and their blobs kept.
    #[tokio::test]
    async fn test_gc_tag_rooted_manifest_list_transitive() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Tag "latest" is a manifest list (image index)
        let index = serde_json::json!({
            "manifests": [
                {"digest": "sha256:sub_amd64", "size": 100, "platform": {"architecture": "amd64"}},
                {"digest": "sha256:sub_arm64", "size": 100, "platform": {"architecture": "arm64"}}
            ]
        });
        // Sub-manifest for amd64
        let sub_amd64 = serde_json::json!({
            "config": {"digest": "sha256:cfg_amd64"},
            "layers": [{"digest": "sha256:layer_amd64", "size": 500}]
        });
        // Sub-manifest for arm64
        let sub_arm64 = serde_json::json!({
            "config": {"digest": "sha256:cfg_arm64"},
            "layers": [{"digest": "sha256:layer_arm64", "size": 600}]
        });

        storage
            .put(
                "docker/multi/manifests/latest.json",
                index.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:sub_amd64.json",
                sub_amd64.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "docker/multi/manifests/sha256:sub_arm64.json",
                sub_arm64.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_amd64", b"cfg-amd64")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_amd64", b"layer-amd64")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:cfg_arm64", b"cfg-arm64")
            .await
            .unwrap();
        storage
            .put("docker/multi/blobs/sha256:layer_arm64", b"layer-arm64")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;
        assert_eq!(
            result.orphans.len(),
            0,
            "all blobs and sub-manifests are transitively reachable from the tag"
        );
    }

    /// #655 (part 2): A digest manifest with no tag pointing to it (and not a
    /// sub-manifest of any tagged manifest list) is detected as an orphan.
    #[tokio::test]
    async fn test_gc_tag_rooted_orphan_digest_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let tagged = serde_json::json!({
            "config": {"digest": "sha256:live_cfg"},
            "layers": [{"digest": "sha256:live_layer", "size": 100}]
        });
        let orphan = serde_json::json!({
            "config": {"digest": "sha256:dead_cfg"},
            "layers": [{"digest": "sha256:dead_layer", "size": 200}]
        });

        // A proper tagged manifest
        storage
            .put(
                "docker/repo/manifests/v1.json",
                tagged.to_string().as_bytes(),
            )
            .await
            .unwrap();
        // A digest-only manifest — no tag points to it
        storage
            .put(
                "docker/repo/manifests/sha256:orphan_digest.json",
                orphan.to_string().as_bytes(),
            )
            .await
            .unwrap();

        // Blobs for both
        storage
            .put("docker/repo/blobs/sha256:live_cfg", b"cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:live_layer", b"layer")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:dead_cfg", b"dead-cfg")
            .await
            .unwrap();
        storage
            .put("docker/repo/blobs/sha256:dead_layer", b"dead-layer")
            .await
            .unwrap();

        let result = detect_docker_orphans(&storage).await;

        // The orphan digest manifest itself
        assert!(
            result
                .orphans
                .iter()
                .any(|k| k.contains("sha256:orphan_digest")),
            "digest manifest with no tag must be orphaned"
        );
        // Its exclusive blobs
        assert!(
            result.orphans.iter().any(|k| k.contains("dead_cfg")),
            "blob only referenced by orphaned digest manifest must be orphaned"
        );
        assert!(
            result.orphans.iter().any(|k| k.contains("dead_layer")),
            "blob only referenced by orphaned digest manifest must be orphaned"
        );
        // Live blobs must NOT be orphaned
        assert!(
            !result.orphans.iter().any(|k| k.contains("live_cfg")),
            "tag-referenced blob must be kept"
        );
        assert!(
            !result.orphans.iter().any(|k| k.contains("live_layer")),
            "tag-referenced blob must be kept"
        );
    }

    #[tokio::test]
    async fn test_gc_scans_all_registries() {
        for (_dir, storage) in both_backends() {
            test_gc_scans_all_registries_on(storage).await;
        }
    }

    async fn test_gc_scans_all_registries_on(storage: Storage) {
        // Cargo: crate without index = orphan
        storage
            .put("cargo/serde/1.0.0/serde-1.0.0.crate", b"crate-data")
            .await
            .unwrap();
        // Go: only .zip without .info = incomplete version
        storage
            .put("go/cache/download/mod/@v/v1.0.0.zip", b"zip")
            .await
            .unwrap();
        // Raw: no GC coverage
        storage.put("raw/some-file.txt", b"raw-data").await.unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        // Cargo crate without index entry = 1 orphan
        // Go .zip without .info = 1 orphan (incomplete version)
        assert_eq!(result.orphaned, 2);
        // Only raw remains uncovered
        assert_eq!(result.uncovered.len(), 1);
        assert_eq!(result.uncovered[0].0, "raw");
    }

    // -- Checksum orphan tests --

    #[tokio::test]
    async fn test_gc_go_complete_version_no_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("go/example.com/mod/@v/v1.0.0.info", b"{}")
            .await
            .unwrap();
        storage
            .put("go/example.com/mod/@v/v1.0.0.mod", b"module")
            .await
            .unwrap();
        storage
            .put("go/example.com/mod/@v/v1.0.0.zip", b"zip")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            result.orphaned, 0,
            "complete Go version should have no orphans"
        );
    }

    #[tokio::test]
    async fn test_gc_go_incomplete_version() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Only .mod — missing .info and .zip
        storage
            .put("go/example.com/mod/@v/v1.0.0.mod", b"module")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1);
        assert!(result.orphan_keys[0].ends_with(".mod"));
    }

    /// Rows G1/G2: a crate's name record (`cargo/_names/<canon>`) is kept while a stored crate has that
    /// canon in any spelling, and collected with the last one; a record no crate has the canon of is
    /// an orphan.
    #[tokio::test]
    async fn a_name_record_lives_and_goes_with_its_crate() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            // my-crate: published and alive; its record is kept.
            "cargo/index/my/-c/my-crate",
            "cargo/index-entries/my/-c/my-crate/1.0.0.json",
            "cargo/my-crate/1.0.0/my-crate-1.0.0.crate",
            "cargo/_names/my-crate",
            // gone-crate: its index has no .crate left, so it goes, and its record with it.
            "cargo/index/go/ne/gone_crate",
            "cargo/index-entries/go/ne/gone_crate/1.0.0.json",
            "cargo/_names/gone-crate",
            // a record no crate has the canon of.
            "cargo/_names/never-published",
            // a crate named `names` (it exists on crates.io): its files are a crate's, not records.
            "cargo/index/na/me/names",
            "cargo/index-entries/na/me/names/0.14.0.json",
            "cargo/names/0.14.0/names-0.14.0.crate",
            "cargo/names/metadata.json",
            "cargo/_names/names",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        assert!(!result
            .orphans
            .contains(&"cargo/_names/my-crate".to_string()));
        assert!(result
            .orphans
            .contains(&"cargo/_names/gone-crate".to_string()));
        assert!(result
            .orphans
            .contains(&"cargo/_names/never-published".to_string()));
        assert!(!result
            .orphans
            .contains(&"cargo/my-crate/1.0.0/my-crate-1.0.0.crate".to_string()));
        for key in [
            "cargo/index/na/me/names",
            "cargo/index-entries/na/me/names/0.14.0.json",
            "cargo/names/0.14.0/names-0.14.0.crate",
            "cargo/names/metadata.json",
            "cargo/_names/names",
        ] {
            assert!(
                !result.orphans.contains(&key.to_string()),
                "{key} collected"
            );
        }
    }

    /// An orphan index takes its own entries with it, never those of a crate whose name it starts.
    #[tokio::test]
    async fn an_orphan_index_takes_only_its_own_entries() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "cargo/index/se/rd/serde",
            "cargo/index-entries/se/rd/serde/1.0.0.json",
            "cargo/index/se/rd/serde-derive",
            "cargo/index-entries/se/rd/serde-derive/1.0.0.json",
            "cargo/serde-derive/1.0.0/serde-derive-1.0.0.crate",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        assert!(result
            .orphans
            .contains(&"cargo/index/se/rd/serde".to_string()));
        assert!(result
            .orphans
            .contains(&"cargo/index-entries/se/rd/serde/1.0.0.json".to_string()));
        for key in [
            "cargo/index/se/rd/serde-derive",
            "cargo/index-entries/se/rd/serde-derive/1.0.0.json",
            "cargo/serde-derive/1.0.0/serde-derive-1.0.0.crate",
        ] {
            assert!(!result.orphans.contains(&key.to_string()), "{key}");
        }
    }

    /// A crate file is kept while any index key names its crate — the index, NORA's upstream copy,
    /// the assembled index or a per-version entry — whatever the name's length; a crate file with
    /// none is an orphan.
    #[tokio::test]
    async fn a_crate_file_with_any_index_key_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "cargo/index-upstream/it/oa/itoa",
            "cargo/itoa/1.0.11/itoa-1.0.11.crate",
            "cargo/index-assembled/pu/b1/pub1",
            "cargo/pub1/0.1.0/pub1-0.1.0.crate",
            "cargo/index-entries/pu/b2/pub2/0.1.0.json",
            "cargo/pub2/0.1.0/pub2-0.1.0.crate",
            "cargo/index/1/a",
            "cargo/a/0.1.0/a-0.1.0.crate",
            "cargo/index/2/ab",
            "cargo/ab/0.1.0/ab-0.1.0.crate",
            "cargo/lone/1.0.0/lone-1.0.0.crate",
            "cargo/index/config.json",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        for key in [
            "cargo/itoa/1.0.11/itoa-1.0.11.crate",
            "cargo/pub1/0.1.0/pub1-0.1.0.crate",
            "cargo/pub2/0.1.0/pub2-0.1.0.crate",
            "cargo/a/0.1.0/a-0.1.0.crate",
            "cargo/ab/0.1.0/ab-0.1.0.crate",
            "cargo/index-upstream/it/oa/itoa",
            "cargo/index/1/a",
            "cargo/index/config.json",
        ] {
            assert!(
                !result.orphans.contains(&key.to_string()),
                "{key} taken for an orphan"
            );
        }
        assert!(result
            .orphans
            .contains(&"cargo/lone/1.0.0/lone-1.0.0.crate".to_string()));
    }

    /// NORA's upstream copy of a crate's index and the index it assembled are collected like the
    /// index itself: an orphan when no `.crate` of that crate is stored, kept when one is (one- and
    /// two-letter names included).
    #[tokio::test]
    async fn cargo_upstream_copy_is_an_orphan_without_crate_files() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for key in [
            "cargo/index-upstream/se/rd/serde",
            "cargo/index-upstream/to/ki/tokio",
            "cargo/index-upstream/1/a",
            "cargo/index-upstream/1/b",
            "cargo/index-assembled/se/rd/serde",
            "cargo/index-assembled/to/ki/tokio",
            "cargo/index-assembled/2/cd",
            "cargo/tokio/1.0.0/tokio-1.0.0.crate",
            "cargo/a/0.1.0/a-0.1.0.crate",
        ] {
            storage.put(key, b"x").await.unwrap();
        }
        let result = detect_cargo_orphans(&storage).await;
        for (key, orphan) in [
            ("cargo/index-upstream/se/rd/serde", true),
            ("cargo/index-upstream/to/ki/tokio", false),
            ("cargo/index-upstream/1/a", false),
            ("cargo/index-upstream/1/b", true),
            ("cargo/index-assembled/se/rd/serde", true),
            ("cargo/index-assembled/to/ki/tokio", false),
            ("cargo/index-assembled/2/cd", true),
        ] {
            assert_eq!(result.orphans.contains(&key.to_string()), orphan, "{key}");
        }
    }

    #[tokio::test]
    async fn test_gc_cargo_matching_index_no_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("cargo/serde/1.0.0/serde-1.0.0.crate", b"crate")
            .await
            .unwrap();
        storage
            .put("cargo/index/se/rd/serde", b"index-data")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            result.orphaned, 0,
            "cargo with matching index should have no orphans"
        );
    }

    #[tokio::test]
    async fn test_gc_cargo_orphan_index_without_crate() {
        for (_dir, storage) in both_backends() {
            test_gc_cargo_orphan_index_without_crate_on(storage).await;
        }
    }

    async fn test_gc_cargo_orphan_index_without_crate_on(storage: Storage) {
        // Index entry but no .crate file
        storage
            .put("cargo/index/se/rd/serde", b"index-data")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1);
        assert!(result.orphan_keys[0].contains("index"));
    }

    // -- Checksum orphan tests --

    #[tokio::test]
    async fn test_gc_maven_checksum_orphan() {
        for (_dir, storage) in both_backends() {
            test_gc_maven_checksum_orphan_on(storage).await;
        }
    }

    async fn test_gc_maven_checksum_orphan_on(storage: Storage) {
        // Primary artifact exists with its checksums
        storage
            .put("maven/com/example/1.0/lib.jar", b"jar-data")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha256", b"abc123")
            .await
            .unwrap();
        // Orphan checksum — primary artifact was deleted
        storage
            .put("maven/com/example/1.0/old.jar.sha256", b"dead")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/old.jar.md5", b"dead")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 2);
        assert_eq!(result.deleted, 2);
        // Non-orphan checksum still exists
        assert!(storage
            .get("maven/com/example/1.0/lib.jar.sha256")
            .await
            .is_ok());
        // Primary artifact untouched
        assert!(storage.get("maven/com/example/1.0/lib.jar").await.is_ok());
    }

    #[tokio::test]
    async fn test_gc_npm_checksum_orphan() {
        for (_dir, storage) in both_backends() {
            test_gc_npm_checksum_orphan_on(storage).await;
        }
    }

    async fn test_gc_npm_checksum_orphan_on(storage: Storage) {
        storage
            .put("npm/lodash/tarballs/lodash-4.17.21.tgz", b"tarball")
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-4.17.21.tgz.sha256", b"hash")
            .await
            .unwrap();
        // Orphan: tarball deleted but hash remains
        storage
            .put("npm/lodash/tarballs/lodash-3.0.0.tgz.sha256", b"old-hash")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 1);
        assert!(storage
            .get("npm/lodash/tarballs/lodash-4.17.21.tgz.sha256")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_gc_pypi_checksum_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("pypi/flask/flask-2.0.tar.gz", b"package")
            .await
            .unwrap();
        storage
            .put("pypi/flask/flask-2.0.tar.gz.sha256", b"hash")
            .await
            .unwrap();
        // Orphan
        storage
            .put("pypi/flask/flask-1.0.tar.gz.sha256", b"old-hash")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1);
        assert_eq!(result.deleted, 1);
    }

    #[tokio::test]
    async fn test_gc_mixed_docker_and_checksum_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Docker: 1 referenced blob + 1 orphan
        let manifest = serde_json::json!({
            "config": {"digest": "sha256:config1"},
            "layers": []
        });
        storage
            .put(
                "docker/app/manifests/v1.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:config1", b"config")
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:stale-blob", b"stale")
            .await
            .unwrap();

        // Maven: 1 orphan checksum
        storage
            .put("maven/com/test/1.0/lib.jar.sha1", b"orphan-hash")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 2); // 1 docker blob + 1 maven checksum
        assert_eq!(result.deleted, 2);
    }

    #[tokio::test]
    async fn test_gc_no_checksum_orphans_when_all_valid() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("maven/com/example/1.0/lib.jar", b"data")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.md5", b"hash")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha1", b"hash")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha256", b"hash")
            .await
            .unwrap();
        storage
            .put("maven/com/example/1.0/lib.jar.sha512", b"hash")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        // 4 checksums scanned, 0 orphans
        assert_eq!(result.total_candidates, 4);
        assert_eq!(result.orphaned, 0);
    }

    #[tokio::test]
    async fn test_gc_bytes_freed_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let manifest = serde_json::json!({"config": {"digest": "sha256:cfg"}, "layers": []});
        storage
            .put(
                "docker/x/manifests/v1.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/x/blobs/sha256:cfg", b"c")
            .await
            .unwrap();
        storage
            .put("docker/x/blobs/sha256:dead", b"12345")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.deleted, 1);
        assert_eq!(result.bytes_freed, 5); // "12345" = 5 bytes
    }

    // -- Metadata phantom tests --

    #[tokio::test]
    async fn test_gc_npm_no_phantoms() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // metadata + matching tarball
        let meta = serde_json::json!({
            "versions": {"1.0.0": {"name": "lodash"}},
            "time": {"1.0.0": "2024-01-15T10:30:00Z"}
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-1.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.metadata_phantoms_removed, 0);
    }

    #[tokio::test]
    async fn test_gc_npm_phantom_detected_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // metadata references 1.0.0 and 2.0.0, but only 2.0.0 tarball exists
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": {"name": "lodash"},
                "2.0.0": {"name": "lodash"}
            },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "2.0.0": "2024-06-01T00:00:00Z"
            }
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.metadata_phantoms_removed, 1);

        // Dry run: metadata should be unchanged
        let data = storage.get("npm/lodash/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(json["versions"]["1.0.0"].is_object()); // still there
    }

    #[tokio::test]
    async fn test_gc_npm_phantom_cleaned() {
        for (_dir, storage) in both_backends() {
            test_gc_npm_phantom_cleaned_on(storage).await;
        }
    }

    async fn test_gc_npm_phantom_cleaned_on(storage: Storage) {
        let meta = serde_json::json!({
            "versions": {
                "1.0.0": {"name": "lodash"},
                "2.0.0": {"name": "lodash"}
            },
            "time": {
                "1.0.0": "2024-01-01T00:00:00Z",
                "2.0.0": "2024-06-01T00:00:00Z"
            }
        });
        storage
            .put(
                "npm/lodash/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/lodash/tarballs/lodash-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.metadata_phantoms_removed, 1);

        // Verify phantom was removed
        let data = storage.get("npm/lodash/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(json["versions"]["1.0.0"].is_null());
        assert!(json["versions"]["2.0.0"].is_object());
        assert!(json["time"]["1.0.0"].is_null());
        assert!(json["time"]["2.0.0"].is_string());
    }

    #[tokio::test]
    async fn test_gc_pypi_no_phantoms() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let meta = serde_json::json!({
            "releases": {
                "1.0.0": [{"filename": "flask-1.0.0.tar.gz"}]
            }
        });
        storage
            .put(
                "pypi/flask/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("pypi/flask/flask-1.0.0.tar.gz", b"package")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.metadata_phantoms_removed, 0);
    }

    #[tokio::test]
    async fn test_gc_pypi_phantom_detected() {
        for (_dir, storage) in both_backends() {
            test_gc_pypi_phantom_detected_on(storage).await;
        }
    }

    async fn test_gc_pypi_phantom_detected_on(storage: Storage) {
        let meta = serde_json::json!({
            "releases": {
                "1.0.0": [{"filename": "flask-1.0.0.tar.gz"}],
                "2.0.0": [{"filename": "flask-2.0.0.tar.gz"}]
            }
        });
        storage
            .put(
                "pypi/flask/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        // Only 2.0.0 tarball exists
        storage
            .put("pypi/flask/flask-2.0.0.tar.gz", b"package")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.metadata_phantoms_removed, 1);

        // Verify phantom was removed
        let data = storage.get("pypi/flask/metadata.json").await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&data).unwrap();
        assert!(json["releases"]["1.0.0"].is_null());
        assert!(json["releases"]["2.0.0"].is_array());
    }

    #[tokio::test]
    async fn test_gc_mixed_orphans_and_phantoms() {
        for (_dir, storage) in both_backends() {
            test_gc_mixed_orphans_and_phantoms_on(storage).await;
        }
    }

    async fn test_gc_mixed_orphans_and_phantoms_on(storage: Storage) {
        // Docker: 1 orphan blob
        let manifest = serde_json::json!({
            "config": {"digest": "sha256:cfg1"},
            "layers": []
        });
        storage
            .put(
                "docker/app/manifests/v1.json",
                manifest.to_string().as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:cfg1", b"config")
            .await
            .unwrap();
        storage
            .put("docker/app/blobs/sha256:stale", b"old")
            .await
            .unwrap();

        // npm: 1 phantom version
        let meta = serde_json::json!({
            "versions": {"1.0.0": {}, "2.0.0": {}},
            "time": {"1.0.0": "2024-01-01T00:00:00Z", "2.0.0": "2024-06-01T00:00:00Z"}
        });
        storage
            .put(
                "npm/test-pkg/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/test-pkg/tarballs/test-pkg-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &test_publish_locks(),
            false,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(result.orphaned, 1); // docker blob
        assert_eq!(result.deleted, 1);
        assert_eq!(result.metadata_phantoms_removed, 1); // npm phantom
    }

    /// npm phantom cleanup must be skipped when npm is in proxy mode (#925).
    /// Proxy metadata is upstream-authoritative; missing local tarballs are
    /// expected (on-demand caching), not orphan signals.
    #[tokio::test]
    async fn test_gc_npm_proxy_skips_phantom_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // npm metadata with 2 versions, but only 1 tarball — a "phantom" in
        // hosted mode, but legitimate in proxy mode.
        let meta = serde_json::json!({
            "versions": {"1.0.0": {}, "2.0.0": {}},
            "time": {"1.0.0": "2024-01-01T00:00:00Z", "2.0.0": "2024-06-01T00:00:00Z"}
        });
        storage
            .put(
                "npm/express/metadata.json",
                serde_json::to_vec(&meta).unwrap().as_slice(),
            )
            .await
            .unwrap();
        storage
            .put("npm/express/tarballs/express-2.0.0.tgz", b"tarball")
            .await
            .unwrap();

        // Hosted mode: phantom is cleaned
        let hosted = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            hosted.metadata_phantoms_removed, 1,
            "hosted: phantom detected"
        );

        // Proxy mode: phantom cleanup is skipped entirely
        let proxy = run_gc(
            &storage,
            &test_publish_locks(),
            true,
            0,
            true,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert_eq!(
            proxy.metadata_phantoms_removed, 0,
            "proxy: npm phantom cleanup must be skipped"
        );
    }

    // -- #866: Proxy-cache eviction tests --

    /// Basic eviction: 5 proxy files at 100 bytes each = 500 bytes total.
    /// Cap = 300 → 2 oldest files evicted (freeing 200 bytes → 300 remaining).
    #[tokio::test]
    async fn test_evict_proxy_cache_basic() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());

        // Create 5 proxy files with staggered mtime
        let payload = vec![0u8; 100];
        for i in 0..5u32 {
            let key = format!("rpm/repo/Packages/{}-1.0.rpm", i);
            storage.put(&key, &payload).await.unwrap();
            // Set mtime: file 0 is oldest, file 4 is newest
            let mtime = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + u64::from(i) * 1000);
            std::fs::File::options()
                .write(true)
                .open(data.join(&key))
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }

        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 300, false, &no_curation()).await;
        assert_eq!(result.total_bytes, 500);
        assert_eq!(result.evicted_files, 2, "2 oldest files evicted");
        assert_eq!(result.bytes_freed, 200);

        // Files 0 and 1 (oldest) should be gone
        assert!(storage.get("rpm/repo/Packages/0-1.0.rpm").await.is_err());
        assert!(storage.get("rpm/repo/Packages/1-1.0.rpm").await.is_err());
        // Files 2-4 still present
        assert!(storage.get("rpm/repo/Packages/2-1.0.rpm").await.is_ok());
        assert!(storage.get("rpm/repo/Packages/3-1.0.rpm").await.is_ok());
        assert!(storage.get("rpm/repo/Packages/4-1.0.rpm").await.is_ok());
    }

    #[tokio::test]
    async fn docker_proxy_cache_evicts_oldest_proxied_blobs_only() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        let blob = |ns: &str, i: u32| format!("docker/{ns}/library/alpine/blobs/sha256:{i:064}");
        for i in 0..3u32 {
            put_aged(&storage, &data, &blob("docker.io", i), 100, u64::from(i)).await;
        }
        put_aged(&storage, &data, &blob("ghcr.io", 3), 100, 3).await;
        // Proxied manifest, a pushed image and an unconfigured namespace: never candidates.
        let manifest = "docker/docker.io/library/alpine/manifests/3.20.json";
        let pushed = "docker/team/app/blobs/sha256:".to_string() + &"a".repeat(64);
        // A pushed image named like an upstream namespace: its blobs sit right under it.
        let pushed_ns_named = "docker/docker.io/blobs/sha256:".to_string() + &"b".repeat(64);
        let other = blob("quay.io", 9);
        let kept = [
            manifest,
            pushed.as_str(),
            pushed_ns_named.as_str(),
            other.as_str(),
        ];
        for key in kept {
            put_aged(&storage, &data, key, 1000, 0).await;
        }
        let namespaces = ["docker.io".to_string(), "ghcr.io".to_string()];

        let preview =
            evict_docker_proxy_cache(&storage, &test_publish_locks(), 250, &namespaces, true).await;
        assert_eq!((preview.total_bytes, preview.evicted_files), (400, 2));
        assert!(
            storage.get(&blob("docker.io", 0)).await.is_ok(),
            "dry run deletes nothing"
        );

        let off =
            evict_docker_proxy_cache(&storage, &test_publish_locks(), 0, &namespaces, false).await;
        assert_eq!(off.evicted_files, 0, "0 = disabled");

        let result =
            evict_docker_proxy_cache(&storage, &test_publish_locks(), 250, &namespaces, false)
                .await;
        assert_eq!(
            (result.total_bytes, result.evicted_files, result.bytes_freed),
            (400, 2, 200)
        );
        assert!(storage.get(&blob("docker.io", 0)).await.is_err());
        assert!(storage.get(&blob("docker.io", 1)).await.is_err());
        assert!(storage.get(&blob("docker.io", 2)).await.is_ok());
        assert!(storage.get(&blob("ghcr.io", 3)).await.is_ok());
        for key in kept {
            assert!(storage.get(key).await.is_ok(), "{key} kept");
        }
    }

    /// Store `size` bytes at `key` with an mtime that orders it by `age` (0 = oldest).
    async fn put_aged(storage: &Storage, data: &std::path::Path, key: &str, size: usize, age: u64) {
        storage.put(key, &vec![0u8; size]).await.unwrap();
        let mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000 + age);
        std::fs::File::options()
            .write(true)
            .open(data.join(key))
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    fn curation_with_internal(patterns: &[&str]) -> crate::curation::CurationEngine {
        let mut engine = no_curation();
        engine.set_namespace_filter(Box::new(crate::curation::NamespaceFilter::new(
            patterns.iter().map(|p| p.to_string()).collect(),
        )));
        engine
    }

    /// C22: the NuGet proxy cache is size-bounded like rpm/deb. Only proxied
    /// `.nupkg`/`.nuspec` count: hosted packages (`nuget/hosted/`), imported ones (their
    /// flat-container copy is the only one), `index.json` and internal-namespace IDs
    /// (never refetchable) are never evicted.
    #[tokio::test]
    async fn test_evict_proxy_cache_nuget_flatcontainer() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        let kept = [
            "nuget/flatcontainer/old.pkg/index.json",
            "nuget/hosted/maestra.lib/1.0.0/maestra.lib.1.0.0.nupkg",
            "nuget/hosted-meta/maestra.lib.json",
            "nuget/flatcontainer/maestra.seeded/1.0.0/maestra.seeded.1.0.0.nupkg",
            // `nora import`: marker, record and the flat-container copy, older than any.
            "nuget/hosted/corp.imported/imported",
            "nuget/hosted/corp.imported/1.0.0.json",
            "nuget/flatcontainer/corp.imported/1.0.0/corp.imported.1.0.0.nupkg",
            "nuget/hosted/corp.marked/imported",
            "nuget/flatcontainer/corp.marked/1.0.0/corp.marked.1.0.0.nupkg",
        ];
        for key in kept {
            put_aged(&storage, &data, key, 100, 0).await;
        }
        let old = [
            "nuget/flatcontainer/old.pkg/1.0.0/old.pkg.1.0.0.nupkg",
            "nuget/flatcontainer/old.pkg/1.0.0/old.pkg.nuspec",
        ];
        for (age, key) in old.iter().enumerate() {
            put_aged(&storage, &data, key, 100, 10 + age as u64).await;
        }
        let new = "nuget/flatcontainer/new.pkg/2.0.0/new.pkg.2.0.0.nupkg";
        put_aged(&storage, &data, new, 100, 100).await;

        let curation = curation_with_internal(&["maestra.*"]);
        let preview =
            evict_proxy_cache(&storage, &test_publish_locks(), 100, true, &curation).await;
        assert_eq!((preview.total_bytes, preview.evicted_files), (300, 2));
        assert!(
            storage.stat(old[0]).await.is_some(),
            "dry run deletes nothing"
        );

        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 100, false, &curation).await;
        assert_eq!(result.total_bytes, 300);
        assert_eq!(result.evicted_files, 2);
        for key in old {
            assert!(storage.stat(key).await.is_none(), "{key} evicted");
        }
        for key in kept.iter().chain([&new]) {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    /// C22: npm tarballs cached from an upstream (they carry a provenance sidecar,
    /// #1055) are evicted with their sidecar; published tarballs, packuments and
    /// internal-namespace packages are not.
    #[tokio::test]
    async fn test_evict_proxy_cache_npm_proxied_tarballs_only() {
        use crate::registry::npm::origin_key;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        let proxied_old = "npm/lodash/tarballs/lodash-4.17.21.tgz";
        let proxied_new = "npm/@scope/pkg/tarballs/pkg-1.0.0.tgz";
        let internal = "npm/@maestra/internal/tarballs/internal-1.0.0.tgz";
        let packument = "npm/lodash/metadata.json";
        let published = "npm/mine/tarballs/mine-1.0.0.tgz";
        for key in [internal, packument, published] {
            put_aged(&storage, &data, key, 100, 0).await;
        }
        put_aged(&storage, &data, proxied_old, 100, 10).await;
        put_aged(&storage, &data, proxied_new, 100, 100).await;
        for key in [proxied_old, proxied_new, internal, packument] {
            storage
                .put(&origin_key(key), b"npm:https://registry.npmjs.org")
                .await
                .unwrap();
        }

        let curation = curation_with_internal(&["@maestra/*"]);
        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 100, false, &curation).await;
        assert_eq!(result.total_bytes, 200);
        assert_eq!(result.evicted_files, 1);
        assert!(storage.stat(proxied_old).await.is_none());
        assert!(storage.stat(&origin_key(proxied_old)).await.is_none());
        for key in [proxied_new, internal, packument, published] {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
        assert!(storage.stat(&origin_key(proxied_new)).await.is_some());
    }

    /// C22: PyPI files cached from an upstream (provenance marker) are evicted, LRU,
    /// together with their sidecars and hash markers; uploaded files (no marker) and
    /// internal-namespace projects never are.
    #[tokio::test]
    async fn test_evict_proxy_cache_pypi_proxied_files_only() {
        use crate::registry::npm::origin_key;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        let proxied_old = "pypi/requests/requests-2.0.tar.gz";
        let proxied_new = "pypi/requests/requests-2.1.tar.gz";
        let internal = "pypi/corp-lib/corp-lib-1.0.tar.gz";
        let uploaded = "pypi/mine/mine-1.0.tar.gz";
        put_aged(&storage, &data, uploaded, 100, 0).await;
        put_aged(&storage, &data, internal, 100, 0).await;
        put_aged(&storage, &data, proxied_old, 100, 10).await;
        put_aged(&storage, &data, proxied_new, 100, 100).await;
        for key in [proxied_old, proxied_new, internal] {
            storage.put(&origin_key(key), b"sha").await.unwrap();
        }
        let marker_root = crate::registry::PYPI_HASH_MARKER_PREFIX;
        let hash_marker = format!(
            "{marker_root}requests/requests-2.0.tar.gz/{}",
            "a".repeat(64)
        );
        let companions = [
            format!("{proxied_old}.sha256"),
            format!("{proxied_old}.metadata"),
            hash_marker,
        ];
        for key in &companions {
            storage.put(key, b"x").await.unwrap();
        }

        let curation = curation_with_internal(&["corp-*"]);
        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 100, false, &curation).await;
        assert_eq!(
            result.total_bytes, 200,
            "uploaded and internal files are not counted"
        );
        assert_eq!(result.evicted_files, 1);
        assert!(storage.stat(proxied_old).await.is_none());
        assert!(storage.stat(&origin_key(proxied_old)).await.is_none());
        for key in &companions {
            assert!(
                storage.stat(key).await.is_none(),
                "{key} goes with the file"
            );
        }
        for key in [proxied_new, internal, uploaded] {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    fn sha_hex(data: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(data))
    }

    /// A031/A075: an npm tarball with a version document was published or imported, and one
    /// whose pin is not the digest its record cached was replaced: a provenance record left
    /// beside either never makes it evictable. A plain fill still is.
    #[tokio::test]
    async fn test_evict_proxy_cache_keeps_published_and_replaced_npm_tarballs() {
        use crate::registry::npm::origin_key;
        let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::in_memory()));
        let published = "npm/mine/tarballs/mine-1.0.0.tgz";
        let replaced = "npm/other/tarballs/other-1.0.0.tgz";
        let cached = "npm/lodash/tarballs/lodash-4.17.21.tgz";
        for key in [published, replaced, cached] {
            storage.put(key, &[1u8; 100]).await.unwrap();
            let digest = if key == replaced {
                sha_hex(b"what the upstream served")
            } else {
                sha_hex(&[1u8; 100])
            };
            let record = format!("npm:https://registry.npmjs.org\n{digest}");
            storage
                .put(&origin_key(key), record.as_bytes())
                .await
                .unwrap();
        }
        storage
            .put("npm/mine/versions/1.0.0.json", b"{}")
            .await
            .unwrap();

        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 1, false, &no_curation()).await;
        assert_eq!(result.total_bytes, 200, "a published tarball is not cache");
        assert_eq!(result.evicted_files, 1);
        assert!(storage.stat(cached).await.is_none());
        for key in [published, replaced] {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    /// A075: eviction asks again under the tarball's lock, so a version published, or a copy
    /// replaced, after the listing chose it is kept. A copy from before pins is evicted as before.
    #[tokio::test]
    async fn test_evict_oldest_rechecks_npm_tarballs_under_the_lock() {
        use crate::registry::npm::origin_key;
        let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::in_memory()));
        let published = "npm/mine/tarballs/mine-1.0.0.tgz";
        let unrecorded = "npm/gone/tarballs/gone-1.0.0.tgz";
        let unpinned = "npm/old/tarballs/old-1.0.0.tgz";
        let record = format!("npm:https://registry.npmjs.org\n{}", sha_hex(b"x"));
        for key in [published, unrecorded] {
            storage.put(key, b"x").await.unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("copy");
        std::fs::write(&src, b"x").unwrap();
        storage.put_from_path(unpinned, &src, None).await.unwrap();
        for key in [published, unpinned] {
            storage
                .put(&origin_key(key), record.as_bytes())
                .await
                .unwrap();
        }
        storage
            .put("npm/mine/versions/1.0.0.json", b"{}")
            .await
            .unwrap();
        let files = [published, unrecorded, unpinned]
            .iter()
            .map(|k| (k.to_string(), 1, 0))
            .collect();
        let result = evict_oldest(&storage, &test_publish_locks(), files, 0, false, "test").await;
        assert_eq!(result.evicted_files, 1);
        assert!(storage.stat(unpinned).await.is_none());
        for key in [published, unrecorded] {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    /// A032: a PyPI file recorded as its project's own is an upload or an import, whatever
    /// provenance marker a cached copy left: never evicted nor counted. A plain fill still is.
    #[tokio::test]
    async fn test_evict_proxy_cache_keeps_own_pypi_files_with_a_stale_marker() {
        use crate::registry::npm::origin_key;
        let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::in_memory()));
        let own = "pypi/v3pkg/v3pkg-2.0.tar.gz";
        let cached = "pypi/other/other-1.0.tar.gz";
        for key in [own, cached] {
            storage.put(key, &[2u8; 100]).await.unwrap();
            storage.put(&format!("{key}.sha256"), b"x").await.unwrap();
            storage.put(&origin_key(key), b"sha").await.unwrap();
        }
        storage
            .put(
                &crate::registry::pypi::own_file_key("v3pkg", "v3pkg-2.0.tar.gz"),
                b"",
            )
            .await
            .unwrap();

        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 1, false, &no_curation()).await;
        assert_eq!(result.total_bytes, 100, "an own file is not cache");
        assert_eq!(result.evicted_files, 1);
        assert!(storage.stat(cached).await.is_none());
        assert!(storage.stat(own).await.is_some());
        assert!(storage.stat(&format!("{own}.sha256")).await.is_some());
    }

    /// A032/A078: under the file's lock, a PyPI file an upload made its project's own, or whose
    /// pin is no longer the digest its marker cached, is kept; a dry run lists only what an
    /// apply run deletes.
    #[tokio::test]
    async fn test_evict_oldest_rechecks_pypi_files_under_the_lock() {
        use crate::registry::npm::origin_key;
        let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::in_memory()));
        let uploaded = "pypi/up/up-1.0.tar.gz";
        let replaced = "pypi/re/re-1.0.tar.gz";
        let cached = "pypi/ca/ca-1.0.tar.gz";
        for key in [uploaded, replaced, cached] {
            storage.put(key, b"x").await.unwrap();
            let digest = if key == replaced {
                sha_hex(b"what the upstream served")
            } else {
                sha_hex(b"x")
            };
            storage
                .put(&origin_key(key), digest.as_bytes())
                .await
                .unwrap();
        }
        storage
            .put(
                &crate::registry::pypi::own_file_key("up", "up-1.0.tar.gz"),
                b"",
            )
            .await
            .unwrap();
        let files = || {
            [uploaded, replaced, cached]
                .iter()
                .map(|k| (k.to_string(), 1, 0))
                .collect()
        };
        let locks = test_publish_locks();
        let dry = evict_oldest(&storage, &locks, files(), 0, true, "test").await;
        let applied = evict_oldest(&storage, &locks, files(), 0, false, "test").await;
        assert_eq!((dry.evicted_files, applied.evicted_files), (1, 1));
        assert!(storage.stat(cached).await.is_none());
        for key in [uploaded, replaced] {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    /// A075/A078: a pin read the store does not answer is not a copy from before pins: the
    /// npm tarball or PyPI file is kept, since it may be a replacement. One whose pin the store
    /// answers is evicted.
    #[tokio::test]
    async fn test_evict_oldest_keeps_a_file_whose_pin_is_unanswered() {
        use crate::registry::npm::origin_key;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let npm = "npm/un/tarballs/un-1.0.0.tgz";
        let pypi = "pypi/un/un-1.0.tar.gz";
        let cached = "pypi/ca/ca-1.0.tar.gz";
        let digest = sha_hex(b"x");
        for key in [npm, pypi, cached] {
            storage.put(key, b"x").await.unwrap();
            let record = if key == npm {
                format!("npm:https://registry.npmjs.org\n{digest}")
            } else {
                digest.clone()
            };
            storage
                .put(&origin_key(key), record.as_bytes())
                .await
                .unwrap();
        }
        outage.fail_pins_of(npm);
        outage.fail_pins_of(pypi);
        let files = [npm, pypi, cached]
            .iter()
            .map(|k| (k.to_string(), 1, 0))
            .collect();
        let result = evict_oldest(&storage, &test_publish_locks(), files, 0, false, "test").await;
        assert_eq!(result.evicted_files, 1);
        assert!(storage.stat(cached).await.is_none());
        for key in [npm, pypi] {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    /// An unanswered candidate is kept but may still be cache: its bytes stay in the target, so
    /// the next candidate is evicted in its place. The bytes freed are the evicted copy's size
    /// now, not its listed one; no intent outlives the pass.
    #[tokio::test]
    async fn test_evict_oldest_frees_past_an_unanswered_candidate_by_current_sizes() {
        use crate::registry::npm::origin_key;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let unanswered = "pypi/un/un-1.0.tar.gz";
        let cached = "pypi/ca/ca-1.0.tar.gz";
        for key in [unanswered, cached] {
            storage.put(key, b"x").await.unwrap();
            storage
                .put(&origin_key(key), sha_hex(b"x").as_bytes())
                .await
                .unwrap();
        }
        outage.fail_pins_of(unanswered);
        let files = vec![
            (unanswered.to_string(), 100, 0),
            (cached.to_string(), 100, 1),
        ];
        let result = evict_oldest(&storage, &test_publish_locks(), files, 100, false, "test").await;
        assert_eq!((result.evicted_files, result.bytes_freed), (1, 1));
        assert!(storage.stat(cached).await.is_none());
        assert!(storage.stat(unanswered).await.is_some());
        let intents = storage.list_internal(GC_DELETING_PREFIX).await.unwrap();
        assert!(intents.is_empty(), "{intents:?}");
    }

    /// A candidate whose eviction a sweep has recorded is what an import that commits it then
    /// sees: `eviction_pending` answers for a fresh intent only.
    #[tokio::test]
    async fn test_eviction_pending_sees_only_a_fresh_intent() {
        let (storage, outage) = crate::test_helpers::outage_storage();
        let key = "npm/a/tarballs/a-1.0.0.tgz";
        assert!(!eviction_pending(&storage, key).await);
        storage
            .put(&format!("{GC_DELETING_PREFIX}{key}"), b"0")
            .await
            .unwrap();
        assert!(eviction_pending(&storage, key).await);
        outage.age_markers(GC_INTENT_TTL_SECS + 1);
        assert!(!eviction_pending(&storage, key).await);
    }

    /// An intent whose `stat` finds nothing is asked by a read: there, it is pending; absent, it
    /// is not; unanswered, it is pending.
    #[tokio::test]
    async fn test_eviction_pending_counts_an_unanswered_intent() {
        let (storage, outage) = crate::test_helpers::outage_storage();
        let key = "npm/a/tarballs/a-1.0.0.tgz";
        let intent = format!("{GC_DELETING_PREFIX}{key}");
        outage.fail_stats_of(key);
        assert!(!eviction_pending(&storage, key).await, "absent");
        storage.put(&intent, b"0").await.unwrap();
        assert!(eviction_pending(&storage, key).await, "stat unanswered");
        storage.delete(&intent).await.unwrap();
        outage.fail_reads_of(key);
        assert!(eviction_pending(&storage, key).await, "read unanswered");
    }

    /// A032: a candidate kept under the lock leaves the cache, so the bytes eviction must free
    /// shrink by its size: once what is left is within the cap, nothing more is evicted.
    #[tokio::test]
    async fn test_evict_oldest_counts_a_kept_candidate_off_the_target() {
        use crate::registry::npm::origin_key;
        let storage = Storage::from_backend(Arc::new(crate::storage::ObjectStorage::in_memory()));
        let claimed = "pypi/cl/cl-1.0.tar.gz";
        let cached = "pypi/ca/ca-1.0.tar.gz";
        for key in [claimed, cached] {
            storage.put(key, b"x").await.unwrap();
            storage
                .put(&origin_key(key), sha_hex(b"x").as_bytes())
                .await
                .unwrap();
        }
        // Imported after the listing chose it.
        storage
            .put(
                &crate::registry::pypi::own_file_key("cl", "cl-1.0.tar.gz"),
                b"",
            )
            .await
            .unwrap();
        let files = vec![(claimed.to_string(), 200, 0), (cached.to_string(), 100, 1)];
        let result = evict_oldest(&storage, &test_publish_locks(), files, 150, false, "test").await;
        assert_eq!((result.evicted_files, result.bytes_freed), (0, 0));
        assert!(storage.stat(cached).await.is_some(), "within the cap");
    }

    /// A032: when the own-file records cannot be listed, no PyPI file is evicted this pass.
    #[tokio::test]
    async fn test_evict_proxy_cache_skips_pypi_when_own_records_are_unlisted() {
        use crate::registry::npm::origin_key;
        let (storage, outage) = crate::test_helpers::outage_storage();
        let cached = "pypi/other/other-1.0.tar.gz";
        storage.put(cached, &[2u8; 100]).await.unwrap();
        storage.put(&origin_key(cached), b"sha").await.unwrap();
        outage.fail_listings_of(crate::registry::PYPI_OWN_PREFIX);

        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 1, false, &no_curation()).await;
        assert_eq!((result.total_bytes, result.evicted_files), (0, 0));
        assert!(storage.stat(cached).await.is_some());
    }

    /// Files WITH .nora-meta/ sidecars (hosted packages) must never be evicted.
    #[tokio::test]
    async fn test_evict_proxy_cache_skips_hosted() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let payload = vec![0u8; 200];
        // Hosted package (has sidecar)
        storage
            .put("rpm/myrepo/Packages/hosted-1.0.rpm", &payload)
            .await
            .unwrap();
        storage
            .put("rpm/myrepo/.nora-meta/Packages/hosted-1.0.rpm.json", b"{}")
            .await
            .unwrap();
        // Proxy package (no sidecar)
        storage
            .put("rpm/myrepo/Packages/proxy-1.0.rpm", &payload)
            .await
            .unwrap();

        // Cap = 100 → only proxy file can be evicted
        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 100, false, &no_curation()).await;
        assert_eq!(result.evicted_files, 1);
        // Hosted file must survive
        assert!(storage
            .get("rpm/myrepo/Packages/hosted-1.0.rpm")
            .await
            .is_ok());
        // Proxy file evicted
        assert!(storage
            .get("rpm/myrepo/Packages/proxy-1.0.rpm")
            .await
            .is_err());
    }

    /// cap=0 means eviction is disabled — nothing evicted regardless of size.
    #[tokio::test]
    async fn test_evict_proxy_cache_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        storage
            .put("rpm/repo/Packages/big-1.0.rpm", &vec![0u8; 1000])
            .await
            .unwrap();

        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 0, false, &no_curation()).await;
        assert_eq!(result.evicted_files, 0);
        assert_eq!(result.total_bytes, 0); // disabled returns immediately
        assert!(storage.get("rpm/repo/Packages/big-1.0.rpm").await.is_ok());
    }

    /// Index files (repodata/repomd.xml, Packages, Release) must never be evicted.
    #[tokio::test]
    async fn test_evict_proxy_cache_skips_index_files() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        let payload = vec![0u8; 100];
        // Index files
        storage
            .put("rpm/repo/repodata/repomd.xml", &payload)
            .await
            .unwrap();
        storage
            .put("deb/repo/dists/stable/main/binary-amd64/Packages", &payload)
            .await
            .unwrap();
        storage
            .put("deb/repo/dists/stable/Release", &payload)
            .await
            .unwrap();
        storage
            .put("deb/repo/dists/stable/InRelease", &payload)
            .await
            .unwrap();
        // One real proxy package
        storage
            .put("rpm/repo/Packages/evictme-1.0.rpm", &payload)
            .await
            .unwrap();

        // Cap = 1 → aggressive, but index files must be immune
        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 1, false, &no_curation()).await;
        assert_eq!(
            result.evicted_files, 1,
            "only the non-index proxy file evicted"
        );
        assert!(storage.get("rpm/repo/repodata/repomd.xml").await.is_ok());
        assert!(storage
            .get("deb/repo/dists/stable/main/binary-amd64/Packages")
            .await
            .is_ok());
        assert!(storage.get("deb/repo/dists/stable/Release").await.is_ok());
        assert!(storage.get("deb/repo/dists/stable/InRelease").await.is_ok());
    }

    /// Hugging Face files (#579) count toward the same cap as rpm/deb, oldest first across
    /// formats, and every one is evictable: hf has no hosted files or indexes, so a repo
    /// named `repodata` is no exemption.
    #[tokio::test]
    async fn test_evict_proxy_cache_counts_hf_files() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        let payload = vec![0u8; 100];
        let keys = [
            "hf/models/org/repodata/blobs/0000000000000000000000000000000000000000",
            "rpm/repo/Packages/old-1.0.rpm",
            "hf/models/gpt2/blobs/1111111111111111111111111111111111111111",
            "hf/models/org/model/blobs/2222222222222222222222222222222222222222222222222222222222222222",
        ];
        for (i, key) in keys.iter().enumerate() {
            storage.put(key, &payload).await.unwrap();
            let mtime = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + i as u64 * 1000);
            std::fs::File::options()
                .write(true)
                .open(data.join(key))
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }
        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 150, false, &no_curation()).await;
        assert_eq!(result.total_bytes, 400);
        assert_eq!(
            result.evicted_files, 3,
            "the three oldest go, across formats"
        );
        for key in &keys[..3] {
            assert!(storage.get(key).await.is_err(), "{key} survived");
        }
        assert!(storage.get(keys[3]).await.is_ok());
    }

    /// Both rpm/ and deb/ proxy files count toward the same cap.
    #[tokio::test]
    async fn test_evict_proxy_cache_mixed_rpm_deb() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());

        let payload = vec![0u8; 100];
        // 2 rpm + 2 deb = 400 bytes total
        for (i, prefix) in ["rpm", "deb", "rpm", "deb"].iter().enumerate() {
            let key = format!("{}/repo/Packages/pkg{}-1.0.pkg", prefix, i);
            storage.put(&key, &payload).await.unwrap();
            let mtime = std::time::SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(1_000_000 + i as u64 * 1000);
            std::fs::File::options()
                .write(true)
                .open(data.join(&key))
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }

        // Cap = 200 → evict 2 oldest (200 bytes freed)
        let result =
            evict_proxy_cache(&storage, &test_publish_locks(), 200, false, &no_curation()).await;
        assert_eq!(result.total_bytes, 400);
        assert_eq!(result.evicted_files, 2);
        assert_eq!(result.bytes_freed, 200);
    }
}

#[cfg(test)]
mod docker_gc_reachability {
    //! Independent reachability checks for Docker GC (#1079): a pull-through
    //! cache holds only the platforms clients pulled, and a cross-repo mount
    //! lands its blob before its manifest. Both must stay correct.
    use super::*;
    use std::sync::Arc;

    fn locks() -> PublishLocks {
        Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new()))
    }

    fn no_curation() -> crate::curation::CurationEngine {
        crate::curation::CurationEngine::new(crate::config::CurationConfig::default())
    }

    fn digest(bytes: &[u8]) -> String {
        use sha2::Digest;
        format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
    }

    async fn put(storage: &Storage, key: &str, bytes: &[u8]) {
        storage.put(key, bytes).await.unwrap();
    }

    /// A manifest stored as a client pushes it: under its digest, and under `tag` if given.
    async fn manifest(
        storage: &Storage,
        repo: &str,
        tag: Option<&str>,
        json: serde_json::Value,
    ) -> String {
        let bytes = json.to_string().into_bytes();
        let d = digest(&bytes);
        put(
            storage,
            &format!("docker/{repo}/manifests/{d}.json"),
            &bytes,
        )
        .await;
        if let Some(tag) = tag {
            put(
                storage,
                &format!("docker/{repo}/manifests/{tag}.json"),
                &bytes,
            )
            .await;
        }
        d
    }

    fn image(config: &str, layers: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": 1},
            "layers": layers.iter().map(|d| serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": 1})).collect::<Vec<_>>(),
        })
    }

    fn index(children: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": children.iter().map(|d| serde_json::json!({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": d, "size": 1})).collect::<Vec<_>>(),
        })
    }

    async fn blobs(storage: &Storage, repo: &str, digests: &[&str]) {
        for d in digests {
            put(storage, &format!("docker/{repo}/blobs/{d}"), d.as_bytes()).await;
        }
    }

    /// The keys a dry run would delete.
    async fn would_delete(storage: &Storage) -> Vec<String> {
        run_gc(storage, &locks(), true, 0, false, false, 0, &no_curation())
            .await
            .orphan_keys
    }

    fn kept(deleted: &[String], keys: &[String]) {
        for key in keys {
            assert!(
                !deleted.contains(key),
                "{key} would be deleted; deleted: {deleted:?}"
            );
        }
    }

    fn walkdir_files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }

    const ORPHAN: &str = "docker/app/blobs/sha256:0rphan";

    // A pull-through cache holds only the platforms clients pulled: the index's other children
    // are not here, which is no reason to stop collecting.
    #[tokio::test]
    async fn an_index_child_not_held_does_not_stop_collection() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        blobs(&storage, "app", &["sha256:cfg", "sha256:layer"]).await;
        put(&storage, ORPHAN, b"x").await;
        let pulled = manifest(
            &storage,
            "app",
            None,
            image("sha256:cfg", &["sha256:layer"]),
        )
        .await;
        let arm = format!("sha256:{}", "a".repeat(64));
        let ppc = format!("sha256:{}", "b".repeat(64));
        manifest(
            &storage,
            "app",
            Some("latest"),
            index(&[&pulled, &arm, &ppc]),
        )
        .await;

        let deleted = would_delete(&storage).await;
        kept(
            &deleted,
            &[
                format!("docker/app/manifests/{pulled}.json"),
                "docker/app/blobs/sha256:cfg".to_string(),
                "docker/app/blobs/sha256:layer".to_string(),
            ],
        );
        assert!(
            deleted.contains(&ORPHAN.to_string()),
            "GC stopped over children it does not hold: {deleted:?}"
        );
    }

    // `POST /v2/b/blobs/uploads/?mount=L&from=a` links the blob into `b` (a hard link on local
    // storage); the manifest that references it in `b` lands next. GC between the two must keep
    // it — a freshly linked object is stamped current so the grace window covers it.
    #[tokio::test]
    async fn a_blob_mounted_into_a_repository_survives_until_its_manifest_lands() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        let storage = Storage::new_local(path.to_str().unwrap());
        blobs(&storage, "a", &["sha256:cfg", "sha256:shared"]).await;
        manifest(
            &storage,
            "a",
            Some("v1"),
            image("sha256:cfg", &["sha256:shared"]),
        )
        .await;
        // An hour old, as a layer pushed long ago is.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for entry in walkdir_files(&path) {
            std::fs::File::options()
                .write(true)
                .open(&entry)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        storage
            .copy(
                "docker/a/blobs/sha256:shared",
                "docker/b/blobs/sha256:shared",
                None,
            )
            .await
            .unwrap();

        let result = run_gc(
            &storage,
            &locks(),
            false,
            600,
            false,
            false,
            0,
            &no_curation(),
        )
        .await;
        assert!(
            storage.get("docker/b/blobs/sha256:shared").await.is_ok(),
            "a mounted blob was deleted before its manifest landed: {:?}",
            result.orphan_keys
        );
    }

    // A namespaced manifest can reference a blob stranded at the legacy
    // (un-namespaced) key — a partial key migration, or a flat blob still served
    // through the ns→legacy read fallback (storage_get_reader_with_fallback). The server
    // serves it; GC must keep it, mirroring the fallback the serve path honors.
    #[tokio::test]
    async fn a_namespaced_manifest_keeps_its_legacy_keyed_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        put(&storage, "docker/library/nginx/blobs/sha256:cfg", b"cfg").await;
        put(
            &storage,
            "docker/library/nginx/blobs/sha256:layer",
            b"layer",
        )
        .await;
        manifest(
            &storage,
            "docker.io/library/nginx",
            Some("latest"),
            image("sha256:cfg", &["sha256:layer"]),
        )
        .await;

        let deleted = would_delete(&storage).await;
        kept(
            &deleted,
            &[
                "docker/library/nginx/blobs/sha256:cfg".to_string(),
                "docker/library/nginx/blobs/sha256:layer".to_string(),
            ],
        );
    }
}

/// Review round 4: the pass fails closed. A stat, a listing or a delete that fails, and a
/// write or a confirmation that lands during the pass, each keep the object.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod fail_closed_tests {
    use super::tests::both_backends;
    use super::*;
    use crate::test_helpers::outage_storage;

    const DAY: u64 = 86_400;

    fn locks() -> PublishLocks {
        std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()))
    }

    async fn gc(storage: &Storage, grace_secs: u64) -> GcResult {
        let curation = crate::curation::CurationEngine::new(Default::default());
        run_gc(
            storage,
            &locks(),
            false,
            grace_secs,
            false,
            false,
            0,
            &curation,
        )
        .await
    }

    fn gc_on() -> crate::config::GcConfig {
        crate::config::GcConfig {
            enabled: true,
            ..Default::default()
        }
    }

    async fn put_all(storage: &Storage, keys: &[&str]) {
        for key in keys {
            storage.put(key, b"0123456789").await.unwrap();
        }
    }

    async fn keys_under(storage: &Storage, prefix: &str) -> Vec<String> {
        let mut keys = storage.list(prefix).await.unwrap();
        keys.sort();
        keys
    }

    /// R4-C01: a version published after the pass listed `npm/` is in the metadata read under
    /// the lock and not in that listing. It is not a phantom: its tarball is there.
    #[tokio::test]
    async fn a_version_published_during_the_pass_is_not_a_phantom() {
        for (_dir, storage) in both_backends() {
            let meta_key = "npm/@corp/foo/metadata.json";
            let meta = serde_json::json!({
                "versions": {"0.9.0": {}, "1.0.0": {}, "1.2.3": {}},
                "time": {"0.9.0": "t", "1.0.0": "t", "1.2.3": "t"}
            });
            storage
                .put(meta_key, meta.to_string().as_bytes())
                .await
                .unwrap();
            let old = "npm/@corp/foo/tarballs/foo-1.0.0.tgz";
            put_all(
                &storage,
                &[
                    old,
                    // Published during the pass: tarball and version document.
                    "npm/@corp/foo/tarballs/foo-1.2.3.tgz",
                    "npm/@corp/foo/versions/1.2.3.json",
                ],
            )
            .await;
            // What the pass listed before the publish; 0.9.0 never had a tarball.
            let listed_before = HashSet::from([old.to_string()]);

            let removed =
                clean_npm_metadata(&storage, &locks(), meta_key, &listed_before, false).await;

            assert_eq!(removed, Some(1), "only the version without a tarball");
            let after: serde_json::Value =
                serde_json::from_slice(&storage.get(meta_key).await.unwrap()).unwrap();
            let versions: Vec<&String> = after["versions"].as_object().unwrap().keys().collect();
            assert_eq!(versions, ["1.0.0", "1.2.3"]);
            assert!(
                storage
                    .stat("npm/@corp/foo/versions/1.2.3.json")
                    .await
                    .is_some(),
                "the version document of the fresh publish stays"
            );
        }
    }

    /// R4-C01: when the tarballs cannot be listed under the lock, nothing is a phantom.
    #[tokio::test]
    async fn npm_metadata_is_left_alone_when_its_tarballs_cannot_be_listed() {
        let (storage, outage) = outage_storage();
        let meta_key = "npm/foo/metadata.json";
        let meta = serde_json::json!({"versions": {"1.0.0": {}}}).to_string();
        storage.put(meta_key, meta.as_bytes()).await.unwrap();
        outage.fail_listings_of("npm/foo/tarballs/");
        let before = GC_LIST_FAILURES.get();

        let removed =
            clean_npm_metadata(&storage, &locks(), meta_key, &HashSet::new(), false).await;

        assert_eq!(removed, None);
        assert_eq!(storage.get(meta_key).await.unwrap(), meta.as_bytes());
        assert!(GC_LIST_FAILURES.get() > before);
    }

    /// R4-C07: a `stat` of the primary that fails (a HEAD that timed out) does not make its
    /// sidecars orphans; the listing says the primary is there.
    #[tokio::test]
    async fn a_failed_stat_of_the_primary_does_not_orphan_its_sidecars() {
        let (storage, outage) = outage_storage();
        let origin = crate::registry::npm::origin_key("npm/foo/tarballs/foo-1.0.0.tgz");
        let live = [
            "npm/foo/tarballs/foo-1.0.0.tgz",
            "npm/foo/tarballs/foo-1.0.0.tgz.sha256",
            "maven/g/a/1.0/a-1.0.jar",
            "maven/g/a/1.0/a-1.0.jar.sha1",
            "pypi/p/p-1.0.tar.gz",
            "pypi/p/p-1.0.tar.gz.sha256",
            origin.as_str(),
        ];
        put_all(&storage, &live).await;
        // Real orphans beside them: still found, from the same listing.
        put_all(&storage, &["npm/foo/tarballs/foo-0.1.0.tgz.sha256"]).await;
        for primary in [".tgz", ".jar", ".tar.gz"] {
            outage.fail_stats_of(primary);
        }

        let result = gc(&storage, 0).await;

        assert_eq!(
            result.orphan_keys,
            ["npm/foo/tarballs/foo-0.1.0.tgz.sha256"]
        );
        assert_eq!(result.deleted, 1);
        outage.end();
        for key in live {
            assert!(storage.stat(key).await.is_some(), "{key} kept");
        }
    }

    /// R4-C07/T04: a failed listing of `npm/` keeps every npm sidecar, the provenance ones
    /// under the internal prefix too, and is counted; other registries are still collected.
    #[tokio::test]
    async fn a_failed_listing_keeps_what_it_covers() {
        let (storage, outage) = outage_storage();
        let origin = crate::registry::npm::origin_key("npm/gone/tarballs/gone-1.0.0.tgz");
        put_all(
            &storage,
            &[
                origin.as_str(),
                "npm/gone/tarballs/gone-1.0.0.tgz.sha256",
                "maven/g/a/1.0/a-1.0.jar.sha1",
            ],
        )
        .await;
        outage.fail_listings_of("npm/");
        let before = GC_LIST_FAILURES.get();

        let result = gc(&storage, 0).await;

        assert_eq!(result.orphan_keys, ["maven/g/a/1.0/a-1.0.jar.sha1"]);
        assert!(GC_LIST_FAILURES.get() > before);
        outage.end();
        assert!(storage.stat(&origin).await.is_some());
        assert!(storage
            .stat("npm/gone/tarballs/gone-1.0.0.tgz.sha256")
            .await
            .is_some());
    }

    /// R4-T04: Docker objects cannot be listed: the mark fails, nothing of Docker is swept.
    #[tokio::test]
    async fn a_failed_docker_listing_sweeps_no_docker_object() {
        let (storage, outage) = outage_storage();
        put_all(&storage, &["docker/app/blobs/sha256:orphan"]).await;
        outage.fail_listings_of("docker/");

        let result = gc(&storage, 0).await;

        assert!(result.docker_mark_failed);
        assert_eq!(result.deleted, 0);
        outage.end();
        assert!(storage
            .stat("docker/app/blobs/sha256:orphan")
            .await
            .is_some());
    }

    /// R4-T04: a delete the store refuses in the middle of the sweep is not counted as
    /// deleted, is metered, and does not stop the orphans after it.
    #[tokio::test]
    async fn a_refused_delete_mid_sweep_is_not_counted_and_the_sweep_goes_on() {
        let (storage, outage) = outage_storage();
        let orphans = [
            "docker/app/blobs/sha256:a",
            "docker/app/blobs/sha256:b",
            "docker/app/blobs/sha256:c",
        ];
        put_all(&storage, &orphans).await;
        outage.fail_deletes_of("sha256:b");
        let before = GC_DELETE_FAILURES.get();

        let result = gc(&storage, 0).await;

        assert_eq!(result.orphaned, 3);
        assert_eq!((result.deleted, result.bytes_freed), (2, 20));
        assert!(GC_DELETE_FAILURES.get() > before);
        assert_eq!(
            keys_under(&storage, "docker/").await,
            ["docker/app/blobs/sha256:b"]
        );
    }

    /// R4-C12: eviction counts a file as evicted only when its delete succeeded, and goes on
    /// to the next file until the cap is really met.
    #[tokio::test]
    async fn eviction_counts_only_what_the_store_deleted() {
        let (storage, outage) = outage_storage();
        let files: Vec<String> = (0..5).map(|i| format!("hf/models/m/blobs/{i}")).collect();
        for file in &files {
            storage.put(file, b"0123456789").await.unwrap();
        }
        outage.fail_deletes_of("blobs/0");
        let before = GC_DELETE_FAILURES.get();

        let proxy_files = files.iter().map(|key| (key.clone(), 10, 0)).collect();
        let result = evict_oldest(&storage, &locks(), proxy_files, 30, false, "test").await;

        assert_eq!((result.evicted_files, result.bytes_freed), (2, 20));
        assert!(GC_DELETE_FAILURES.get() > before);
        assert_eq!(
            keys_under(&storage, "hf/").await,
            [files[0].as_str(), &files[3], &files[4]],
            "the refused file stays, the next two went, the cap is met"
        );
    }

    /// R4-C20: with a Go upstream each requested file is cached on its own, so a version
    /// holding only `.info` and `.mod` is a normal cache entry and is kept.
    #[tokio::test]
    async fn a_go_proxy_version_without_its_zip_is_kept() {
        for (_dir, storage) in both_backends() {
            let files = [
                "go/example.com/mod/@v/v1.0.0.info",
                "go/example.com/mod/@v/v1.0.0.mod",
            ];
            put_all(&storage, &files).await;
            let curation = crate::curation::CurationEngine::new(Default::default());

            let proxied = run_gc(&storage, &locks(), false, 0, false, true, 0, &curation).await;
            assert_eq!(proxied.orphaned, 0);
            assert_eq!(keys_under(&storage, "go/").await, files);

            let hosted = run_gc(&storage, &locks(), false, 0, false, false, 0, &curation).await;
            assert_eq!(
                hosted.deleted, 2,
                "without an upstream the rule still applies"
            );
        }
    }

    /// R4-C06: an old unreferenced layer that a client was just told exists (it will reference
    /// it from a manifest it has not pushed yet) is kept for the grace period, like a layer
    /// written now; one nobody asked about is swept.
    #[tokio::test]
    async fn a_blob_confirmed_to_a_client_survives_the_sweep() {
        let (storage, outage) = outage_storage();
        let reused = "docker/c06-unit/blobs/sha256:reused";
        let unused = "docker/c06-unit/blobs/sha256:unused";
        put_all(&storage, &[reused, unused]).await;
        outage.age_all(30 * DAY);
        let publish_locks = locks();
        let on = gc_on();
        let off = crate::config::GcConfig::default();

        let found = confirm_blob(&on, &storage, &publish_locks, &[reused]).await;
        assert!(found.is_some());
        // An absent blob leaves no record behind; a disabled GC records nothing.
        let absent = "docker/c06-unit/blobs/sha256:absent";
        assert!(confirm_blob(&on, &storage, &publish_locks, &[absent])
            .await
            .is_none());
        confirm_blob(&off, &storage, &publish_locks, &[unused]).await;
        assert!(!recently_confirmed(absent, 7 * DAY));
        assert!(!recently_confirmed(unused, 7 * DAY));

        // A later request whose stat fails (`None` is also what a timed-out HEAD answers) does
        // not take away the confirmation the first client was given.
        outage.fail_stats_of(reused);
        assert!(confirm_blob(&on, &storage, &publish_locks, &[reused])
            .await
            .is_none());
        assert!(recently_confirmed(reused, 7 * DAY));
        outage.end();
        outage.age_all(30 * DAY);

        let result = gc(&storage, 7 * DAY).await;

        assert_eq!((result.deleted, result.skipped_recent), (1, 1));
        assert_eq!(keys_under(&storage, "docker/").await, [reused]);
    }

    /// R4-C06 through the registry: `HEAD /v2/<name>/blobs/<digest>` answering 200 is what
    /// makes a pushing client skip the upload, so it is what protects the layer.
    #[tokio::test]
    async fn a_blob_head_protects_the_layer_from_the_sweep() {
        use sha2::Digest;
        let (storage, outage) = outage_storage();
        let layer = b"base layer";
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(layer)));
        let key = format!("docker/c06-http/blobs/{digest}");
        storage.put(&key, layer).await.unwrap();
        outage.age_all(30 * DAY);
        let ctx = crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            |config| config.gc.enabled = true,
        );

        let head = crate::test_helpers::send(
            &ctx.app,
            axum::http::Method::HEAD,
            &format!("/v2/c06-http/blobs/{digest}"),
            "",
        )
        .await;
        assert_eq!(head.status(), axum::http::StatusCode::OK);

        let result = gc(&storage, 7 * DAY).await;
        assert_eq!((result.deleted, result.skipped_recent), (0, 1));
        assert!(storage.stat(&key).await.is_some());
    }

    /// A030: the sweep of another process (the other pod of a rollout, `nora gc --apply`)
    /// sees none of the serving process's memory. The confirmation a `HEAD` wrote to storage
    /// keeps the layer the client was told exists.
    #[tokio::test]
    async fn a_blob_head_protects_the_layer_from_a_sweep_in_another_process() {
        use sha2::Digest;
        let (storage, outage) = outage_storage();
        let layer = b"a030 head layer";
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(layer)));
        let key = format!("docker/a030-head/blobs/{digest}");
        storage.put(&key, layer).await.unwrap();
        outage.age_all(30 * DAY);
        let ctx = crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            |config| config.gc.enabled = true,
        );

        let head = crate::test_helpers::send(
            &ctx.app,
            axum::http::Method::HEAD,
            &format!("/v2/a030-head/blobs/{digest}"),
            "",
        )
        .await;
        assert_eq!(head.status(), axum::http::StatusCode::OK);
        // The sweeping process has its own, empty memory and its own locks.
        CONFIRMED_BLOBS.lock().remove(&key);

        let result = gc(&storage, 7 * DAY).await;
        assert_eq!((result.deleted, result.skipped_recent), (0, 1));
        assert!(storage.stat(&key).await.is_some());
    }

    /// A030: a sweep in another process and a manifest push referencing its orphan, in both
    /// orders of the handshake. The push checks the layer while the sweep waits at its stat of
    /// the blob (the push wins: 201, the sweep then reads the confirmation and keeps it), or
    /// after the sweep wrote its intent (the push sees it and is refused). A stored manifest
    /// never loses its layer. Before, the push got 201 and the sweep deleted the layer.
    #[tokio::test]
    async fn a_sweep_in_another_process_racing_a_manifest_push_never_leaves_it_without_its_layer() {
        use axum::http::StatusCode;
        use sha2::Digest;
        for (name, park, expected) in [
            ("a030-push-first", "docker/", StatusCode::CREATED),
            (
                "a030-sweep-first",
                GC_CONFIRMED_PREFIX,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (storage, outage) = outage_storage();
            let layer = format!("{name} layer");
            let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&layer)));
            let key = format!("docker/{name}/blobs/{digest}");
            storage.put(&key, layer.as_bytes()).await.unwrap();
            outage.age_all(30 * DAY);
            let ctx = crate::test_helpers::create_test_context_with_storage_and_config(
                storage.clone(),
                |config| config.gc.enabled = true,
            );

            outage.park_next_stat_of(park);
            let sweep = tokio::spawn({
                let storage = storage.clone();
                async move { gc(&storage, 7 * DAY).await }
            });
            while !outage.stat_parked() && !sweep.is_finished() {
                tokio::task::yield_now().await;
            }
            let push = crate::test_helpers::send(
                &ctx.app,
                axum::http::Method::PUT,
                &format!("/v2/{name}/manifests/v1"),
                one_layer_manifest(&digest, layer.len()),
            )
            .await;
            // What the push recorded in memory is not the sweeping process's.
            CONFIRMED_BLOBS.lock().remove(&key);
            outage.unpark_stat();
            let sweep = sweep.await.unwrap();

            let stored = storage
                .stat(&format!("docker/{name}/manifests/v1.json"))
                .await
                .is_some();
            let layer_left = storage.stat(&key).await.is_some();
            assert!(
                !stored || layer_left,
                "{name}: a stored manifest lost its layer"
            );
            assert_eq!((sweep.deleted, push.status()), (0, expected), "{name}");
            assert!(layer_left, "{name}: the sweep kept the confirmed layer");
        }
    }

    /// A030: an intent a crashed sweep left behind blocks the pushes of its blob only for the
    /// intent TTL; a live one answers "absent". The purge drops the markers whose blob is gone
    /// once nobody honours them, and keeps the ones of a blob still there.
    #[tokio::test]
    async fn a_stale_intent_never_blocks_a_push_and_old_markers_are_purged() {
        let (storage, outage) = outage_storage();
        let (stale, live) = (
            "docker/a030-ttl/blobs/sha256:stale",
            "docker/a030-ttl/blobs/sha256:live",
        );
        put_all(&storage, &[stale, live]).await;
        outage.age_all(30 * DAY);
        let intent = |key: &str| format!("{GC_DELETING_PREFIX}{key}");
        storage.put(&intent(stale), b"0").await.unwrap();
        outage.age_markers(GC_INTENT_TTL_SECS);
        assert!(confirm_blob(&gc_on(), &storage, &locks(), &[stale])
            .await
            .is_some());
        outage.age_markers(0);
        storage.put(&intent(live), b"0").await.unwrap();
        assert!(confirm_blob(&gc_on(), &storage, &locks(), &[live])
            .await
            .is_none());

        let gone = "docker/a030-ttl/blobs/sha256:gone";
        for marker in [
            format!("{GC_CONFIRMED_PREFIX}{gone}"),
            intent(gone),
            format!("{GC_CONFIRMED_PREFIX}{stale}"),
        ] {
            storage.put(&marker, b"0").await.unwrap();
        }
        outage.age_markers(8 * DAY);
        purge_gc_markers(&storage, 7 * DAY).await;

        let mut left = storage.list_internal(GC_CONFIRMED_PREFIX).await.unwrap();
        left.extend(storage.list_internal(GC_DELETING_PREFIX).await.unwrap());
        assert_eq!(
            left,
            [
                format!("{GC_CONFIRMED_PREFIX}{live}"),
                format!("{GC_CONFIRMED_PREFIX}{stale}"),
                intent(live),
                intent(stale),
            ]
        );
    }

    fn one_layer_manifest(digest: &str, size: usize) -> String {
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": size,
                "digest": digest
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "size": size,
                "digest": digest
            }]
        })
        .to_string()
    }

    /// A manifest push checks its layers through `confirm_blob`, under the lock the sweep
    /// deletes under. A sweep that marked before the manifest landed and holds the layer's
    /// lock when the push checks it either deletes the layer first, and the push is refused,
    /// or sees the push's confirmation and keeps it. Before, the check was a bare `stat`: the
    /// push stored its manifest and the sweep then deleted the layer under it.
    #[tokio::test]
    async fn a_sweep_racing_a_manifest_push_never_leaves_it_without_its_layer() {
        use sha2::Digest;
        let (storage, outage) = outage_storage();
        let layer = b"race layer";
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(layer)));
        let key = format!("docker/race-push/blobs/{digest}");
        storage.put(&key, layer).await.unwrap();
        outage.age_all(30 * DAY);
        let ctx = crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            |config| config.gc.enabled = true,
        );
        let publish_locks = ctx.state.publish_locks.clone();

        // The sweep has marked (no manifest references the layer) and waits for its lock.
        let lock = crate::acquire_publish_lock(&publish_locks, &key);
        let held = lock.lock().await;
        let sweep = tokio::spawn({
            let (storage, publish_locks) = (storage.clone(), publish_locks.clone());
            async move {
                let curation = crate::curation::CurationEngine::new(Default::default());
                run_gc(
                    &storage,
                    &publish_locks,
                    false,
                    7 * DAY,
                    false,
                    false,
                    0,
                    &curation,
                )
                .await
            }
        });
        while std::sync::Arc::strong_count(&lock) < 3 {
            tokio::task::yield_now().await;
        }
        let push = tokio::spawn({
            let app = ctx.app.clone();
            let body = one_layer_manifest(&digest, layer.len());
            async move {
                crate::test_helpers::send(
                    &app,
                    axum::http::Method::PUT,
                    "/v2/race-push/manifests/v1",
                    body,
                )
                .await
            }
        });
        // The push either finishes without the lock or queues behind the sweep for it.
        while !push.is_finished() && std::sync::Arc::strong_count(&lock) < 4 {
            tokio::task::yield_now().await;
        }
        drop(held);
        let (sweep, push) = (sweep.await.unwrap(), push.await.unwrap());

        let stored = storage
            .stat("docker/race-push/manifests/v1.json")
            .await
            .is_some();
        let layer_left = storage.stat(&key).await.is_some();
        assert!(!stored || layer_left, "a stored manifest lost its layer");
        assert_eq!(
            (sweep.deleted, push.status()),
            (1, axum::http::StatusCode::BAD_REQUEST),
            "the sweep queued first deletes, the push then finds no layer"
        );
    }

    /// A blob `DELETE` keeps what a client was told exists within the grace, as the sweep
    /// does: after a `HEAD` 200, or a manifest push that checked the layer, the delete is 409
    /// and the blob stays. A blob nobody asked about is deleted.
    #[tokio::test]
    async fn a_blob_delete_keeps_what_a_push_was_told_exists() {
        use axum::http::{Method, StatusCode};
        use sha2::Digest;
        let (storage, _outage) = outage_storage();
        let blob = |data: &[u8]| format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)));
        let (headed, pushed, unused) = (blob(b"headed"), blob(b"pushed"), blob(b"unused"));
        for (digest, data) in [
            (&headed, b"headed"),
            (&pushed, b"pushed"),
            (&unused, b"unused"),
        ] {
            let key = format!("docker/c06-delete/blobs/{digest}");
            storage.put(&key, data).await.unwrap();
        }
        let ctx = crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            |config| config.gc.enabled = true,
        );
        let send = |method, uri: String, body: String| {
            let app = ctx.app.clone();
            async move { crate::test_helpers::send(&app, method, &uri, body).await }
        };
        let blob_uri = |digest: &str| format!("/v2/c06-delete/blobs/{digest}");

        let head = send(Method::HEAD, blob_uri(&headed), String::new()).await;
        assert_eq!(head.status(), StatusCode::OK);
        let manifest = one_layer_manifest(&pushed, 6);
        let put = send(Method::PUT, "/v2/c06-delete/manifests/v1".into(), manifest).await;
        assert_eq!(put.status(), StatusCode::CREATED);

        for digest in [&headed, &pushed] {
            let delete = send(Method::DELETE, blob_uri(digest), String::new()).await;
            assert_eq!(delete.status(), StatusCode::CONFLICT, "{digest}");
            let key = format!("docker/c06-delete/blobs/{digest}");
            assert!(storage.stat(&key).await.is_some(), "{digest} stays");
        }
        let delete = send(Method::DELETE, blob_uri(&unused), String::new()).await;
        assert_eq!(delete.status(), StatusCode::ACCEPTED);
    }

    /// R36: a handshake marker the store does not answer for fails closed on both sides. The
    /// sweep keeps a blob whose confirmation it cannot read (the stat finds nothing, or the
    /// read fails too) and leaves no intent; a push that cannot read the sweep's live intent
    /// is told the blob is absent. Before, both read a failed stat as "no marker".
    #[tokio::test]
    async fn an_unanswered_handshake_marker_fails_closed() {
        let (storage, outage) = outage_storage();
        let key = "docker/r36/blobs/sha256:r36";
        let (confirmation, intent) = (
            format!("{GC_CONFIRMED_PREFIX}{key}"),
            format!("{GC_DELETING_PREFIX}{key}"),
        );
        put_all(&storage, &[key]).await;
        storage.put(&confirmation, b"0").await.unwrap();
        outage.age_all(30 * DAY);
        outage.fail_stats_under(GC_CONFIRMED_PREFIX);
        let result = gc(&storage, 7 * DAY).await;
        assert_eq!((result.deleted, result.skipped_recent), (0, 1));
        outage.fail_reads_of(key);
        assert_eq!(gc(&storage, 7 * DAY).await.deleted, 0);
        assert!(storage.stat(key).await.is_some());
        let intents = storage.list_internal(GC_DELETING_PREFIX).await.unwrap();
        assert!(intents.is_empty(), "{intents:?}");

        outage.end();
        outage.age_all(30 * DAY);
        storage.delete(&confirmation).await.unwrap();
        storage.put(&intent, b"0").await.unwrap();
        outage.fail_stats_under(GC_DELETING_PREFIX);
        let (gc_on, locks, keys) = (gc_on(), locks(), [key]);
        let confirm = || confirm_blob(&gc_on, &storage, &locks, &keys);
        assert!(confirm().await.is_none(), "intent stat unanswered");
        outage.fail_reads_of(key);
        assert!(confirm().await.is_none(), "intent read unanswered");
        outage.end();
        outage.age_all(30 * DAY);
        storage.delete(&intent).await.unwrap();
        assert!(confirm().await.is_some(), "no intent");
    }

    /// R57: a blob confirmed to a client while far younger than the grace is confirmed in
    /// storage too, so an explicit blob `DELETE` in another process (its memory holds no
    /// confirmation) keeps it. Before, only a blob near the grace age was marked: the age-based
    /// sweep spares a young one anyway, but a `DELETE` ignores the age and deleted it.
    #[tokio::test]
    async fn a_young_blob_confirmed_here_survives_a_delete_in_another_process() {
        let (storage, _outage) = outage_storage();
        let key = "docker/r57/blobs/sha256:young";
        put_all(&storage, &[key]).await;
        let gc_on = gc_on();
        assert!(confirm_blob(&gc_on, &storage, &locks(), &[key])
            .await
            .is_some());
        CONFIRMED_BLOBS.lock().remove(key);

        let ran = std::sync::atomic::AtomicBool::new(false);
        let delete = async { ran.store(true, std::sync::atomic::Ordering::SeqCst) };
        let outcome = delete_unless_confirmed(&storage, &[key], gc_on.grace_secs, delete).await;
        assert!(matches!(outcome, Ok(None)), "{outcome:?}");
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(storage.stat(key).await.is_some());
    }

    /// One deleter at a time holds a blob's intent: a second one (a blob `DELETE` here, in
    /// another process) neither overwrites nor drops a live one, so the first one's pending
    /// delete stays seen by pushes; it runs no delete and is told to retry. An intent past
    /// the TTL is taken over, and its old holder's drop leaves the new holder's in place.
    #[tokio::test]
    async fn a_second_deleter_never_takes_or_drops_a_live_intent() {
        let (storage, _outage) = outage_storage();
        let key = "docker/one-deleter/blobs/sha256:one";
        put_all(&storage, &[key]).await;
        let first = Intent::write(&storage, key).await.unwrap().unwrap();
        let held = storage.get(&first.path).await.unwrap();

        let ran = std::sync::atomic::AtomicBool::new(false);
        let delete = async { ran.store(true, std::sync::atomic::Ordering::SeqCst) };
        let second = delete_unless_confirmed(&storage, &[key], 7 * DAY, delete).await;
        assert!(second.is_err(), "{second:?}");
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(storage.get(&first.path).await.unwrap(), held);
        first.drop(&storage).await;
        assert!(storage
            .stat(&format!("{GC_DELETING_PREFIX}{key}"))
            .await
            .is_none());

        let stale = Intent {
            path: format!("{GC_DELETING_PREFIX}{key}"),
            body: "1 crashed".into(),
            at: Instant::now()
                .checked_sub(Duration::from_secs(GC_INTENT_TTL_SECS))
                .unwrap(),
        };
        storage
            .put(&stale.path, stale.body.as_bytes())
            .await
            .unwrap();
        let taken = Intent::write(&storage, key).await.unwrap().unwrap();
        stale.drop(&storage).await;
        let left = storage.get(&taken.path).await.unwrap();
        assert_eq!(left.as_ref(), taken.body.as_bytes());
        taken.drop(&storage).await;
        assert!(storage
            .stat(&format!("{GC_DELETING_PREFIX}{key}"))
            .await
            .is_none());
    }

    /// A delete is cut off once three quarters of its intent's TTL are gone: past that, a push
    /// may stop honouring the intent soon.
    #[tokio::test]
    async fn a_delete_runs_only_while_its_intent_holds() {
        let spent = Duration::from_secs(GC_INTENT_TTL_SECS * 3 / 4);
        let late = Instant::now().checked_sub(spent).unwrap();
        assert_eq!(
            within_intent(late, std::future::pending::<()>()).await,
            None
        );
        assert_eq!(within_intent(Instant::now(), async { 7 }).await, Some(7));
    }

    /// R37: a blob `DELETE` in another process than the push's honours the confirmation the
    /// push wrote to storage, as the sweep does: 409 and the layer stays; 503 while that
    /// confirmation cannot be read. Once it is past the grace the delete goes through. No
    /// intent stays. Before, only the deleting process's own memory was asked.
    #[tokio::test]
    async fn a_blob_delete_in_another_process_keeps_a_layer_a_push_was_told_exists() {
        use axum::http::{Method, StatusCode};
        use sha2::Digest;
        let (storage, outage) = outage_storage();
        let layer = b"r37 layer";
        let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(layer)));
        let key = format!("docker/r37-delete/blobs/{digest}");
        storage.put(&key, layer).await.unwrap();
        outage.age_all(30 * DAY);
        let ctx = crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            |config| config.gc.enabled = true,
        );
        let uri = format!("/v2/r37-delete/blobs/{digest}");
        let send = |method| crate::test_helpers::send(&ctx.app, method, &uri, "");

        assert_eq!(send(Method::HEAD).await.status(), StatusCode::OK);
        // The deleting process has its own, empty memory.
        CONFIRMED_BLOBS.lock().remove(&key);
        assert_eq!(send(Method::DELETE).await.status(), StatusCode::CONFLICT);
        assert!(storage.stat(&key).await.is_some());

        outage.fail_stats_under(GC_CONFIRMED_PREFIX);
        outage.fail_reads_of(&key);
        let unanswered = send(Method::DELETE).await.status();
        assert_eq!(unanswered, StatusCode::SERVICE_UNAVAILABLE);
        assert!(storage.stat(&key).await.is_some());

        outage.end();
        outage.age_all(30 * DAY);
        outage.age_markers(8 * DAY);
        assert_eq!(send(Method::DELETE).await.status(), StatusCode::ACCEPTED);
        assert!(storage.stat(&key).await.is_none());
        let intents = storage.list_internal(GC_DELETING_PREFIX).await.unwrap();
        assert!(intents.is_empty(), "{intents:?}");
    }

    /// An intent and a confirmation keep the bodies NORA wrote before its dates left chrono
    /// (1.4.6 sync head): whole unix seconds first, then the intent's writer. An intent in that
    /// spelling is read by its seconds: a live one is not taken over, one past the TTL is.
    #[tokio::test]
    async fn intents_and_confirmations_keep_their_stored_spelling() {
        let (storage, _outage) = outage_storage();
        let key = "docker/stored-spelling/blobs/sha256:one";
        put_all(&storage, &[key]).await;
        let path = format!("{GC_DELETING_PREFIX}{key}");
        let secs = |body: &[u8]| -> u64 {
            let body = std::str::from_utf8(body).unwrap();
            body.split(' ').next().unwrap().parse().unwrap()
        };

        let before = now_unix_secs();
        let intent = Intent::write(&storage, key).await.unwrap().unwrap();
        let body = storage.get(&path).await.unwrap();
        let (at, writer) = std::str::from_utf8(&body).unwrap().split_once(' ').unwrap();
        assert!((before..=now_unix_secs()).contains(&at.parse().unwrap()));
        assert!(uuid::Uuid::parse_str(writer).is_ok(), "{writer}");
        intent.drop(&storage).await;

        let live = format!("{} 6f9619ff-8b86-d011-b42d-00c04fc964ff", now_unix_secs());
        storage.put(&path, live.as_bytes()).await.unwrap();
        assert!(Intent::write(&storage, key).await.unwrap().is_none());
        let expired = format!(
            "{} 6f9619ff-8b86-d011-b42d-00c04fc964ff",
            before - GC_INTENT_TTL_SECS
        );
        storage.put(&path, expired.as_bytes()).await.unwrap();
        Intent::write(&storage, key)
            .await
            .unwrap()
            .unwrap()
            .drop(&storage)
            .await;

        let before = now_unix_secs();
        assert!(durably_confirmed(&storage, key, 7 * DAY).await);
        let marker = storage
            .get(&format!("{GC_CONFIRMED_PREFIX}{key}"))
            .await
            .unwrap();
        assert!((before..=now_unix_secs()).contains(&secs(&marker)));
        assert!(std::str::from_utf8(&marker)
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_digit()));
    }
}
