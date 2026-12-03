// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::auth::{enforce_namespace_scope, AuthenticatedUser, NamespaceAuthority};
use crate::circuit_breaker::{upstream_key, CircuitBreakerRegistry, ProbeToken};
use crate::config::basic_auth_header;
use crate::proxy_coalesce::Flight;
use crate::registry::docker_auth::{DockerAuth, TokenError};
use crate::registry::{
    content_length, sha256_of_file, stream_body_to_file, StreamOutcome, TempFileGuard,
};
use crate::registry::{method_not_allowed, ProxyError, UpstreamMiss};
use crate::secrets::expose_opt;
use crate::storage::Storage;
use crate::validation::{
    ends_with_ci, validate_digest, validate_docker_name, validate_docker_reference,
};
use crate::AppState;
use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{header, HeaderName, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Extension, Json, Router,
};
use futures::StreamExt;
use nora_registry::docker_manifest::detect_manifest_media_type;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ============================================================================
// Namespaced key builders (issue #323)
// ============================================================================

/// Build a namespaced storage key for Docker blobs.
///
/// With namespace: `docker/{ns}/{name}/blobs/{digest}`
/// Without (local push): `docker/{name}/blobs/{digest}`
fn blob_key(namespace: Option<&str>, name: &str, digest: &str) -> String {
    match namespace {
        Some(ns) => format!("docker/{}/{}/blobs/{}", ns, name, digest),
        None => format!("docker/{}/blobs/{}", name, digest),
    }
}

/// Build a namespaced storage key for Docker manifests.
fn manifest_key(namespace: Option<&str>, name: &str, reference: &str) -> String {
    match namespace {
        Some(ns) => format!("docker/{}/{}/manifests/{}.json", ns, name, reference),
        None => format!("docker/{}/manifests/{}.json", name, reference),
    }
}

/// Build a namespaced storage key for Docker manifest metadata.
fn manifest_meta_key(namespace: Option<&str>, name: &str, reference: &str) -> String {
    match namespace {
        Some(ns) => format!("docker/{}/{}/manifests/{}.meta.json", ns, name, reference),
        None => format!("docker/{}/manifests/{}.meta.json", name, reference),
    }
}

/// Stems of the sidecars stored beside a manifest `<reference>.json`: `<reference>.meta.json`
/// (push metadata) and `<reference>.stats.json` (pull counts, #1114).
const MANIFEST_SIDECAR_STEMS: [&str; 2] = [".meta", ".stats"];

/// The tag a file under `…/manifests/` stores, or `None` if it stores no tag: a digest copy
/// (`sha256:….json`), a sidecar (`<tag>.meta.json`, `<tag>.stats.json`) or any name that is not
/// a valid tag. Every listing of tags (tags/list, delete by digest, retention, the UI, the
/// repository index) asks this one function.
pub(crate) fn tag_from_manifest_file(file_name: &str) -> Option<&str> {
    let tag = file_name.strip_suffix(".json")?;
    let is_tag = validate_docker_reference(tag).is_ok() && !tag.contains(':');
    let is_sidecar = MANIFEST_SIDECAR_STEMS.iter().any(|s| ends_with_ci(tag, s));
    (is_tag && !is_sidecar).then_some(tag)
}

/// A blob's key for a canonical name and the bare key of its repository (`local`): the
/// namespaced copy when the name has an upstream namespace, else the bare key itself.
fn blob_keys(namespace: Option<&str>, name: &str, local: &str, digest: &str) -> (String, String) {
    let bare = blob_key(None, local, digest);
    let key = namespace.map_or_else(|| bare.clone(), |ns| blob_key(Some(ns), name, digest));
    (key, bare)
}

/// [`blob_keys`] for a manifest.
fn manifest_keys(
    namespace: Option<&str>,
    name: &str,
    local: &str,
    reference: &str,
) -> (String, String) {
    let bare = manifest_key(None, local, reference);
    let key = namespace.map_or_else(
        || bare.clone(),
        |ns| manifest_key(Some(ns), name, reference),
    );
    (key, bare)
}

/// Build a namespaced storage key prefix for listing manifests.
fn manifest_prefix(namespace: Option<&str>, name: &str) -> String {
    match namespace {
        Some(ns) => format!("docker/{}/{}/manifests/", ns, name),
        None => format!("docker/{}/manifests/", name),
    }
}

/// Result of Docker image name canonicalization.
///
/// Unifies both config-aware prefix routing and hostname-based namespace
/// detection into a single entry point, eliminating the asymmetry between
/// write-path (former `resolve_upstream`) and read-path (`strip_docker_namespace`).
pub(crate) struct Canonical {
    /// Cleaned image name (prefix/hostname stripped): what an upstream is asked for, and the
    /// name of its cached copy under `namespace`.
    pub name: String,
    /// The repository a push to this name is stored and answered under (no namespace): the name
    /// as written, so a registry host or an upstream prefix in front of it is part of it. A name
    /// behind one is kept under [`QUALIFIED_ROOT`], where neither an image name nor an upstream's
    /// namespace can be; Docker Hub's hosts are a bare name's synonyms and are dropped.
    /// Maestra fork: a name a prefix or a served host routes keeps the bare name here (A011).
    pub local: String,
    /// Namespace for storage key construction (e.g. `"docker.io"`).
    pub namespace: Option<String>,
    /// Which upstreams are asked for the name.
    route: Route,
    /// When true, the request should be rejected (no prefix match in deny mode).
    pub denied: bool,
}

/// Which upstreams a canonical name is asked of.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Route {
    /// The upstream at this index in the config, matched by prefix, namespaces or host.
    Upstream(usize),
    /// The fallback chain: every upstream that owns no namespaces, in config order.
    Chain,
    /// None: the name is behind this registry host, which no upstream serves (#1195).
    UnknownHost(String),
}

/// The first segment that holds pushes made under a registry host or an upstream prefix
/// (`docker/_/quay.io/org/img/…`). Every segment of an image name starts with a letter or a
/// digit ([`validate_docker_name`], which the dispatcher applies to the name as requested), and
/// no upstream may take `_` as its namespace or prefix, so these keys meet neither a bare
/// name's nor a cached copy's.
pub(crate) const QUALIFIED_ROOT: &str = crate::config::QUALIFIED_PUSH_ROOT;

/// The repository a qualified name (`quay.io/org/img`, `hub/acme/tool`) is pushed to.
fn qualified_local(raw_name: &str) -> String {
    format!("{QUALIFIED_ROOT}/{raw_name}")
}

/// The name a client addresses a stored repository by: `local` without [`QUALIFIED_ROOT`].
pub(crate) fn repository_of_local(local: &str) -> &str {
    local
        .strip_prefix(QUALIFIED_ROOT)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(local)
}

impl Canonical {
    /// Get the list of upstreams to try for fetching this image.
    ///
    /// If a specific upstream was matched (prefix, namespaces or hostname), returns only
    /// that one. A name behind a registry host that no upstream serves gets none: it is
    /// answered from local storage only, never by another registry (#1195). Otherwise returns
    /// the fallback chain: every upstream that does not own namespaces, in config order — a
    /// private registry is never asked for a public name.
    pub fn upstreams_to_try<'a>(
        &self,
        upstreams: &'a [crate::config::DockerUpstream],
    ) -> Vec<&'a crate::config::DockerUpstream> {
        match &self.route {
            Route::Upstream(idx) => vec![&upstreams[*idx]],
            Route::Chain => upstreams.iter().filter(|u| !u.is_bound()).collect(),
            Route::UnknownHost(host) => {
                tracing::info!(
                    host = %host,
                    name = %self.name,
                    "no Docker upstream serves this registry host: answering from local storage only"
                );
                Vec::new()
            }
        }
    }

    /// Whether a prefix, `namespaces` or a registry host picked the upstream: the name is that
    /// upstream's pull-through, whatever NORA holds of it.
    fn routed(&self) -> bool {
        matches!(self.route, Route::Upstream(_))
    }

    /// Return a 403 response if this request was denied by `default_action = "deny"`.
    pub fn denied_response(&self) -> Option<axum::response::Response> {
        if self.denied {
            tracing::warn!(
                name = %self.name,
                "Docker request denied: no prefix, namespaces or registry host routes this name"
            );
            Some(
                (
                    axum::http::StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "errors": [{
                            "code": "DENIED",
                            "message": "no upstream prefix, namespaces or registry host routes this image name",
                            "detail": "default_action is set to deny"
                        }]
                    })),
                )
                    .into_response(),
            )
        } else {
            None
        }
    }
}

/// Canonicalize a Docker image name: resolve upstream, strip prefix/hostname,
/// and determine the storage namespace.
///
/// This is the single entry point for Docker name resolution. Use instead of
/// the heuristic `strip_docker_namespace()` whenever upstream config is available.
///
/// Resolution order (early-return):
/// 1. Prefix match — first path segment matches a configured upstream prefix
/// 2. Namespace binding — first segment of a multi-segment name is owned by an upstream's
///    `namespaces` (#1188): the name is kept whole, and that upstream is the only one asked,
///    under either `default_action`
/// 3. Hostname detection — first segment contains a dot (FQDN like `docker.io`): the
///    upstream that serves the host ([`crate::config::DockerUpstream::serves_host`]); Docker Hub without an
///    upstream of its own is the fallback chain, as a bare name is; any other host has no
///    upstream, and the name is answered from local storage only (#1195); a write to it is
///    refused ([`write_gate`])
/// 4. Fallback — if `default_action = deny`, mark as denied; otherwise use
///    the first upstream that owns no namespaces
pub(crate) fn canonicalize(
    raw_name: &str,
    docker_config: &crate::config::DockerConfig,
) -> Canonical {
    let upstreams = &docker_config.upstreams;
    let deny_mode = docker_config.default_action == crate::config::DefaultAction::Deny;
    // Copies served by the fallback chain are stored under its first upstream's namespace.
    let fallback_ns = || {
        upstreams
            .iter()
            .find(|u| !u.is_bound())
            .map(|u| u.resolved_namespace())
    };

    // Step 1: Check for prefix-based routing
    if let Some((first_segment, rest)) = raw_name.split_once('/') {
        for (idx, upstream) in upstreams.iter().enumerate() {
            if let Some(ref prefix) = upstream.prefix {
                if first_segment == prefix {
                    tracing::debug!(
                        prefix = %prefix,
                        upstream = %upstream.url,
                        stripped_name = %rest,
                        routing = "prefix",
                        "Docker path-based upstream routing"
                    );
                    // Maestra fork: a routed name takes no push unless
                    // `curation.internal_namespaces` lists it, and then it is the bare name's
                    // repository ([`write_gate`], [`push_answers`], A011).
                    return Canonical {
                        name: rest.to_string(),
                        local: rest.to_string(),
                        namespace: Some(upstream.resolved_namespace()),
                        route: Route::Upstream(idx),
                        denied: false,
                    };
                }
            }
        }

        // Step 2: Namespace binding — the owner gets the whole name; its answer is final
        if let Some(idx) = upstreams.iter().position(|u| u.binds(first_segment)) {
            tracing::debug!(
                upstream = %upstreams[idx].url,
                name = %raw_name,
                routing = "namespaces",
                "Docker namespace-bound upstream routing"
            );
            return Canonical {
                name: raw_name.to_string(),
                local: raw_name.to_string(),
                namespace: Some(upstreams[idx].resolved_namespace()),
                route: Route::Upstream(idx),
                denied: false,
            };
        }

        // Step 3: Hostname detection (dot in first segment = FQDN)
        if first_segment.contains('.') && !rest.is_empty() {
            // Docker Hub is where a bare name lives: `docker.io/x/y` is `x/y`, pushed or pulled.
            let local = if crate::config::is_docker_hub_host(first_segment) {
                rest.to_string()
            } else {
                qualified_local(raw_name)
            };
            if let Some(idx) = upstreams.iter().position(|u| u.serves_host(first_segment)) {
                // Maestra fork: routed, so the bare name's repository, as under a prefix.
                return Canonical {
                    name: rest.to_string(),
                    local: rest.to_string(),
                    namespace: Some(upstreams[idx].resolved_namespace()),
                    route: Route::Upstream(idx),
                    denied: false,
                };
            }
            // Docker Hub is where a bare name lives: without an upstream of its own, the chain.
            if crate::config::is_docker_hub_host(first_segment) {
                return Canonical {
                    name: rest.to_string(),
                    local,
                    namespace: fallback_ns(),
                    route: Route::Chain,
                    denied: deny_mode,
                };
            }
            // Any other host: another registry's name, which no upstream here may answer.
            // `None` keeps the cached copies of the upstreams out; local pushes stay readable.
            return Canonical {
                name: rest.to_string(),
                local,
                namespace: None,
                route: Route::UnknownHost(first_segment.to_string()),
                denied: deny_mode,
            };
        }
    }

    // Step 4: Fallback — first unbound upstream, name unchanged
    let ns = fallback_ns();
    Canonical {
        name: raw_name.to_string(),
        local: raw_name.to_string(),
        namespace: ns,
        route: Route::Chain,
        denied: deny_mode,
    }
}

/// Open a streaming reader for a blob, trying namespaced then legacy key (#580).
///
/// This provides backward compatibility during migration from flat to namespaced storage.
/// The fallback fires ONLY on `NotFound`: the two keys can hold different bytes (a
/// proxied-current copy vs a pre-migration one), so falling back on a transient backend
/// error would make which copy is served depend on backend weather — a per-request
/// divergent answer for the same reference. Transient errors propagate instead.
async fn storage_get_reader_with_fallback(
    storage: &Storage,
    ns_key: &str,
    legacy_key: &str,
) -> Result<
    (
        u64,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    ),
    crate::storage::StorageError,
> {
    match storage.get_reader(ns_key).await {
        Err(crate::storage::StorageError::NotFound) if ns_key != legacy_key => {
            storage.get_reader(legacy_key).await
        }
        other => other,
    }
    // Docker blobs are content-addressed: the URL digest is the integrity
    // check, so the stored pin is not needed here.
    .map(|(size, _pin, reader)| (size, reader))
}

/// A blob served from storage or from a fill in flight, checked against its digest as it
/// streams. The stream holds its last frame back until the digest is verified, so a blob
/// whose bytes do not match never arrives complete: hyper stops reading a body once the
/// declared `Content-Length` is out, and a check that waited for one more read after the last
/// byte never ran (R19). The docker client's own digest check is the complementary layer.
fn blob_verifying_stream(
    reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    digest: &str,
    log_key: String,
) -> nora_registry::verified::VerifyingStream {
    let expected = digest
        .strip_prefix("sha256:")
        .unwrap_or(digest)
        .to_ascii_lowercase();
    nora_registry::verified::verify_while_streaming(reader, Some(expected), log_key, None)
}

/// Check if a key exists in namespaced or legacy location.
async fn storage_stat_with_fallback(
    storage: &Storage,
    ns_key: &str,
    legacy_key: &str,
) -> Option<crate::storage::FileMeta> {
    if let Some(meta) = storage.stat(ns_key).await {
        return Some(meta);
    }
    if ns_key != legacy_key {
        return storage.stat(legacy_key).await;
    }
    None
}

/// Metadata for a Docker image stored alongside manifests
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ImageMetadata {
    pub push_timestamp: u64,
    pub last_pulled: u64,
    pub downloads: u64,
    pub size_bytes: u64,
    pub os: String,
    pub arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    pub layers: Vec<LayerInfo>,
    /// Set on a push: the digest of the manifest pushed to this tag. A push answers its tag
    /// whatever an upstream holds for it; a manifest without this record (pushed before 1.4.0,
    /// or a flat proxy cache from before #349) keeps its old place in the lookup order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushed_digest: Option<String>,
}

/// Information about a single layer in a Docker image
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerInfo {
    pub digest: String,
    pub size: u64,
}

/// One manifest's un-flushed pull statistics (#1114).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct PullDelta {
    /// Pulls counted since the last flush.
    pub downloads: u64,
    /// Most recent pull time (unix secs) seen since the last flush.
    pub last_pulled: u64,
}

/// In-memory, off-request-path accumulator for docker pull statistics (#1114).
///
/// A manifest GET bumps the per-key counter here (a microsecond lock, no I/O)
/// instead of rewriting the manifest's `.meta.json` — which every pull used to
/// do and which raced the request-path publish-date read, logging INTEGRITY
/// VIOLATION on healthy data. A background task drains this in batches into a
/// separate `.stats.json` sidecar, so `.meta.json` is immutable after publish.
///
/// Soft state: the map is rebuildable-empty after a restart, so at most one
/// flush interval of counts is lost on a crash (accepted — pull stats are
/// best-effort, like the in-memory indexes). Mirrors the `publish_locks`
/// pattern (`parking_lot::Mutex<HashMap>`) to add no new dependency.
#[derive(Default)]
pub(crate) struct PullStatsAccumulator {
    inner: parking_lot::Mutex<std::collections::HashMap<String, PullDelta>>,
}

impl PullStatsAccumulator {
    /// Record one pull of `meta_key` at `now` (unix secs). Cheap: a brief lock,
    /// no storage I/O, no spawn, no publish lock.
    pub(crate) fn record(&self, meta_key: &str, now: u64) {
        let mut g = self.inner.lock();
        let e = g.entry(meta_key.to_string()).or_default();
        e.downloads += 1;
        if now > e.last_pulled {
            e.last_pulled = now;
        }
    }

    /// Take and clear every accumulated delta — for the flush task.
    pub(crate) fn drain(&self) -> Vec<(String, PullDelta)> {
        std::mem::take(&mut *self.inner.lock())
            .into_iter()
            .collect()
    }

    /// The current un-flushed delta for one key (for the UI read path to add on
    /// top of the flushed sidecar value). Default (zeros) when nothing pending.
    pub(crate) fn peek(&self, meta_key: &str) -> PullDelta {
        self.inner.lock().get(meta_key).copied().unwrap_or_default()
    }
}

/// In-progress upload session with metadata.
///
/// Blob data is streamed frame-by-frame to a temporary file, bounded per request
/// by [`effective_upload_cap`] and globally by [`IN_FLIGHT_UPLOADS`]; the request
/// body is never fully buffered in RAM (#817). Finalization hashes the temp file
/// and moves it into storage via `put_from_path` without an in-RAM copy.
pub struct UploadSession {
    /// Path to the temporary file holding blob data.
    temp_path: std::path::PathBuf,
    /// Current size of data written to temp file.
    size: u64,
    name: String,
    created_at: std::time::Instant,
}

/// Max concurrent upload sessions (prevent memory exhaustion)
const DEFAULT_MAX_UPLOAD_SESSIONS: usize = 100;
/// Max data per session (default 2 GB, configurable via NORA_MAX_UPLOAD_SESSION_SIZE_MB)
const DEFAULT_MAX_SESSION_SIZE_MB: usize = 2048;
/// Session TTL (30 minutes)
const SESSION_TTL: Duration = Duration::from_secs(30 * 60);

/// Read max upload sessions from env or use default
fn max_upload_sessions() -> usize {
    std::env::var("NORA_MAX_UPLOAD_SESSIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_UPLOAD_SESSIONS)
}

/// OCI-conformant 429 for the concurrent-upload ceiling. containers/common
/// retry logic only backs off on errcode TOOMANYREQUESTS in a JSON body; a
/// plain-text 429 aborts the client push outright.
fn too_many_uploads() -> Response {
    let body = json!({
        "errors": [{
            "code": "TOOMANYREQUESTS",
            "message": "too many concurrent uploads",
            "detail": { "limit": max_upload_sessions() }
        }]
    });
    // Jittered, not fixed: a constant retry window re-synchronizes every refused
    // client onto the same cadence, so the herd returns together and the same
    // subset wins each round.
    let retry_after = rand::Rng::gen_range(&mut rand::thread_rng(), 3..=10).to_string();
    (
        StatusCode::TOO_MANY_REQUESTS,
        [
            (header::RETRY_AFTER, retry_after.as_str()),
            (header::CONTENT_TYPE, "application/json"),
        ],
        body.to_string(),
    )
        .into_response()
}

/// Read max session size from env (in MB) or use default
fn max_session_size() -> usize {
    let mb = std::env::var("NORA_MAX_UPLOAD_SESSION_SIZE_MB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_SESSION_SIZE_MB);
    mb.saturating_mul(1024 * 1024)
}

/// Max bytes buffered for a manifest PUT. Manifests/indexes are small JSON
/// (layer lists + a config reference); a streaming `Body` extractor is not
/// bounded by `DefaultBodyLimit`, so the dispatcher caps the manifest collect
/// explicitly — otherwise the OOM this fix removes from blobs would just move to
/// the manifest path (#817). 4 MiB matches common registry limits.
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Max bytes of an image config blob read for its os/arch (UI metadata only). Real
/// configs are a few KiB; a larger blob is not read and shows as "unknown".
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

/// Per-request byte ceiling for a blob upload: the smaller of the upload-session
/// cap and the operator's global `body_limit_mb`. A streaming `Body` extractor
/// is NOT subject to `DefaultBodyLimit` (that only bounds `Bytes`-based
/// extractors), so the streaming paths must re-apply the tuned-down limit
/// themselves, or lowering `body_limit_mb` would silently stop bounding uploads.
fn effective_upload_cap(body_limit_mb: usize) -> u64 {
    let body_limit = (body_limit_mb as u64).saturating_mul(1024 * 1024);
    std::cmp::min(max_session_size() as u64, body_limit)
}

/// Global count of in-flight streaming blob uploads. Bounds concurrent uploads —
/// including monolithic POSTs, which never open a session and so bypass
/// `max_upload_sessions` — so streaming to disk cannot fan out unboundedly and
/// exhaust the disk (#817). Ceiling mirrors `max_upload_sessions`.
static IN_FLIGHT_UPLOADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// RAII guard: reserves an in-flight-upload slot, releasing it on drop (all exit
/// paths incl. cancellation/panic). `try_acquire` returns `None` if the ceiling
/// is already reached (caller returns 429).
struct InFlightGuard;

impl InFlightGuard {
    fn try_acquire() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let prev = IN_FLIGHT_UPLOADS.fetch_add(1, Ordering::AcqRel);
        if prev >= max_upload_sessions() {
            IN_FLIGHT_UPLOADS.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(InFlightGuard)
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT_UPLOADS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Current in-flight streaming upload count, sampled by the `/metrics` scrape.
pub fn in_flight_uploads() -> usize {
    IN_FLIGHT_UPLOADS.load(std::sync::atomic::Ordering::Acquire)
}

/// RAII guard for `PROXY_ACTIVE_DOWNLOADS` gauge — decrements on drop (#580).
///
/// Guarantees the gauge stays accurate on all exit paths including panics,
/// early `?` returns, and tokio task cancellation.
struct ProxyDownloadGuard;

impl Drop for ProxyDownloadGuard {
    fn drop(&mut self) {
        crate::metrics::PROXY_ACTIVE_DOWNLOADS.dec();
    }
}

/// Validate that an upload UUID from URL path is safe (no path traversal).
///
/// Accepts only lowercase hex + hyphens (UUID-4 format) up to 36 chars.
/// Rejects `/`, `..`, null bytes, and anything that could escape the temp directory.
fn validate_upload_uuid(uuid: &str) -> Result<(), &'static str> {
    if uuid.is_empty() || uuid.len() > 36 {
        return Err("invalid upload UUID length");
    }
    if uuid
        .bytes()
        .any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
    {
        return Err("invalid upload UUID characters");
    }
    Ok(())
}

/// Remove stale temp files from the Docker upload directory.
///
/// Files older than `SESSION_TTL` are removed regardless of name format.
/// Called at startup and periodically from the background task (mirrors
/// [`cleanup_proxy_temp_dir`]), so an upload temp orphaned by a storage-write
/// failure — whose session entry is already gone, so `cleanup_expired_sessions`
/// will never free it — is reclaimed without waiting for a restart. The
/// Get the temp directory for Docker uploads, creating it if needed.
fn upload_temp_dir(data_dir: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(data_dir).join("tmp/docker-uploads");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::error!(path = %dir.display(), error = %e, "failed to create upload temp directory");
    }
    dir
}

fn proxy_temp_dir(data_dir: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(data_dir).join("tmp/docker-proxy");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        tracing::error!(path = %dir.display(), error = %e, "failed to create proxy temp directory");
    }
    dir
}

/// The byte budget of proxied blob fills, rooted at their spool directory under `/data`
/// (`docker.proxy_spool_max_mb`); unset, only the free-space floor bounds them.
pub(crate) fn proxy_spool_budget(config: &crate::config::Config) -> super::SpoolBudget {
    let docker = &config.docker;
    if docker.enabled && !docker.upstreams.is_empty() && docker.proxy_spool_max_mb == 0 {
        tracing::warn!(
            "docker.proxy_spool_max_mb is 0: proxied blob fills have no byte budget; set it below the free space of storage.path"
        );
    }
    super::SpoolBudget::at(
        std::path::PathBuf::from(&config.storage.path).join("tmp/docker-proxy"),
        docker.proxy_spool_max_mb,
    )
}

/// Remove expired upload sessions and their temp files (called by background task)
pub fn cleanup_expired_sessions(sessions: &RwLock<HashMap<String, UploadSession>>) {
    let mut guard = sessions.write();
    let before = guard.len();
    guard.retain(|_, s| {
        // Reap only sessions that are BOTH past their creation TTL AND whose temp
        // file has not been written recently. `created_at` never advances, so a
        // slow multi-GB upload that streams for many minutes (#817) would be
        // unlinked mid-flight if we keyed off creation alone — losing the open
        // fd's data and 404-ing an otherwise-successful push. The temp's mtime
        // advances with every frame, so an in-flight stream stays safe (same
        // active-write-safe check `cleanup_upload_temp_dir` already uses).
        if s.created_at.elapsed() < SESSION_TTL {
            return true;
        }
        let temp_active = std::fs::metadata(&s.temp_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < SESSION_TTL);
        if temp_active {
            return true;
        }
        let _ = std::fs::remove_file(&s.temp_path);
        false
    });
    let removed = before - guard.len();
    if removed > 0 {
        tracing::info!(
            removed = removed,
            remaining = guard.len(),
            "Cleaned up expired upload sessions"
        );
    }
}

/// `SESSION_TTL` age guard keeps in-progress uploads safe under the periodic call.
pub fn cleanup_upload_temp_dir(data_dir: &str) {
    let dir = std::path::PathBuf::from(data_dir).join("tmp/docker-uploads");
    let removed = super::remove_stale_temp_files(&dir, SESSION_TTL);
    if removed > 0 {
        tracing::info!(removed, dir = %dir.display(), "Cleaned up stale Docker upload temp files");
    }
}

/// Max age for proxy temp files before cleanup removes them (#580).
///
/// 4 hours — long enough for slow multi-GB downloads over constrained links,
/// short enough to reclaim disk from orphaned files (crash, cancel, OOM).
const PROXY_TEMP_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(4 * 60 * 60);

/// Remove stale temp files from the Docker proxy download directory (#580).
///
/// Files older than `PROXY_TEMP_MAX_AGE` are removed. Called at startup
/// (catches orphans from crashes) and periodically from the background task.
/// Logs warnings on errors but never panics — cleanup is best-effort.
pub fn cleanup_proxy_temp_dir(data_dir: &str) {
    let dir = std::path::PathBuf::from(data_dir).join("tmp/docker-proxy");
    let removed = super::remove_stale_temp_files(&dir, PROXY_TEMP_MAX_AGE);
    if removed > 0 {
        tracing::info!(removed, dir = %dir.display(), "Cleaned up stale proxy temp files");
    }
}

tokio::task_local! {
    /// Set for a read of a `[[docker.quarantine_exempt]]` repository ([`docker_v2_dispatch`]):
    /// every quarantine gate the request reaches sees the quarantine off.
    static QUARANTINE_EXEMPT: bool;
}

/// Whether the current request reads a repository exempt from the quarantine by policy.
fn quarantine_exempt_request() -> bool {
    QUARANTINE_EXEMPT.try_with(|e| *e).unwrap_or(false)
}

/// Resolve effective quarantine mode and TTL (seconds) for Docker.
///
/// Returns `(QuarantineMode, quarantine_secs)`. Per-registry override takes
/// precedence over global curation config. Returns `(Off, 0)` when disabled, and for a
/// read of a `quarantine_exempt` repository.
fn resolve_quarantine(state: &AppState) -> (crate::digest_quarantine::QuarantineMode, i64) {
    if quarantine_exempt_request() {
        return (crate::digest_quarantine::QuarantineMode::Off, 0);
    }
    resolve_quarantine_policy(state)
}

/// [`resolve_quarantine`] without the per-request exemption.
fn resolve_quarantine_policy(state: &AppState) -> (crate::digest_quarantine::QuarantineMode, i64) {
    use crate::digest_quarantine::QuarantineMode;

    let mode = state
        .config
        .curation
        .docker
        .quarantine
        .as_ref()
        .or(state.config.curation.quarantine.as_ref())
        .cloned()
        .unwrap_or(QuarantineMode::Off);
    if matches!(mode, QuarantineMode::Off) {
        return (QuarantineMode::Off, 0);
    }

    let ttl_str = state
        .config
        .curation
        .docker
        .quarantine_ttl
        .as_deref()
        .or(state.config.curation.quarantine_ttl.as_deref())
        .unwrap_or("14d");

    // Config validation refuses a TTL that does not parse (#1099); the default only
    // covers a config built without it.
    let secs = crate::curation::parse_duration(ttl_str).unwrap_or(14 * 86400);
    (mode, secs)
}

/// Build an HTTP 403 response for a quarantined digest.
fn quarantine_forbidden(
    digest: &str,
    status: &crate::digest_quarantine::QuarantineStatus,
    quarantine_secs: i64,
) -> Response {
    let remaining = match status {
        crate::digest_quarantine::QuarantineStatus::New => quarantine_secs,
        crate::digest_quarantine::QuarantineStatus::Pending { remaining_secs } => *remaining_secs,
        crate::digest_quarantine::QuarantineStatus::Mature => 0,
    };
    let quarantine_until = crate::datetime::now_unix() + remaining;

    let body = json!({
        "errors": [{
            "code": "DENIED",
            "message": "held by quarantine policy on registry 'docker': digest must age past the quarantine window",
            "detail": {
                "registry": "docker",
                "digest": digest,
                "policy": {
                    "control": "quarantine",
                    "quarantine_ttl_secs": quarantine_secs,
                },
                "quarantine_until": quarantine_until,
            }
        }]
    });

    (
        StatusCode::FORBIDDEN,
        [
            (
                HeaderName::from_static("x-nora-quarantine"),
                status.header_value().to_string(),
            ),
            (
                HeaderName::from_static("x-nora-quarantine-until"),
                quarantine_until.to_string(),
            ),
            (header::CONTENT_TYPE, "application/json".to_string()),
        ],
        body.to_string(),
    )
        .into_response()
}

/// Whether the quarantine can judge `digest` now: under enforce, a digest with no record
/// waits for a running ledger load ([`crate::digest_quarantine::ledger_ready`]). A digest a
/// break-glass exception covers never waits: it is admitted either way.
async fn quarantine_ledger_ready(state: &AppState, digest: &str) -> bool {
    let (q_mode, q_secs) = resolve_quarantine(state);
    state.quarantine_exceptions.covering(digest).is_some()
        || crate::digest_quarantine::ledger_ready(
            &state.digest_store,
            "docker",
            digest,
            &q_mode,
            None,
            q_secs,
        )
        .await
}

/// 503 `UNAVAILABLE` for a digest the quarantine could not judge before the ledger load
/// ended: not a 403, which Docker treats as final, and not the artifact.
fn quarantine_ledger_loading(digest: &str) -> Response {
    tracing::warn!(digest = %digest, "Quarantine: ledger still loading, answered 503");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(
            header::RETRY_AFTER,
            crate::digest_quarantine::LOAD_RETRY_AFTER_SECS.to_string(),
        )],
        Json(json!({
            "errors": [{
                "code": "UNAVAILABLE",
                "message": "the quarantine ledger is still loading after a restart, or the store did not answer: retry shortly",
                "detail": { "digest": digest }
            }]
        })),
    )
        .into_response()
}

/// The quarantine verdict on a served (200) manifest, in the headers the 403 carries, so a
/// client can read it under `observe` too (fluxcd `scripts/nora-image-check.py`):
/// `x-nora-quarantine: pending` plus `x-nora-quarantine-until` (unix seconds) while the
/// digest is still within the TTL, `mature` once admitted: past the TTL, dated past it by
/// the registry (`trust_upstream_dates`), quarantine off, or served without a proxy record
/// (a local push), `exception` while held but admitted by a break-glass exception
/// ([`quarantine_excepted`]), `exempt` for a `quarantine_exempt` repository. A 403 keeps the
/// headers [`quarantine_forbidden`] set.
fn with_quarantine_verdict(state: &AppState, mut resp: Response) -> Response {
    if resp.status() != StatusCode::OK {
        return resp;
    }
    let Some(digest) = resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return resp;
    };
    let (q_mode, q_secs) = resolve_quarantine(state);
    let held = match q_mode {
        crate::digest_quarantine::QuarantineMode::Off => None,
        _ => match state.digest_store.check("docker", &digest, q_secs) {
            crate::digest_quarantine::QuarantineStatus::Pending { remaining_secs } => {
                Some(remaining_secs)
            }
            _ => None,
        },
    };
    // Held, but admitted by a break-glass exception: served, and said so.
    let excepted = held.is_some() && state.quarantine_exceptions.covering(&digest).is_some();
    let held = held.filter(|_| !excepted);
    let headers = resp.headers_mut();
    let verdict = match (excepted, held) {
        _ if quarantine_exempt_request() => "exempt",
        (true, _) => "exception",
        (false, Some(_)) => "pending",
        (false, None) => "mature",
    };
    headers.insert(
        HeaderName::from_static("x-nora-quarantine"),
        axum::http::HeaderValue::from_static(verdict),
    );
    if let Some(remaining) = held {
        let until = crate::datetime::now_unix() + remaining;
        headers.insert(
            HeaderName::from_static("x-nora-quarantine-until"),
            axum::http::HeaderValue::from(until),
        );
    }
    resp
}

/// Build a 404 `MANIFEST_UNKNOWN` response per the OCI Distribution Spec.
///
/// Used for a genuine not-found on a manifest we do not hold — including the local
/// miss on a hosted internal-namespace repo (#821): namespace isolation refuses to
/// proxy an internal name upstream, but a hosted image's absent tag is a not-found,
/// not an authorization denial. Docker/BuildKit treats `403` on a manifest
/// `HEAD`/`GET` as fatal, whereas `404 MANIFEST_UNKNOWN` lets push pre-flight probes
/// and OCI referrers lookups proceed.
fn manifest_unknown_response(name: &str, reference: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "errors": [{
                "code": "MANIFEST_UNKNOWN",
                "message": "manifest unknown",
                "detail": { "name": name, "reference": reference }
            }]
        })),
    )
        .into_response()
}

/// What a Docker miss was asked for, to name it in the OCI error.
enum Missed<'a> {
    Manifest { name: &'a str, reference: &'a str },
    Blob { name: &'a str, digest: &'a str },
    Tags { name: &'a str },
}

/// The answer to a Docker miss once every upstream was asked ([`UpstreamMiss::response`] decides
/// the status and logs it), with the OCI error body a client prints (#1189): a manifest or blob no
/// upstream has is `MANIFEST_UNKNOWN` / `BLOB_UNKNOWN`, as a hosted miss answers; an upstream that
/// failed or was skipped for its open breaker is `UNAVAILABLE`; a refusal of NORA's credentials
/// is `DENIED` (#1196); an upstream that rate-limited NORA is `TOOMANYREQUESTS`, named with the
/// wait and not with the upstream's own message (#1191). Headers the status carries
/// (`Retry-After` of a 503 or a 429) are kept.
fn docker_miss_response(miss: &UpstreamMiss, missed: Missed<'_>) -> Response {
    let path = match missed {
        Missed::Manifest { name, reference } => format!("{name}:{reference}"),
        Missed::Blob { name, digest } => format!("{name}@{digest}"),
        Missed::Tags { name } => format!("{name}/tags/list"),
    };
    let response = miss.response("docker", &path);
    let status = response.status();
    // The wait is read once, by `response`: the body says what its Retry-After says (#1339).
    let limited = (status == StatusCode::TOO_MANY_REQUESTS)
        .then(|| response.headers().get(header::RETRY_AFTER))
        .flatten()
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
    let (code, message, detail) = if let Some(secs) = limited {
        (
            "TOOMANYREQUESTS",
            crate::registry::rate_limited_body(secs),
            json!({ "retry_after": secs }),
        )
    } else if miss.credentials_refused() {
        (
            "DENIED",
            "an upstream registry refused NORA's credentials".to_string(),
            json!("the credentials NORA has for this upstream are wrong, lack pull access, or are not configured"),
        )
    } else if status == StatusCode::NOT_FOUND {
        return match missed {
            Missed::Manifest { name, reference } => manifest_unknown_response(name, reference),
            Missed::Blob { digest, .. } => blob_unknown_response(digest),
            Missed::Tags { name } => name_unknown_response(name),
        };
    } else if miss.open_key().is_some() {
        // miss.response logged the breaker key; the body never names the upstream (#1335).
        (
            "UNAVAILABLE",
            crate::registry::CIRCUIT_OPEN_BODY.to_string(),
            json!("its circuit breaker is open; retry after the Retry-After interval"),
        )
    } else {
        (
            "UNAVAILABLE",
            "every upstream registry failed to answer".to_string(),
            json!("the upstream answered 5xx, timed out or could not be reached; see NORA's log"),
        )
    };
    let (mut parts, _) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::CONTENT_TYPE);
    let body = Json(json!({
        "errors": [{ "code": code, "message": message, "detail": detail }]
    }));
    (parts, body).into_response()
}

/// Build a 404 `NAME_UNKNOWN` response: a repository neither NORA nor an upstream holds.
fn name_unknown_response(name: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({"errors": [{
            "code": "NAME_UNKNOWN",
            "message": "repository name not known to registry",
            "detail": { "name": name }
        }]})),
    )
        .into_response()
}

/// Build a 404 `BLOB_UNKNOWN` response per the OCI Distribution Spec.
///
/// Companion to [`manifest_unknown_response`] for blobs; used for the internal-
/// namespace local miss (#821) so `GET` agrees with the `HEAD` probe (`check_blob`
/// already 404s) and never conflates not-found with `403 Forbidden`.
fn blob_unknown_response(digest: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "errors": [{
                "code": "BLOB_UNKNOWN",
                "message": "blob unknown to registry",
                "detail": { "digest": digest }
            }]
        })),
    )
        .into_response()
}

/// Cache-serve quarantine gate for an already-cached artifact with a known digest.
///
/// Blocks (403 in enforce) ONLY when a proxy record for this digest is still
/// `Pending`. A digest with no proxy record (`New` — a locally-pushed or internal
/// artifact, or a record pruned past 90d) is served, and `Mature` is served. Local
/// pushes are not recorded, so they always read as `New` and serve; a trusted push
/// can therefore neither hold nor mature a digest on the proxy path. While the ledger
/// is not in memory whole, a digest with no record is judged by its own entry object
/// ([`crate::digest_quarantine::DigestStore::read_unknown`]), which the verdict header
/// then reports too; a store that cannot answer is a 503 under enforce. Returns
/// `Some(403 | 503)` to block, `None` to proceed.
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves it"]
async fn quarantine_cache_serve_gate(
    state: &AppState,
    digest: &str,
    manifest: Option<&[u8]>,
) -> Option<Response> {
    let (q_mode, q_secs) = resolve_quarantine(state);
    if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
        return None;
    }
    if let Err(e) = state.digest_store.read_unknown("docker", digest).await {
        if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce)
            && state.quarantine_exceptions.covering(digest).is_none()
        {
            return Some(quarantine_ledger_loading(digest));
        }
        tracing::warn!(digest = %digest, error = %e,
            "Quarantine: ledger incomplete and the digest's entry unreadable, served as unrecorded");
    }
    let status = state.digest_store.check("docker", digest, q_secs);
    if let crate::digest_quarantine::QuarantineStatus::Pending { .. } = status {
        if quarantine_excepted(state, digest, manifest) {
            return None;
        }
        let outcome = if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce) {
            "blocked"
        } else {
            "observed"
        };
        let client = crate::digest_quarantine::count_hold("docker", outcome);
        tracing::warn!(
            digest = %digest,
            client = client.class,
            principal = client.principal.as_deref().unwrap_or("-"),
            status = %status.header_value(),
            mode = ?q_mode,
            quarantine_ttl_secs = q_secs,
            "Quarantine: held cached artifact (proxy cooldown)"
        );
        if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce) {
            return Some(quarantine_forbidden(digest, &status, q_secs));
        }
    }
    None
}

/// Whether a break-glass exception (`[docker] quarantine_exceptions`, quarantine_exceptions.rs)
/// admits `digest`, which the quarantine holds. `manifest` is its bytes when it is a manifest:
/// what it names is admitted with it, so a pull of the listed image gets its platform
/// manifests and blobs. Each use is logged and counted.
fn quarantine_excepted(state: &AppState, digest: &str, manifest: Option<&[u8]>) -> bool {
    let Some((listed, entry)) = state.quarantine_exceptions.covering(digest) else {
        return false;
    };
    if let Some(m) = manifest {
        state.quarantine_exceptions.admit_named(&listed, m);
    }
    crate::metrics::DOCKER_QUARANTINE_EXCEPTION_USED_TOTAL
        .with_label_values(&[listed.as_str(), entry.reason.as_str()])
        .inc();
    tracing::warn!(
        digest = %digest,
        listed = %listed,
        reason = %entry.reason,
        expires = entry.expires,
        "Quarantine: held digest admitted by a break-glass exception"
    );
    true
}

/// Post-proxy-fetch quarantine gate for a blob with a known content digest.
///
/// Records the digest as first-seen on the proxy path, then blocks (403 in enforce)
/// until it matures. Mirrors the manifest proxy-fetch path. `record` is idempotent,
/// so the cooldown clock starts at the first proxy fetch and never resets. The caller
/// caches the blob before calling this, so a held blob is still cached (the client is
/// blocked, not the cache) — identical to the manifest behaviour.
#[must_use = "the returned response blocks a quarantined artifact; dropping it serves it"]
/// Decide, without recording, whether a proxy-fetched blob is served or held: a digest
/// this mirror has never seen is treated as freshly quarantined for the decision, and is
/// recorded by [`quarantine_record_verified`] only once its fetch has verified — a fetch
/// that fails must not leave a first-seen timestamp behind for the real blob to inherit.
async fn quarantine_proxy_fetch_gate(
    state: &AppState,
    digest: &str,
    upstream: &str,
) -> Option<Response> {
    let (q_mode, q_secs) = resolve_quarantine(state);
    if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
        return None;
    }
    if !quarantine_ledger_ready(state, digest).await {
        return Some(quarantine_ledger_loading(digest));
    }
    let status = match state.digest_store.check("docker", digest, q_secs) {
        crate::digest_quarantine::QuarantineStatus::New => {
            crate::digest_quarantine::QuarantineStatus::Pending {
                remaining_secs: q_secs,
            }
        }
        status => status,
    };
    if !matches!(status, crate::digest_quarantine::QuarantineStatus::Mature)
        && !quarantine_excepted(state, digest, None)
    {
        let outcome = if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce) {
            "blocked"
        } else {
            "observed"
        };
        let client = crate::digest_quarantine::count_hold("docker", outcome);
        tracing::warn!(
            digest = %digest,
            upstream = %upstream,
            client = client.class,
            principal = client.principal.as_deref().unwrap_or("-"),
            status = %status.header_value(),
            mode = ?q_mode,
            quarantine_ttl_secs = q_secs,
            "Quarantine: proxy-fetched blob held (new to this mirror)"
        );
        if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce) {
            return Some(quarantine_forbidden(digest, &status, q_secs));
        }
    }
    None
}

/// Record a verified proxy-fetched blob as first seen now. A blob never carries an
/// upstream date of its own (only a manifest naming it dates it, #112) — NORA's own
/// clock, preserving the GHSA-4j4m fix. Idempotent: an existing record keeps its timestamp.
fn quarantine_record_verified(state: &AppState, digest: &str, upstream: &str) {
    let (q_mode, _) = resolve_quarantine(state);
    if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
        return;
    }
    state.digest_store.record("docker", digest, upstream, None);
}

/// Start the quarantine clock of every digest a proxied manifest names (an index's
/// manifests, an image's config and layers) at the manifest's own first-seen. Without
/// it enforce held one level at a time, because a client asks for a child only once its
/// parent is served: the index for a TTL, then the platform manifest, then the blobs —
/// three TTLs for a multi-arch image. The names come from bytes hashed to the manifest
/// digest, and the date is the manifest's own first-seen: NORA's first sight of it, or
/// the registry's publish date under `trust_upstream_dates`, so no child is older than
/// what names it. Idempotent: a digest recorded later moves back to this date, never forward.
/// `persist` keeps a move across a restart ([`DigestStore::backdate`]). An index's BuildKit
/// attestations take only NORA's own first sight of it (`attestations`): Docker Hub dates an
/// index by a tag that lists only its images, so a registry date, or a ledger date that may be
/// one, is not theirs (audit R34). They are dated by their own fetch.
///
/// [`DigestStore::backdate`]: crate::digest_quarantine::DigestStore::backdate
fn quarantine_record_referenced(
    state: &AppState,
    manifest: &[u8],
    upstream: &str,
    first_seen: i64,
    persist: bool,
    attestations: bool,
) {
    let left_out = if attestations {
        Vec::new()
    } else {
        super::docker_dates::attestation_digests(manifest)
    };
    for d in named_digests(manifest)
        .into_iter()
        .filter(|d| !left_out.contains(d))
    {
        state
            .digest_store
            .record("docker", &d, upstream, Some(first_seen));
        // A digest with its own later record (a platform manifest pulled first, a layer
        // shared with a newer image) has existed since the manifest naming it.
        state
            .digest_store
            .backdate("docker", &d, first_seen, persist);
    }
}

/// Date `digest`, a manifest `upstream` served, at `at`, its registry's publish date, and
/// what it names with it (an index's platform manifests, which public.ecr.aws lists under no
/// tag), when that is earlier than the ledger has: on its first sight, a later fetch, a
/// cached serve or a walk that answered after the request stopped waiting. Persisted, so a
/// restart keeps it. Returns the entry.
pub(super) fn quarantine_dated(
    state: &AppState,
    upstream: &str,
    name: &str,
    digest: &str,
    manifest: &[u8],
    at: i64,
    source: &str,
) -> crate::digest_quarantine::DigestEntry {
    let mut entry = state
        .digest_store
        .record("docker", digest, upstream, Some(at));
    if at < entry.first_seen {
        if let Some(moved) = state.digest_store.backdate("docker", digest, at, true) {
            tracing::info!(digest = %digest, name = %name, source, was = entry.first_seen, first_seen = at, "Quarantine: held manifest dated by its registry");
            entry = moved;
        }
    }
    quarantine_record_referenced(state, manifest, upstream, entry.first_seen, true, false);
    entry
}

/// A cached manifest NORA's own clock still holds is asked about again before it is served:
/// a digest pull never reaches the upstream, so a digest whose first lookup missed (a walk
/// slower than the request's wait, a ledger entry from before its registry had a date
/// source) would stay held to the TTL. Only a registry dated by a walk of the repository,
/// which every request of the repository shares: a held digest costs no request of its own.
async fn quarantine_redate_cached(
    state: &AppState,
    upstreams: &[&crate::config::DockerUpstream],
    name: &str,
    reference: &str,
    manifest: &[u8],
) {
    let (q_mode, q_secs) = resolve_quarantine(state);
    if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
        return;
    }
    use sha2::Digest;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(manifest)));
    if !matches!(
        state.digest_store.check("docker", &digest, q_secs),
        crate::digest_quarantine::QuarantineStatus::Pending { .. }
    ) {
        return;
    }
    for upstream in upstreams {
        let Some(source) = upstream
            .date_source()
            .filter(|source| upstream.trust_upstream_dates && source.walks_repository())
        else {
            continue;
        };
        if let Some(at) = super::docker_dates::published_at(
            state, upstream, source, name, reference, &digest, manifest,
        )
        .await
        {
            quarantine_dated(
                state,
                &upstream.url,
                name,
                &digest,
                manifest,
                at,
                source.label(),
            );
            return;
        }
    }
}

/// Most digests one manifest may name for the quarantine to record them with it: real
/// images name a few hundred layers, indexes a few dozen manifests.
const MAX_NAMED_DIGESTS: usize = 1024;

/// The digests a manifest names: an index's manifests, an image's config and layers.
/// Nothing for a document that is not a manifest (no `schemaVersion`, no `mediaType`) or
/// that names more than [`MAX_NAMED_DIGESTS`]: each child is then dated by its own fetch.
pub(crate) fn named_digests(manifest: &[u8]) -> Vec<String> {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(manifest) else {
        return Vec::new();
    };
    if doc.get("schemaVersion").is_none() && doc.get("mediaType").is_none() {
        return Vec::new();
    }
    let listed = ["manifests", "layers"]
        .iter()
        .filter_map(|k| doc[*k].as_array())
        .flatten();
    let named: Vec<String> = listed
        .chain(std::iter::once(&doc["config"]))
        .filter_map(|named| named["digest"].as_str())
        .filter(|d| validate_digest(d).is_ok())
        .take(MAX_NAMED_DIGESTS + 1)
        .map(str::to_owned)
        .collect();
    if named.len() > MAX_NAMED_DIGESTS {
        tracing::warn!(
            manifest_bytes = manifest.len(),
            cap = MAX_NAMED_DIGESTS,
            "Quarantine: manifest names more digests than the cap, its children are not recorded with it"
        );
        return Vec::new();
    }
    named
}

/// Admit what a cached proxied manifest names when the manifest itself is admitted.
///
/// A manifest with its record dates its children with it, persisted: a child whose own
/// entry is later (first fetched by a pod that could not read the ledger) would read as new
/// after every restart, while the ledger loads and once the load returns that entry (#1649:
/// a hashicorp/vault:2.2.1 layer, first fetched 18.11.2026 under an image dated 22.10, held
/// in the first minute of each start). A recorded admitted manifest stays admitted (a date
/// only ever moves back), so this holds while the ledger loads too.
///
/// A manifest with no record: its entry is past 90 days and pruned at boot, or was never
/// written for a registry date that old, so an uncached blob of it would read as new and
/// start a fresh TTL. Its children are dated past the prune line, in memory only, and
/// `record` leaves a digest with its own record alone. Only once the ledger is read whole:
/// before that, a held manifest has no record either.
///
/// Not for a local push (`ns` is `None`: a push never matures a proxy digest) or a manifest
/// still held.
fn quarantine_readmit_referenced(
    state: &AppState,
    manifest: &[u8],
    digest: &str,
    ns: Option<&str>,
) {
    let (q_mode, q_secs) = resolve_quarantine(state);
    let Some(ns) = ns else {
        return;
    };
    if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off)
        || matches!(
            state.digest_store.check("docker", digest, q_secs),
            crate::digest_quarantine::QuarantineStatus::Pending { .. }
        )
    {
        return;
    }
    let cutoff = crate::datetime::now_unix() - crate::digest_quarantine::PRUNE_TTL_SECS;
    match state.digest_store.first_seen("docker", digest) {
        // (a record past the prune line: one this dated in memory, an index's platform)
        Some(at) => quarantine_record_referenced(state, manifest, ns, at, at >= cutoff, false),
        None if state.digest_store.loaded() => {
            quarantine_record_referenced(state, manifest, ns, cutoff - 1, false, false);
        }
        None => {}
    }
}

/// Whether `copy`, the cached answer for tag `reference`, may stand in for `held`, the
/// digest the tag moved to: a different manifest that is not itself held. A digest with no
/// ledger record reads as admitted, as on the cache-serve gate: its record was pruned past
/// 90 days, or it was cached before the quarantine was on. A digest reference never falls
/// back: it asks for those bytes and no others.
fn admitted_copy(
    state: &AppState,
    reference: &str,
    copy: &[u8],
    held: &str,
    quarantine_secs: i64,
) -> bool {
    use sha2::Digest;
    if reference.starts_with("sha256:") {
        return false;
    }
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(copy)));
    digest != held
        && !matches!(
            state.digest_store.check("docker", &digest, quarantine_secs),
            crate::digest_quarantine::QuarantineStatus::Pending { .. }
        )
}

/// Docker v2 routes.
/// Uses a `{*rest}` wildcard to support image names with arbitrary path depth
/// (e.g., `library/astra/ubi18-cpp122`), per OCI Distribution spec.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v2/",
            get(check).fallback(|| async { method_not_allowed("GET") }),
        )
        .route("/v2/_catalog", get(catalog))
        .route("/v2/{*rest}", axum::routing::any(docker_v2_dispatch))
}

/// Docker v2 image endpoints: a read (GET/HEAD) of a `[[docker.quarantine_exempt]]` repository
/// runs with the quarantine off ([`QUARANTINE_EXEMPT`]), logged and counted; everything else
/// goes to [`docker_v2_route`] as is.
// Each argument is an axum extractor of the request.
#[allow(clippy::too_many_arguments)]
async fn docker_v2_dispatch(
    state: State<AppState>,
    method: Method,
    path: Path<String>,
    authority: Extension<NamespaceAuthority>,
    user: Option<Extension<AuthenticatedUser>>,
    uri: Uri,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Response {
    let exempt = matches!(method, Method::GET | Method::HEAD)
        && quarantine_exempt_entry(&state.0, path.0.trim_start_matches('/')).is_some();
    let route = docker_v2_route(state, method, path, authority, user, uri, headers, body);
    if exempt {
        QUARANTINE_EXEMPT.scope(true, route).await
    } else {
        route.await
    }
}

/// The `quarantine_exempt` entry a read of `rest` (`<name>/manifests/<ref>`,
/// `<name>/blobs/<digest>`, `<name>/tags/list`, `<name>/referrers/<digest>`) falls under, by the
/// upstream its name routes to; logged and counted when the quarantine is on.
fn quarantine_exempt_entry<'a>(
    state: &'a AppState,
    rest: &str,
) -> Option<&'a crate::config::QuarantineExempt> {
    if state.config.docker.quarantine_exempt.is_empty() {
        return None;
    }
    let raw = ["/manifests/", "/blobs/", "/referrers/"]
        .iter()
        .find_map(|sep| rest.rsplit_once(sep).map(|(name, _)| name))
        .or_else(|| rest.strip_suffix("/tags/list"))?;
    let c = canonicalize(raw, &state.config.docker);
    if !c.routed() {
        return None;
    }
    let entry = state
        .config
        .docker
        .quarantine_exempt_for(c.namespace.as_deref()?, &c.name)?;
    if !matches!(
        resolve_quarantine_policy(state).0,
        crate::digest_quarantine::QuarantineMode::Off
    ) {
        crate::metrics::DOCKER_QUARANTINE_EXEMPT_TOTAL
            .with_label_values(&[entry.repository.as_str()])
            .inc();
        tracing::info!(
            repository = %entry.repository,
            reason = %entry.reason,
            path = %rest,
            "Quarantine: repository exempt by policy"
        );
    }
    Some(entry)
}

/// Unified dispatcher for all Docker v2 image endpoints.
/// Parses the image name (arbitrary depth) and operation from the wildcard path,
/// then delegates to the appropriate handler with correct method routing.
// Each argument is an axum extractor of the request.
#[allow(clippy::too_many_arguments)]
async fn docker_v2_route(
    state: State<AppState>,
    method: Method,
    Path(wildcard): Path<String>,
    Extension(authority): Extension<NamespaceAuthority>,
    user: Option<Extension<AuthenticatedUser>>,
    uri: Uri,
    headers: axum::http::HeaderMap,
    body: Body,
) -> Response {
    // The principal every write is audited under (A052).
    let actor = crate::auth::audit_actor(&user);
    let rest = wildcard.trim_start_matches('/');
    if rest.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Writes (push/delete) are gated by OIDC namespace_scope on the image name,
    // which is the docker namespace coordinate (#583). Reads are never gated here.
    let is_write = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );

    // Parse endpoint pattern from right — handles names containing "blobs", "manifests", etc.
    // Order matters: check blob uploads before blobs (substring overlap).

    // 1. Blob uploads: {name}/blobs/uploads/ or {name}/blobs/uploads/{uuid}
    if let Some((name, after)) = rest.rsplit_once("/blobs/uploads/") {
        if name.is_empty() {
            return StatusCode::NOT_FOUND.into_response();
        }
        if validate_docker_name(name).is_err() {
            return (StatusCode::BAD_REQUEST, "Invalid image name").into_response();
        }
        if is_write {
            if let Some(refusal) = write_gate(&state.0, &authority, name) {
                return refusal;
            }
        }
        // Fast-reject oversized uploads before reading a byte: docker clients send
        // Content-Length on monolithic PUT/POST. The streaming paths also enforce
        // this incrementally, but this rejects the common case up front (#817).
        if is_write {
            if let Some(len) = content_length(&headers) {
                if len > effective_upload_cap(state.0.config.server.body_limit_mb) {
                    return (StatusCode::PAYLOAD_TOO_LARGE, "Upload exceeds size limit")
                        .into_response();
                }
            }
        }
        return if after.is_empty() {
            match method {
                Method::POST => {
                    let params = parse_query_string(uri.query());
                    if params.contains_key("digest") {
                        // OCI single-POST monolithic upload (#688): the blob is in
                        // the body and ?digest= is set, so complete it in one
                        // request instead of opening a session. Reuse the upload
                        // finalizer with a fresh upload id — no session exists, so
                        // it takes the monolithic branch.
                        let upload_id = uuid::Uuid::new_v4().to_string();
                        upload_blob(
                            state,
                            Path((name.to_string(), upload_id)),
                            axum::extract::Query(params),
                            &headers,
                            true,
                            body,
                            actor,
                        )
                        .await
                    } else if let (Some(digest), Some(from)) =
                        (params.get("mount"), params.get("from"))
                    {
                        mount_blob(state, &headers, name, from, digest, actor).await
                    } else {
                        start_upload(state, Path(name.to_string())).await
                    }
                }
                _ => method_not_allowed("POST"),
            }
        } else {
            match method {
                Method::GET => upload_status(state, name, after).await,
                Method::PATCH => {
                    patch_blob(
                        state,
                        Path((name.to_string(), after.to_string())),
                        &headers,
                        body,
                    )
                    .await
                }
                Method::PUT => {
                    let params = parse_query_string(uri.query());
                    upload_blob(
                        state,
                        Path((name.to_string(), after.to_string())),
                        axum::extract::Query(params),
                        &headers,
                        false,
                        body,
                        actor,
                    )
                    .await
                }
                Method::DELETE => {
                    cancel_upload(state, Path((name.to_string(), after.to_string()))).await
                }
                _ => method_not_allowed("GET, PATCH, PUT, DELETE"),
            }
        };
    }

    // 2. Blobs: {name}/blobs/{digest}
    if let Some((name, digest)) = rest.rsplit_once("/blobs/") {
        if name.is_empty() || digest.is_empty() {
            return StatusCode::NOT_FOUND.into_response();
        }
        if validate_docker_name(name).is_err() {
            return (StatusCode::BAD_REQUEST, "Invalid image name").into_response();
        }
        if is_write {
            if let Some(refusal) = write_gate(&state.0, &authority, name) {
                return refusal;
            }
        }
        return match method {
            Method::HEAD => {
                check_blob(
                    state,
                    &headers,
                    Path((name.to_string(), digest.to_string())),
                )
                .await
            }
            Method::GET => {
                download_blob(state, headers, Path((name.to_string(), digest.to_string()))).await
            }
            Method::DELETE => {
                delete_blob(state, Path((name.to_string(), digest.to_string())), actor).await
            }
            _ => method_not_allowed("GET, HEAD, DELETE"),
        };
    }

    // 3. Manifests: {name}/manifests/{reference}
    if let Some((name, reference)) = rest.rsplit_once("/manifests/") {
        if name.is_empty() || reference.is_empty() {
            return StatusCode::NOT_FOUND.into_response();
        }
        if validate_docker_name(name).is_err() {
            return (StatusCode::BAD_REQUEST, "Invalid image name").into_response();
        }
        if is_write {
            if let Some(refusal) = write_gate(&state.0, &authority, name) {
                return refusal;
            }
        }
        return match method {
            Method::GET | Method::HEAD => {
                let resp = get_manifest(
                    state.clone(),
                    headers,
                    Path((name.to_string(), reference.to_string())),
                    method == Method::HEAD,
                )
                .await;
                let resp = with_quarantine_verdict(&state, resp);
                if method == Method::HEAD {
                    let (parts, _) = resp.into_parts();
                    Response::from_parts(parts, axum::body::Body::empty())
                } else {
                    resp
                }
            }
            Method::PUT => match axum::body::to_bytes(body, MAX_MANIFEST_BYTES).await {
                Ok(b) => match manifest_media_type_mismatch(&headers, &b) {
                    Some(reason) => manifest_invalid_response(reason),
                    None => {
                        put_manifest(
                            state,
                            Path((name.to_string(), reference.to_string())),
                            b,
                            actor,
                        )
                        .await
                    }
                },
                Err(_) => (StatusCode::PAYLOAD_TOO_LARGE, "Manifest too large").into_response(),
            },
            Method::DELETE => {
                delete_manifest(
                    state,
                    Path((name.to_string(), reference.to_string())),
                    actor,
                )
                .await
            }
            _ => method_not_allowed("GET, HEAD, PUT, DELETE"),
        };
    }

    // 4. Tags list: {name}/tags/list
    if let Some(name) = rest.strip_suffix("/tags/list") {
        if name.is_empty() {
            return StatusCode::NOT_FOUND.into_response();
        }
        if validate_docker_name(name).is_err() {
            return (StatusCode::BAD_REQUEST, "Invalid image name").into_response();
        }
        return match method {
            Method::GET => {
                list_tags(
                    state,
                    &headers,
                    Path(name.to_string()),
                    parse_query_string(uri.query()),
                )
                .await
            }
            _ => method_not_allowed("GET"),
        };
    }

    StatusCode::NOT_FOUND.into_response()
}

/// The gate of a write (push, delete) on the repository it lands in — the canonical name the
/// handlers store under, not the name in the URL, which routing may rewrite (R4-R11):
/// - the OIDC `namespace_scope` is checked on the name as written, the canonical name and the
///   repository of the local name, so a scope that matches a prefix or registry host routing
///   strips does not reach the repository behind it (`harbor.corp/payments/api` is stored as
///   `payments/api`);
/// - a name under an upstream's storage namespace is refused: its keys are that upstream's
///   proxy cache (`docker/<namespace>/…`), which a push would overwrite;
/// - a name behind a registry host no upstream serves is refused: routing drops the host, so
///   `ghcr.io/team/app` would land in `team/app`, where a pull without the host finds it
///   (R4-R11);
/// - a name a prefix, `namespaces` or a served registry host routes is refused (403 DENIED)
///   unless `curation.internal_namespaces` lists it: it is the upstream's pull-through, so a
///   write would replace what every puller gets for the upstream's name (A011).
///
/// `None` lets the write through.
fn write_gate(
    state: &AppState,
    authority: &NamespaceAuthority,
    raw_name: &str,
) -> Option<Response> {
    let c = canonicalize(raw_name, &state.config.docker);
    // The scope must admit the name as written, its canonical name and the repository the
    // write lands in (`repository_of_local`): a name and its alias are one repository, so a
    // scope is not widened by spelling the name another way (GHSA-x5jx-6r5j-hjj9).
    let admits = |name: &str| {
        enforce_namespace_scope(authority, crate::registry_type::RegistryType::Docker, name).is_ok()
    };
    if !(admits(raw_name) && admits(&c.name) && admits(repository_of_local(&c.local))) {
        return Some(StatusCode::FORBIDDEN.into_response());
    }
    let refused = |message: &str| {
        tracing::warn!(name = %raw_name, canonical = %c.name, reason = message, "Docker write refused");
        (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "errors": [{
                    "code": "NAME_INVALID",
                    "message": message,
                    "detail": { "name": raw_name }
                }]
            })),
        )
            .into_response()
    };
    if let Route::UnknownHost(host) = &c.route {
        return Some(refused(&format!(
            "NORA serves no registry at {host}: push the name without the host"
        )));
    }
    let reserved = state.config.docker.upstreams.iter().any(|u| {
        c.name
            .strip_prefix(u.resolved_namespace().as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    });
    if reserved {
        return Some(refused("the name is under an upstream's cache namespace"));
    }
    // A name a prefix, `namespaces` or a served host routes is that upstream's pull-through:
    // only `curation.internal_namespaces` opts one into local writes (A011).
    let internal = || {
        crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Docker,
            &c.name,
        )
    };
    (c.routed() && !internal()).then(|| {
        let message =
            "the name is an upstream's pull-through; it changes only when the upstream changes it";
        tracing::warn!(name = %raw_name, canonical = %c.name, reason = message, "Docker write refused");
        (
            StatusCode::FORBIDDEN,
            Json(json!({
                "errors": [{
                    "code": "DENIED",
                    "message": message,
                    "detail": { "name": raw_name }
                }]
            })),
        )
            .into_response()
    })
}

fn parse_query_string(query: Option<&str>) -> HashMap<String, String> {
    use percent_encoding::percent_decode_str;
    query
        .unwrap_or_default()
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((
                percent_decode_str(k).decode_utf8_lossy().into_owned(),
                percent_decode_str(v).decode_utf8_lossy().into_owned(),
            ))
        })
        .collect()
}

async fn check() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            HeaderName::from_static("docker-distribution-api-version"),
            "registry/2.0",
        )],
        Json(json!({})),
    )
}

/// Strip hostname prefix from a Docker repository name (config-free heuristic).
///
/// Detects hostnames by checking for a dot in the first path segment
/// (e.g. `docker.io/library/nginx` → `library/nginx`).
///
/// **When to use:** Only in config-free contexts like storage key classification
/// (e.g., `docker_key_migration`). For request-time routing, use [`canonicalize()`]
/// which is config-aware and handles prefix-based upstream matching.
pub(crate) fn strip_docker_namespace(name: &str) -> &str {
    if let Some((first, rest)) = name.split_once('/') {
        if first.contains('.') && !rest.is_empty() {
            return rest;
        }
    }
    name
}

/// `GET /v2/_catalog[?n=<int>][&last=<name>]`: every repository, served from the shared
/// repository index (one background rebuild at a time), never from a listing per request.
/// Eventually consistent; 503 with `Retry-After` until the index is first built.
async fn catalog(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>,
) -> Response {
    let n = match page_size(&params) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let index = state.repo_index.get("docker", &state).await;
    if !state.repo_index.is_ready("docker") {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "30")],
        )
            .into_response();
    }
    // Canonicalize so images proxied through different upstreams are deduplicated.
    let mut repos: Vec<String> = index
        .iter()
        // A push under a registry host is listed as it was pushed (its `local` is under
        // `QUALIFIED_ROOT`), an upstream's copy under the name without its namespace.
        .map(|r| {
            repository_of_local(&canonicalize(&r.name, &state.config.docker).local).to_string()
        })
        .collect();
    repos.sort();
    repos.dedup();
    let link = page(&mut repos, n, params.get("last"), "/v2/_catalog?");
    with_link(Json(json!({ "repositories": repos })).into_response(), link)
}

/// The `n` of an OCI listing page, or the 400 `PAGINATION_NUMBER_INVALID` answer when it
/// is not a number.
fn page_size(params: &HashMap<String, String>) -> Result<Option<usize>, Box<Response>> {
    match params.get("n").map(|n| n.parse::<usize>()) {
        Some(Ok(n)) => Ok(Some(n)),
        Some(Err(_)) => Err(Box::new(
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"errors": [{
                    "code": "PAGINATION_NUMBER_INVALID",
                    "message": "invalid number of results requested",
                    "detail": { "n": params.get("n") }
                }]})),
            )
                .into_response(),
        )),
        None => Ok(None),
    }
}

/// Cut a sorted listing to the OCI page after `last`, at most `n` long, and return the
/// `Link` to the next page (`base` is the path with its `?`). `n=0` is an empty list, no Link.
fn page(
    items: &mut Vec<String>,
    n: Option<usize>,
    last: Option<&String>,
    base: &str,
) -> Option<String> {
    if let Some(last) = last {
        items.retain(|t| t.as_str() > last.as_str());
    }
    let n = n?;
    let mut link = None;
    if n > 0 && items.len() > n {
        let last = percent_encoding::utf8_percent_encode(
            &items[n - 1],
            percent_encoding::NON_ALPHANUMERIC,
        );
        link = Some(format!("<{base}n={n}&last={last}>; rel=\"next\""));
    }
    items.truncate(n);
    link
}

fn with_link(mut response: Response, link: Option<String>) -> Response {
    if let Some(link) = link.and_then(|l| axum::http::HeaderValue::from_str(&l).ok()) {
        response.headers_mut().insert(header::LINK, link);
    }
    response
}

async fn check_blob(
    State(state): State<AppState>,
    headers: &axum::http::HeaderMap,
    Path((name, digest)): Path<(String, String)>,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_digest(&digest) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    // The gates of the GET, so that HEAD never reports a blob the GET refuses.
    if let (_, Some(response)) = blob_curation_gate(&state, headers, &name, &digest) {
        return response;
    }

    let (key, legacy_key) = blob_keys(c.namespace.as_deref(), &name, &local, &digest);
    // Use stat() instead of get() to avoid loading multi-GB blobs into memory
    // just to return Content-Length on a HEAD request (#526).
    // Through `confirm_blob`: GC must not sweep a layer this answer lets the client skip.
    let found = crate::gc::confirm_blob(
        &state.config.gc,
        &state.storage,
        &state.publish_locks,
        &[&key, &legacy_key],
    )
    .await;
    match found {
        Some(meta) => {
            // Mirror download_blob / HEAD-manifest: a proxy-cached blob still within its
            // cooldown is reported as held (403), not available — so HEAD and GET agree.
            // A local/internal blob has no proxy record (`New`) and acks normally.
            if let Some(resp) = quarantine_cache_serve_gate(&state, &digest, None).await {
                return resp;
            }
            if let Some(response) = crate::curation::verify_integrity_by_hash(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Docker,
                &name,
                Some(&digest),
                &digest,
            ) {
                return response;
            }
            // The headers of the GET (OCI: HEAD SHOULD carry Docker-Content-Digest).
            (
                StatusCode::OK,
                [
                    (header::CONTENT_LENGTH, meta.size.to_string()),
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::ACCEPT_RANGES, "bytes".to_string()),
                    (HeaderName::from_static("docker-content-digest"), digest),
                ],
            )
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The curation gate of a blob read (GET and HEAD): whether the name is in an internal
/// namespace — operator-owned, never checked and never proxied (#733) — and the refusal, if
/// curation refuses the download.
fn blob_curation_gate(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    name: &str,
    digest: &str,
) -> (bool, Option<Response>) {
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Docker,
        name,
    );
    if internal {
        return (true, None);
    }
    let refusal = crate::curation::check_download(
        &state.curation().curation_engine,
        state.bypass_token().as_deref(),
        headers,
        crate::curation::RegistryType::Docker,
        name,
        crate::curation::RequestVersion::Known(digest.to_string()),
        None,
    );
    (false, refusal)
}

/// Serve a blob already in storage (`key`, or the pre-namespace `legacy_key`): curation
/// integrity, the quarantine cooldown, `Range` (206/416), else the whole blob through the
/// streaming digest check. `None` when storage has neither key.
async fn serve_local_blob(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    name: &str,
    digest: &str,
    key: &str,
    legacy_key: &str,
) -> Option<Response> {
    // A Range request is answered by a ranged read: the object is described by a stat, not by
    // opening a read of the whole blob that is then dropped unread (a second GET and a
    // connection lost to the pool on S3). The full read is opened only for the 200.
    let ranged = headers.contains_key(header::RANGE);
    let (size, reader) = if ranged {
        let meta = storage_stat_with_fallback(&state.storage, key, legacy_key).await?;
        (meta.size, None)
    } else {
        let (size, reader) = storage_get_reader_with_fallback(&state.storage, key, legacy_key)
            .await
            .ok()?;
        (size, Some(reader))
    };
    // Curation integrity check using digest from URL (no full-data rehash).
    // Docker blobs are content-addressed: the URL digest IS the integrity.
    if let Some(response) = crate::curation::verify_integrity_by_hash(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Docker,
        name,
        Some(digest),
        digest,
    ) {
        return Some(response);
    }

    // Quarantine: a proxy-cached blob still within its cooldown window is held.
    // A blob with no proxy record (a local push, or an entry pruned past 90d)
    // reads as `New` and is served; only `Pending` blocks (enforce). Covers both
    // the 206 range serve and the 200 full serve below.
    if let Some(resp) = quarantine_cache_serve_gate(state, digest, None).await {
        return Some(resp);
    }

    // Range request: 206 Partial Content, or 416 when the client asks past the end
    // (#657). A ranged response is partial, so the streaming SHA-256 verify (full-GET
    // only) does not apply — a ranged serve relies on the content-addressed storage
    // key plus the client's own content-digest check, as Docker/Harbor do. An
    // absent/malformed range falls through to the full 200 below.
    if let Some(response) = crate::registry::range::range_response(
        &state.storage,
        &[key, legacy_key],
        headers,
        size,
        "application/octet-stream",
        &[
            (
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable".to_string(),
            ),
            (
                HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
    )
    .await
    {
        if response.status() == StatusCode::PARTIAL_CONTENT {
            state.metrics.record_download("docker");
            state.metrics.record_cache_hit("docker");
        }
        return Some(response);
    }

    // No usable range after all (malformed, or the ranged read failed): the whole blob.
    let (size, reader) = match reader {
        Some(reader) => (size, reader),
        None => storage_get_reader_with_fallback(&state.storage, key, legacy_key)
            .await
            .ok()?,
    };
    state.metrics.record_download("docker");
    state.metrics.record_cache_hit("docker");
    state.activity.push(ActivityEntry::new(
        ActionType::Pull,
        format!("{}@{}", name, &digest[..19.min(digest.len())]),
        crate::registry_type::RegistryType::Docker,
        "LOCAL",
    ));
    let stream = blob_verifying_stream(reader, digest, format!("docker/{name}/blobs/{digest}"));
    Some(
        Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, size)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
            .header("docker-content-digest", digest)
            .body(nora_registry::verified::stream_body(stream))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    )
}

async fn download_blob(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((name, digest)): Path<(String, String)>,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let upstreams_to_try = c.upstreams_to_try(&state.config.docker.upstreams);
    let ns = c.namespace;
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_digest(&digest) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    // Curation check — defense in depth: check blobs too. #733 serve-local: an internal-namespace
    // image is operator-owned — skip curation and serve any local blob below; block the upstream
    // branch separately (never proxy an internal name).
    let (internal, refusal) = blob_curation_gate(&state, &headers, &name, &digest);
    if let Some(response) = refusal {
        return response;
    }

    let (key, legacy_key) = blob_keys(ns.as_deref(), &name, &local, &digest);

    // Try local storage first — streaming read, never loads full blob into RAM (#580)
    if let Some(response) =
        serve_local_blob(&state, &headers, &name, &digest, &key, &legacy_key).await
    {
        return response;
    }

    // #733/#821: an internal-namespace image's blob with no local copy is never proxied
    // upstream (dependency-confusion defense — this early return precedes the proxy loop).
    // A hosted image's absent blob is a not-found, not an authz denial: return 404
    // BLOB_UNKNOWN so GET agrees with the HEAD probe (check_blob, which already 404s)
    // instead of the fatal-to-clients 403.
    if internal {
        crate::metrics::record_namespace_isolation_refused("docker");
        return blob_unknown_response(&digest);
    }

    let temp_dir = proxy_temp_dir(&state.config.storage.path);

    // Try upstream proxies (prefix-matched → single upstream, otherwise → fallback chain)
    // Includes library/ fallback for single-segment names (Docker Hub official images).
    let names_to_try: Vec<String> = if name.contains('/') {
        vec![name.clone()]
    } else {
        vec![name.clone(), format!("library/{}", name)]
    };

    // One record per upstream, across both names it may be asked under.
    let mut misses: Vec<UpstreamMiss> = upstreams_to_try
        .iter()
        .map(|_| UpstreamMiss::default())
        .collect();
    for try_name in &names_to_try {
        for (upstream, miss) in upstreams_to_try.iter().zip(misses.iter_mut()) {
            // Content-addressed: the URL digest is the hash the spool verifies before
            // storing, so the curation integrity check runs on it before upstream is
            // opened — a rejection must not strand a circuit-breaker probe.
            if let Some(response) = crate::curation::verify_integrity_by_hash(
                &state.curation().curation_engine,
                crate::curation::RegistryType::Docker,
                try_name,
                Some(&digest),
                &digest,
            ) {
                return response;
            }
            // One upstream fetch per blob, shared by every request that asks while it fills
            // (#1003). The key is the storage key plus the name and upstream this request
            // resolved to, so a request only ever joins a fill it could have started itself;
            // it joins here, after every check above ran on its own request.
            let flight_key = format!("{key}\n{try_name}\n{}", upstream.url);
            for _attempt in 0..2 {
                let mut failure = None;
                let flight = state
                    .blob_flights
                    .leased(
                        &flight_key,
                        "docker",
                        crate::proxy_coalesce::follower_budget(state.config.docker.proxy_timeout),
                        || {
                            start_fill(
                                &state,
                                &upstream.url,
                                expose_opt(&upstream.auth),
                                try_name,
                                &digest,
                                &temp_dir,
                                &mut failure,
                            )
                        },
                    )
                    .await;
                let target = BlobTarget {
                    name: &name,
                    upstream_name: try_name,
                    digest: &digest,
                    key: &key,
                    legacy_key: &legacy_key,
                    upstream_url: &upstream.url,
                };
                match flight {
                    Some(Flight::Leader { value, own, lease }) => {
                        return lead_fill(&state, value, own, Some(lease), &target, &headers).await;
                    }
                    Some(Flight::Alone { value, own }) => {
                        return lead_fill(&state, value, own, None, &target, &headers).await;
                    }
                    Some(Flight::Follower(share)) => {
                        if let Some(response) = follow_fill(&state, share, &target, &headers).await
                        {
                            return response;
                        }
                        // The fill failed and its slot is released: take another turn.
                        miss.record(&ProxyError::Network("shared fill failed".into()));
                    }
                    None => match failure {
                        Some(FillStartError::Spool) => {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response()
                        }
                        Some(FillStartError::Budget(e)) => return e.response("docker"),
                        // An open breaker (#1198) or a rate limit (#1191) skips this
                        // upstream for the next, as a failure does.
                        Some(FillStartError::Upstream(e)) => {
                            tracing::debug!(error = ?e, upstream = %upstream.url, name = %try_name, "Docker blob proxy fetch failed, trying next");
                            miss.record(&e);
                            break;
                        }
                        None => break,
                    },
                }
            }
        }
    }

    let mut miss = UpstreamMiss::default();
    for asked in &misses {
        miss.record_upstream(asked);
    }
    docker_miss_response(
        &miss,
        Missed::Blob {
            name: &name,
            digest: &digest,
        },
    )
}

/// 201 for a blob that is now present in `name`, in the shape `upload_blob`
/// returns.
fn blob_created(name: &str, digest: &str) -> Response {
    (
        StatusCode::CREATED,
        [
            (header::LOCATION, format!("/v2/{}/blobs/{}", name, digest)),
            (
                HeaderName::from_static("docker-content-digest"),
                digest.to_string(),
            ),
        ],
    )
        .into_response()
}

/// Cross-repo blob mount: `POST /v2/{name}/blobs/uploads/?mount=<digest>&from=<repo>`
/// links a blob that `from` already holds into `name` with no re-upload.
///
/// Every reason a mount cannot happen — unknown digest, unusable source repo,
/// storage failure, a digest still held by quarantine — degrades to a normal
/// upload session (202) instead of an error, as the OCI distribution spec
/// requires: the client then pushes the blob itself.
async fn mount_blob(
    state: State<AppState>,
    headers: &axum::http::HeaderMap,
    raw_name: &str,
    from: &str,
    digest: &str,
    actor: &str,
) -> Response {
    let c = canonicalize(raw_name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    let Some(hex) = digest.strip_prefix("sha256:") else {
        return start_upload(state, Path(raw_name.to_string())).await;
    };
    if validate_digest(digest).is_err() {
        return start_upload(state, Path(raw_name.to_string())).await;
    }

    // Reads are never namespace-gated (see docker_v2_dispatch); the write scope
    // on `name` was already enforced there.
    let c_from = canonicalize(from, &state.config.docker);
    if c_from.denied || validate_docker_name(&c_from.name).is_err() {
        return start_upload(state, Path(raw_name.to_string())).await;
    }
    // The source is read as a GET of it would be: a blob curation refuses to serve from
    // `from` is not copied out of it (A056).
    if let (_, Some(_)) = blob_curation_gate(&state, headers, &c_from.name, digest) {
        return start_upload(state, Path(raw_name.to_string())).await;
    }

    // Must match the key upload finalization writes.
    let dst_key = blob_key(None, &local, digest);
    let repository = repository_of_local(&local);
    let held = crate::gc::confirm_blob(
        &state.config.gc,
        &state.storage,
        &state.publish_locks,
        &[&dst_key],
    )
    .await;
    if held.is_some() {
        return blob_created(repository, digest);
    }

    // A digest still inside its proxy cooldown must not be laundered into a
    // local repository by a mount.
    if quarantine_cache_serve_gate(&state, digest, None)
        .await
        .is_some()
    {
        return start_upload(state, Path(raw_name.to_string())).await;
    }

    let (ns_key, legacy_key) = blob_keys(
        c_from.namespace.as_deref(),
        &c_from.name,
        &c_from.local,
        digest,
    );
    let src_key = if state.storage.stat(&ns_key).await.is_some() {
        ns_key
    } else if ns_key != legacy_key && state.storage.stat(&legacy_key).await.is_some() {
        legacy_key
    } else {
        return start_upload(state, Path(raw_name.to_string())).await;
    };

    if let Err(e) = state.storage.copy(&src_key, &dst_key, Some(hex)).await {
        tracing::warn!(error = %e, src = %src_key, dst = %dst_key, "Blob mount failed, falling back to upload");
        return start_upload(state, Path(raw_name.to_string())).await;
    }

    state.audit.log(AuditEntry::new(
        "mount",
        actor,
        &format!("{}@{}", repository, digest),
        "docker",
        "blob",
    ));
    state.activity.push(ActivityEntry::new(
        ActionType::Push,
        format!("{}@{}", repository, &digest[..19.min(digest.len())]),
        crate::registry_type::RegistryType::Docker,
        "LOCAL",
    ));
    state.repo_index.invalidate("docker");
    blob_created(repository, digest)
}

async fn start_upload(State(state): State<AppState>, Path(name): Path<String>) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    let uuid = uuid::Uuid::new_v4().to_string();

    // Create temp file for blob data on disk BEFORE inserting into session map.
    // This ensures patch_blob can use .append(true) without .create(true),
    // preventing orphan re-creation if cleanup_expired_sessions deletes the file (#530).
    let temp_dir = upload_temp_dir(&state.config.storage.path);
    let temp_path = temp_dir.join(&uuid);
    if let Err(e) = tokio::fs::File::create(&temp_path).await {
        tracing::error!(path = %temp_path.display(), error = %e, "Failed to create upload temp file");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Single write lock: check limit + insert atomically (no TOCTOU). The guard's
    // scope must end before the reject path awaits, so the temp to reclaim is
    // handed back out of the block rather than removed inside it.
    let rejected_temp = {
        let mut sessions = state.upload_sessions.write();
        let max_sessions = max_upload_sessions();
        if sessions.len() >= max_sessions {
            tracing::warn!(
                max = max_sessions,
                current = sessions.len(),
                "Upload session limit reached — rejecting new upload"
            );
            Some(temp_path)
        } else {
            sessions.insert(
                uuid.clone(),
                UploadSession {
                    temp_path,
                    size: 0,
                    name: local.clone(),
                    created_at: std::time::Instant::now(),
                },
            );
            None
        }
    };
    if let Some(p) = rejected_temp {
        let _ = tokio::fs::remove_file(&p).await;
        return too_many_uploads();
    }

    let location = format!("/v2/{}/blobs/uploads/{}", repository_of_local(&local), uuid);
    (
        StatusCode::ACCEPTED,
        [
            (header::LOCATION, location),
            (HeaderName::from_static("docker-upload-uuid"), uuid),
        ],
    )
        .into_response()
}

/// The first byte a chunk's `Content-Range: <start>-<end>` names (OCI: `^[0-9]+-[0-9]+$`).
/// `None` without the header or with one in another form: such a chunk is appended where the
/// upload stands, as a chunk without the header is (the docker client sends none).
fn chunk_start(headers: &axum::http::HeaderMap) -> Option<u64> {
    let value = headers.get(header::CONTENT_RANGE)?.to_str().ok()?;
    let (start, end) = value.trim().split_once('-')?;
    end.parse::<u64>().ok()?;
    start.parse().ok()
}

/// `Range` of an upload holding `size` bytes: `0-<last byte>`, and `0-0` for an empty one.
fn upload_range(size: u64) -> String {
    format!("0-{}", size.saturating_sub(1))
}

/// 416 for a chunk that does not start where the upload stands (OCI: out of order), with the
/// `Range` the upload holds so the client resumes from it — a retried chunk is not appended a
/// second time.
fn chunk_out_of_order(name: &str, uuid: &str, size: u64) -> Response {
    (
        StatusCode::RANGE_NOT_SATISFIABLE,
        upload_headers(name, uuid, size),
    )
        .into_response()
}

fn upload_headers(name: &str, uuid: &str, size: u64) -> [(HeaderName, String); 3] {
    [
        (
            header::LOCATION,
            format!("/v2/{}/blobs/uploads/{}", name, uuid),
        ),
        (header::RANGE, upload_range(size)),
        (
            HeaderName::from_static("docker-upload-uuid"),
            uuid.to_string(),
        ),
    ]
}

/// 404 `BLOB_UPLOAD_UNKNOWN` per the OCI Distribution Spec: no such upload, or it expired.
fn blob_upload_unknown_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "errors": [{
                "code": "BLOB_UPLOAD_UNKNOWN",
                "message": "blob upload unknown to registry",
            }]
        })),
    )
        .into_response()
}

/// PATCH handler for chunked blob uploads
/// Docker client sends data chunks via PATCH, then finalizes with PUT
async fn patch_blob(
    State(state): State<AppState>,
    Path((name, uuid)): Path<(String, String)>,
    headers: &axum::http::HeaderMap,
    body: Body,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_upload_uuid(&uuid) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    // Bound concurrent streaming uploads (covers monolithic POSTs, which bypass
    // the session map) so streaming to disk cannot fan out unboundedly (#817).
    let _inflight = match InFlightGuard::try_acquire() {
        Some(g) => g,
        None => return too_many_uploads(),
    };

    // Phase 1: Validate session under lock, extract temp_path + current size (no I/O)
    let (temp_path, current_size) = {
        let mut sessions = state.upload_sessions.write();
        let session = match sessions.get_mut(&uuid) {
            Some(s) => s,
            None => {
                return (StatusCode::NOT_FOUND, "Upload session not found or expired")
                    .into_response();
            }
        };

        // Verify session belongs to this repository
        if session.name != local {
            tracing::warn!(
                session_name = %session.name,
                request_name = %local,
                "SECURITY: upload session name mismatch — possible session fixation"
            );
            return (
                StatusCode::BAD_REQUEST,
                "Session does not belong to this repository",
            )
                .into_response();
        }

        // Check session TTL
        if session.created_at.elapsed() >= SESSION_TTL {
            let _ = std::fs::remove_file(&session.temp_path);
            sessions.remove(&uuid);
            return (StatusCode::NOT_FOUND, "Upload session expired").into_response();
        }

        // A chunk that names its range starts where the upload stands, or is refused.
        if chunk_start(headers).is_some_and(|start| start != session.size) {
            return chunk_out_of_order(&name, &uuid, session.size);
        }

        (session.temp_path.clone(), session.size)
    }; // lock released before file I/O

    // Remaining byte budget for this session. The body length is unknown until
    // streamed, so the cap is enforced incrementally inside the stream loop —
    // DefaultBodyLimit does NOT bound a streaming Body extractor (#817).
    //
    // ACCEPTED LIMITATION: the per-session cap is best-effort under CONCURRENT
    // PATCHes to the SAME upload uuid — each reads `session.size` before the
    // other's Phase-3 update, so a single temp can exceed one session cap. No new
    // exhaustion vector: total upload disk stays <= IN_FLIGHT_UPLOADS * cap
    // regardless, and blob integrity is still enforced by the finalize digest
    // check. OCI clients PATCH sequentially (await each 202 Range), so this only
    // bites a misbehaving client. Upgrade path: per-uuid serialization.
    let budget =
        effective_upload_cap(state.config.server.body_limit_mb).saturating_sub(current_size);

    // Phase 2: stream the chunk to the temp file outside the lock, bounded by
    // `budget`. No .create(true) — the temp file was created by start_upload; if
    // cleanup deleted it, open() returns NotFound and we 404 rather than
    // re-creating an orphan (#530).
    let mut file = match tokio::fs::OpenOptions::new()
        .append(true)
        .open(&temp_path)
        .await
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(uuid = %uuid, "Upload temp file deleted by cleanup during PATCH — session race");
            state.upload_sessions.write().remove(&uuid);
            return (StatusCode::NOT_FOUND, "Upload session expired").into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "Failed to open upload temp file");
            state.upload_sessions.write().remove(&uuid);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // CANCEL-SAFETY: if this future is dropped mid-stream, `guard` drops and
    // removes the partially appended temp; on success we disarm to keep it for
    // the next PATCH/PUT.
    let mut guard = TempFileGuard::new(temp_path.clone());
    let written = match stream_body_to_file(body, &mut file, budget).await {
        StreamOutcome::Ok(n) => {
            guard.disarm();
            n
        }
        StreamOutcome::TooLarge => {
            state.upload_sessions.write().remove(&uuid);
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "Upload session exceeds size limit",
            )
                .into_response();
        }
        StreamOutcome::ClientGone => {
            state.upload_sessions.write().remove(&uuid);
            return StatusCode::BAD_REQUEST.into_response();
        }
        StreamOutcome::Io(e) => {
            tracing::error!(error = %e, "Failed to write to upload temp file");
            state.upload_sessions.write().remove(&uuid);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    let new_size = current_size + written;

    // Phase 3: Update session size (brief lock, no I/O).
    // If session is gone (cleanup raced, or upload_blob consumed it), log and return 404.
    // Do NOT delete the temp file here — upload_blob may be using it (#530).
    {
        let mut sessions = state.upload_sessions.write();
        match sessions.get_mut(&uuid) {
            Some(session) => session.size = new_size,
            None => {
                tracing::warn!(uuid = %uuid, "Upload session disappeared between Phase 1 and Phase 3");
                return (StatusCode::NOT_FOUND, "Upload session not found or expired")
                    .into_response();
            }
        }
    }

    let total_size = new_size;

    let location = format!("/v2/{}/blobs/uploads/{}", repository_of_local(&local), uuid);
    // Range header indicates bytes 0 to (total_size - 1) have been received
    let range = if total_size > 0 {
        format!("0-{}", total_size - 1)
    } else {
        "0-0".to_string()
    };

    (
        StatusCode::ACCEPTED,
        [
            (header::LOCATION, location),
            (header::RANGE, range),
            (HeaderName::from_static("docker-upload-uuid"), uuid),
        ],
    )
        .into_response()
}

/// GET handler: how far an upload session got (OCI end-13, #1347). An active session answers
/// 204 with its `Location` and the `Range` received so far, as a PATCH does; an unknown,
/// expired or finished session, or one asked for under another repository, answers 404
/// `BLOB_UPLOAD_UNKNOWN`, so an existing uuid is not told apart from a missing one. Neither
/// answer may be cached: the next PATCH changes it. Reading does not extend the session. A
/// session whose temp file is gone (a PATCH cancelled while it streamed, #1351) cannot go on
/// and answers 404 too.
async fn upload_status(State(state): State<AppState>, name: &str, uuid: &str) -> Response {
    let no_store = (header::CACHE_CONTROL, "no-store");
    let unknown = || {
        (
            StatusCode::NOT_FOUND,
            [no_store],
            Json(json!({
                "errors": [{
                    "code": "BLOB_UPLOAD_UNKNOWN",
                    "message": "blob upload unknown to registry",
                    "detail": { "uuid": uuid }
                }]
            })),
        )
            .into_response()
    };
    let c = canonicalize(name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    if let Err(e) = validate_docker_name(&c.name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_upload_uuid(uuid) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }
    let (size, temp_path) = {
        let sessions = state.upload_sessions.read();
        match sessions.get(uuid) {
            Some(s) if s.name == c.local && s.created_at.elapsed() < SESSION_TTL => {
                (s.size, s.temp_path.clone())
            }
            _ => return unknown(),
        }
    }; // lock released before file I/O
    if tokio::fs::metadata(&temp_path).await.is_err() {
        return unknown();
    }
    let location = format!(
        "/v2/{}/blobs/uploads/{}",
        repository_of_local(&c.local),
        uuid
    );
    // As a PATCH answers: bytes 0 to size-1 received, "0-0" for an empty session (as Distribution).
    let range = format!("0-{}", size.saturating_sub(1));
    (
        StatusCode::NO_CONTENT,
        [
            (header::LOCATION, location),
            (header::RANGE, range),
            (
                HeaderName::from_static("docker-upload-uuid"),
                uuid.to_string(),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
    )
        .into_response()
}

/// DELETE handler: cancel an in-progress upload (OCI end-blob-upload cancel).
///
/// Without it the session is only reclaimed by `SESSION_TTL`, so a client that
/// correctly cancels still holds a `max_upload_sessions` slot for 30 minutes.
/// Concurrent CI pushes then saturate the ceiling and 429 each other while the
/// map is mostly dead entries.
async fn cancel_upload(
    State(state): State<AppState>,
    Path((name, uuid)): Path<(String, String)>,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_upload_uuid(&uuid) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    // `map` yields an owned bool so no borrow of `sessions` outlives the match.
    let temp_path = {
        let mut sessions = state.upload_sessions.write();
        match sessions.get(&uuid).map(|s| s.name == local) {
            None => None,
            Some(false) => {
                tracing::warn!(
                    request_name = %local,
                    uuid = %uuid,
                    "SECURITY: upload cancel name mismatch — possible session fixation"
                );
                return (
                    StatusCode::BAD_REQUEST,
                    "Session does not belong to this repository",
                )
                    .into_response();
            }
            Some(true) => sessions.remove(&uuid).map(|s| s.temp_path),
        }
    }; // lock released before file I/O

    match temp_path {
        Some(p) => {
            let _ = tokio::fs::remove_file(&p).await;
            StatusCode::NO_CONTENT.into_response()
        }
        None => (StatusCode::NOT_FOUND, "Upload session not found or expired").into_response(),
    }
}

/// PUT handler for completing blob uploads
/// Handles both monolithic uploads (body contains all data) and
/// chunked upload finalization (body may be empty, data in session)
async fn upload_blob(
    State(state): State<AppState>,
    Path((name, uuid)): Path<(String, String)>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    headers: &axum::http::HeaderMap,
    // The single-POST form (`POST …/uploads/?digest=`): the whole blob is the body and no
    // session was opened. A PUT always closes a session.
    monolithic: bool,
    body: Body,
    actor: &str,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_upload_uuid(&uuid) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    // Bound concurrent streaming uploads. Monolithic POSTs bypass the session
    // map, so `max_upload_sessions` alone does not cap their concurrency (#817).
    let _inflight = match InFlightGuard::try_acquire() {
        Some(g) => g,
        None => return too_many_uploads(),
    };

    let digest = match params.get("digest") {
        Some(d) => d,
        None => return (StatusCode::BAD_REQUEST, "Missing digest parameter").into_response(),
    };

    if let Err(e) = validate_digest(digest) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    // Only sha256 digests are supported for verification. Checked before the session is
    // taken: a refused request leaves the upload as it was.
    if !digest.starts_with("sha256:") {
        return (
            StatusCode::BAD_REQUEST,
            "Only sha256 digests are supported for blob uploads",
        )
            .into_response();
    }

    // Take the session out only for its own repository, under the one lock, as a cancel does: a
    // completion under another repository leaves the session and its temp file as they were
    // (GHSA-x5jx-6r5j-hjj9). `map` yields owned values so no borrow of `sessions` outlives the match.
    let session_opt = {
        let mut sessions = state.upload_sessions.write();
        match sessions.get(&uuid).map(|s| (s.name == local, s.size)) {
            None => None,
            Some((false, _)) => {
                tracing::warn!(
                    request_name = %local,
                    uuid = %uuid,
                    "SECURITY: upload completion name mismatch — possible session fixation"
                );
                return (
                    StatusCode::BAD_REQUEST,
                    "Session does not belong to this repository",
                )
                    .into_response();
            }
            // A final chunk that names its range starts where the upload stands, or is refused
            // with the upload kept (OCI: 416).
            Some((true, size)) if chunk_start(headers).is_some_and(|start| start != size) => {
                return chunk_out_of_order(&name, &uuid, size);
            }
            Some((true, _)) => sessions.remove(&uuid),
        }
    }; // lock released before file I/O

    // A PUT closes an upload: without one (never opened, expired, or lost in a restart) the
    // body is not the blob, and hashing it alone would report corruption (DIGEST_INVALID)
    // where the client has to start the upload again.
    if session_opt.is_none() && !monolithic {
        return blob_upload_unknown_response();
    }

    let cap = effective_upload_cap(state.config.server.body_limit_mb);

    // Resolve the temp file and stream the request body into it, bounded by the
    // per-request cap (DefaultBodyLimit does not bound a streaming Body — #817).
    // `guard` reclaims a partial temp on ANY early return below (cap exceeded,
    // client disconnect, digest mismatch, storage failure, cancellation) — #580.
    let (temp_path, mut guard) = if let Some(session) = session_opt {
        // The session is this repository's (checked as it was taken out above).
        // create(true) covers the "no PATCH was sent, data all in the PUT body"
        // case; the session was already removed from the map, so we own this
        // temp exclusively.
        let mut file = match tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&session.temp_path)
            .await
        {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(error = %e, "Failed to open temp file for PUT body");
                let _ = tokio::fs::remove_file(&session.temp_path).await;
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        let guard = TempFileGuard::new(session.temp_path.clone());
        let budget = cap.saturating_sub(session.size);
        // CANCEL-SAFETY: partial temp reclaimed by `guard` if this future drops.
        match stream_body_to_file(body, &mut file, budget).await {
            StreamOutcome::Ok(_) => {}
            StreamOutcome::TooLarge => {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Upload session exceeds size limit",
                )
                    .into_response()
            }
            StreamOutcome::ClientGone => return StatusCode::BAD_REQUEST.into_response(),
            StreamOutcome::Io(e) => {
                tracing::error!(error = %e, "Failed to append PUT body to temp file");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
        (session.temp_path, guard)
    } else {
        // Monolithic upload (no session): create a fresh temp and stream into it.
        let temp_dir = upload_temp_dir(&state.config.storage.path);
        let temp_path = temp_dir.join(format!("mono-{}", uuid));
        let mut file = match tokio::fs::File::create(&temp_path).await {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(error = %e, "Failed to create monolithic upload temp file");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        let guard = TempFileGuard::new(temp_path.clone());
        // CANCEL-SAFETY: partial temp reclaimed by `guard` if this future drops.
        match stream_body_to_file(body, &mut file, cap).await {
            StreamOutcome::Ok(_) => {}
            StreamOutcome::TooLarge => {
                return (StatusCode::PAYLOAD_TOO_LARGE, "Upload exceeds size limit").into_response()
            }
            StreamOutcome::ClientGone => return StatusCode::BAD_REQUEST.into_response(),
            StreamOutcome::Io(e) => {
                tracing::error!(error = %e, "Failed to write monolithic upload temp file");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
        (temp_path, guard)
    };

    // Verify digest by streaming SHA-256 — O(chunk_size) memory, not O(blob_size)
    {
        let computed = match sha256_of_file(&temp_path).await {
            Ok(h) => format!("sha256:{h}"),
            Err(e) => {
                tracing::error!(error = %e, "Failed to hash temp file for digest verification");
                let _ = tokio::fs::remove_file(&temp_path).await;
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
        if computed != *digest {
            tracing::warn!(
                expected = %digest,
                computed = %computed,
                name = %name,
                "SECURITY: blob digest mismatch — rejecting upload"
            );
            let _ = tokio::fs::remove_file(&temp_path).await;
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "errors": [{
                        "code": "DIGEST_INVALID",
                        "message": "provided digest did not match uploaded content",
                        "detail": { "expected": digest, "computed": computed }
                    }]
                })),
            )
                .into_response();
        }
    }

    // Move temp file into storage — no RAM copy of the blob. The digest was just checked
    // against the bytes (`sha256:` and their hex), so it pins them (#1154).
    let key = blob_key(None, &local, digest);
    let repository = repository_of_local(&local);
    match state
        .storage
        .put_from_path(&key, &temp_path, digest.strip_prefix("sha256:"))
        .await
    {
        Ok(()) => {
            guard.disarm(); // temp moved into storage — nothing left to clean up
            state.metrics.record_upload("docker");
            state.audit.log(AuditEntry::new(
                "push",
                actor,
                &format!("{}@{}", repository, digest),
                "docker",
                "blob",
            ));
            state.activity.push(ActivityEntry::new(
                ActionType::Push,
                format!("{}@{}", repository, &digest[..19.min(digest.len())]),
                crate::registry_type::RegistryType::Docker,
                "LOCAL",
            ));
            state.repo_index.invalidate("docker");
            blob_created(repository, digest)
        }
        Err(e) => {
            tracing::error!(error = %e, key = %key, name = %name, "Failed to store blob");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Try to fetch a manifest from upstream(s) and cache it locally.
///
/// Iterates over `upstreams`, fetching `upstream_name` (which may differ from
/// the user-facing `name` — e.g. `library/nginx` vs `nginx`). On success:
/// records metrics/activity, runs quarantine, spawns a cache task that writes
/// the manifest by tag, by digest, plus metadata sidecars.
///
/// Returns `Some(Response)` on first successful upstream (or quarantine block),
/// `None` if all upstreams failed.
/// `cached` is the copy held for the reference and the namespace it is served from: a tag
/// that moved to a held digest falls back to it ([`admitted_copy`]).
#[allow(clippy::too_many_arguments)]
async fn try_fetch_and_cache(
    state: &AppState,
    upstreams: &[&crate::config::DockerUpstream],
    misses: &mut [UpstreamMiss],
    upstream_name: &str,
    name: &str,
    reference: &str,
    cache_ns: Option<&str>,
    cached: Option<(&Bytes, Option<&str>)>,
) -> Option<Response> {
    // Every copy this fetch writes — the tag, the digest copy and both metadata files — goes
    // under the namespace the request resolved to, where the reads look for them. On the
    // fallback chain that is its first upstream's, whichever upstream answered.
    let cache_key = manifest_key(cache_ns, name, reference);
    for (upstream, miss) in upstreams.iter().zip(misses.iter_mut()) {
        tracing::debug!(upstream_url = %upstream.url, upstream_name = %upstream_name, "Trying upstream");
        match fetch_manifest_from_upstream(
            &state.http_client,
            &upstream.url,
            upstream_name,
            reference,
            &state.docker_auth,
            state.config.docker.proxy_timeout,
            expose_opt(&upstream.auth),
            &state.circuit_breaker,
        )
        .await
        {
            Ok((data, content_type)) => {
                // A digest reference is content-addressed: an answer that hashes to another digest
                // is not this manifest. It counts as a failed upstream, and is neither served nor
                // cached under the requested digest.
                if !content_has_digest(reference, &data) {
                    tracing::warn!(upstream = %upstream.url, name = %upstream_name, reference = %reference, "Docker manifest from the upstream does not have the requested digest; trying next");
                    miss.record(&ProxyError::Upstream(502));
                    continue;
                }
                // The allowlist's pinned integrity holds on the first download too, before anything
                // is cached: serve_cached_manifest checks the same rule.
                if let Some(response) = crate::curation::verify_integrity(
                    &state.curation().curation_engine,
                    crate::curation::RegistryType::Docker,
                    name,
                    Some(reference),
                    &data,
                ) {
                    return Some(response);
                }
                // A 200 that is not a manifest (a captive portal, an error page) is a failed
                // upstream too: neither served nor cached under the tag.
                if let Some(reason) = upstream_manifest_invalid(&data) {
                    tracing::warn!(upstream = %upstream.url, name = %upstream_name, reference = %reference, reason, "Docker upstream answered 200 with a body that is not a manifest; trying next");
                    miss.record(&ProxyError::Upstream(502));
                    continue;
                }
                state.metrics.record_download("docker");
                state.metrics.record_cache_miss("docker");
                state.activity.push(ActivityEntry::new(
                    ActionType::ProxyFetch,
                    format!("{}:{}", name, reference),
                    crate::registry_type::RegistryType::Docker,
                    "PROXY",
                ));

                // Calculate digest for Docker-Content-Digest header
                use sha2::Digest;
                let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&data)));

                // Quarantine: record digest, check status
                let (q_mode, q_secs) = resolve_quarantine(state);
                let mut keep_tag_copy = false;
                if !matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
                    if !quarantine_ledger_ready(state, &digest).await {
                        return Some(quarantine_ledger_loading(&digest));
                    }
                    let seen = state.digest_store.check("docker", &digest, q_secs);
                    let first_sight =
                        matches!(seen, crate::digest_quarantine::QuarantineStatus::New);
                    let still_held = matches!(
                        seen,
                        crate::digest_quarantine::QuarantineStatus::Pending { .. }
                    );
                    // First sight under `trust_upstream_dates`: the registry's own publish
                    // date starts the clock, so an image older than the TTL is not new here.
                    // A digest held by NORA's clock is asked about again: it may have been
                    // recorded before its registry had a date source, or in a failed lookup.
                    // Docker Hub and quay date a tag, so a held digest first seen by digest
                    // (its tag past the searched pages) is dated by a request of its tag
                    // (#1649: otel/opentelemetry-collector-contrib:0.116.1 of 17.12.2024).
                    let mut dated = None;
                    if let Some(source) = upstream.date_source().filter(|source| {
                        upstream.trust_upstream_dates
                            && (first_sight
                                || (still_held
                                    && (source.dates_digests() || !reference.contains(':'))))
                    }) {
                        dated = super::docker_dates::published_at(
                            state,
                            upstream,
                            source,
                            upstream_name,
                            reference,
                            &digest,
                            &data,
                        )
                        .await
                        .map(|at| (at, source.label()));
                    }
                    let entry = match dated {
                        Some((at, source)) => quarantine_dated(
                            state,
                            &upstream.url,
                            upstream_name,
                            &digest,
                            &data,
                            at,
                            source,
                        ),
                        None => {
                            let now = crate::datetime::now_unix();
                            let entry =
                                state
                                    .digest_store
                                    .record("docker", &digest, &upstream.url, None);
                            // Only an entry this created is NORA's own first sight.
                            quarantine_record_referenced(
                                state,
                                &data,
                                &upstream.url,
                                entry.first_seen,
                                true,
                                entry.first_seen >= now,
                            );
                            entry
                        }
                    };
                    let q_status = state.digest_store.check("docker", &digest, q_secs);
                    if first_sight {
                        let source = dated.map_or("first_seen", |(_, source)| source);
                        let status = if matches!(
                            q_status,
                            crate::digest_quarantine::QuarantineStatus::Mature
                        ) {
                            "mature"
                        } else {
                            "held"
                        };
                        let ns = upstream.resolved_namespace();
                        crate::metrics::DOCKER_QUARANTINE_FIRST_SIGHT_TOTAL
                            .with_label_values(&[ns.as_str(), source, status])
                            .inc();
                        tracing::info!(
                            digest = %digest,
                            name = %upstream_name,
                            reference = %reference,
                            upstream = %upstream.url,
                            source,
                            first_seen = entry.first_seen,
                            status,
                            "Quarantine: first sight of a proxied manifest"
                        );
                    }
                    // A break-glass exception admits the digest, and what it names.
                    let q_status =
                        if !matches!(q_status, crate::digest_quarantine::QuarantineStatus::Mature)
                            && quarantine_excepted(state, &digest, Some(&data[..]))
                        {
                            crate::digest_quarantine::QuarantineStatus::Mature
                        } else {
                            q_status
                        };
                    let enforce =
                        matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce);
                    let held =
                        !matches!(q_status, crate::digest_quarantine::QuarantineStatus::Mature);
                    let admitted = cached
                        .filter(|_| held)
                        .filter(|(copy, _)| admitted_copy(state, reference, copy, &digest, q_secs));
                    let client = crate::digest_quarantine::hold_client();
                    if held {
                        // `blocked` only for a 403: an admitted copy answered is a `fallback`.
                        let outcome = match (enforce, admitted.is_some()) {
                            (true, false) => "blocked",
                            (true, true) => "fallback",
                            (false, _) => "observed",
                        };
                        crate::digest_quarantine::count_hold("docker", outcome);
                        tracing::warn!(
                            digest = %digest,
                            upstream = %upstream.url,
                            client = client.class,
                            principal = client.principal.as_deref().unwrap_or("-"),
                            status = %q_status.header_value(),
                            mode = ?q_mode,
                            quarantine_ttl_secs = q_secs,
                            "Quarantine: proxy-fetched manifest"
                        );
                    }
                    keep_tag_copy = admitted.is_some();
                    // `quarantine_observe_fallback`: observe answers a moved tag with its
                    // admitted copy as enforce does; with none it serves, never a 403.
                    let observe_fallback = !enforce
                        && admitted.is_some()
                        && state.config.curation.docker.quarantine_observe_fallback;
                    if !reference.starts_with("sha256:") {
                        // A tag answered 403 is left out of `tags/list` while its digest is held.
                        let repo = held_tags_key(cache_ns, name);
                        if enforce && held && admitted.is_none() {
                            state
                                .docker_upstream_tags
                                .hold_tag(repo, reference, &digest);
                        } else {
                            state.docker_upstream_tags.release_tag(&repo, reference);
                        }
                    }
                    if held && !reference.starts_with("sha256:") {
                        let outcome = match (enforce, admitted.is_some()) {
                            (true, true) => "fallback",
                            (true, false) => "blocked",
                            (false, true) if observe_fallback => "observe_fallback",
                            (false, true) => "would_fallback",
                            (false, false) => "would_block",
                        };
                        crate::metrics::DOCKER_QUARANTINE_TAG_HELD_TOTAL
                            .with_label_values(&[upstream.resolved_namespace().as_str(), outcome])
                            .inc();
                        tracing::warn!(
                            name = %upstream_name,
                            tag = %reference,
                            held = %digest,
                            outcome,
                            client = client.class,
                            principal = client.principal.as_deref().unwrap_or("-"),
                            "Quarantine: tag resolves to a held digest"
                        );
                    }
                    // In enforce mode, still cache by digest, but the client gets the tag's
                    // admitted copy or a refusal. The tag copy stays: it is the fallback.
                    // `observe_fallback` takes the same branch, always with a copy.
                    if (enforce || observe_fallback) && held {
                        let storage = state.storage.clone();
                        let key_clone = manifest_key(cache_ns, name, &digest);
                        let repo_index = Arc::clone(&state.repo_index);
                        let held_data = data.clone();
                        state.cache_writes.spawn("docker", async move {
                            if let Err(e) = storage.put(&key_clone, &held_data).await {
                                tracing::warn!(key = %key_clone, error = %e, "cache write failed (quarantine pre-cache)");
                                crate::metrics::CACHE_WRITE_ERRORS
                                    .with_label_values(&["docker", "manifest"])
                                    .inc();
                            }
                            repo_index.invalidate("docker");
                        });
                        let Some((copy, ns)) = admitted else {
                            return Some(quarantine_forbidden(&digest, &q_status, q_secs));
                        };
                        // A name an upstream is asked for is its own `local` (only a name behind
                        // an unserved host differs, and it is asked of no upstream).
                        let mut response =
                            serve_cached_manifest(state, copy, name, name, reference, ns).await;
                        let until = entry.first_seen + q_secs;
                        if let Ok(value) = axum::http::HeaderValue::from_str(&digest) {
                            response
                                .headers_mut()
                                .insert(HeaderName::from_static("x-nora-quarantine-held"), value);
                        }
                        response.headers_mut().insert(
                            HeaderName::from_static("x-nora-quarantine-held-until"),
                            axum::http::HeaderValue::from(until),
                        );
                        return Some(response);
                    }
                }

                // Cache manifest and create metadata (fire and forget)
                let upstream_ns = cache_ns.map(String::from);
                let storage = state.storage.clone();
                let key_clone = cache_key.clone();
                let data_clone = data.clone();
                let name_clone = name.to_string();
                let reference_clone = reference.to_string();
                let digest_clone = digest.clone();
                let repo_index = Arc::clone(&state.repo_index);
                let state_clone = state.clone();
                state.cache_writes.spawn("docker", async move {
                    // Store manifest by tag and digest (namespaced). A held digest does not
                    // replace the admitted tag copy under observe either, so a tag that
                    // moved just before enforce still has one behind it.
                    if keep_tag_copy {
                        tracing::debug!(key = %key_clone, "tag copy kept: the new digest is held");
                    } else if let Err(e) = storage.put(&key_clone, &data_clone).await {
                        tracing::warn!(key = %key_clone, error = %e, "cache write failed (manifest by tag)");
                        crate::metrics::CACHE_WRITE_ERRORS
                            .with_label_values(&["docker", "manifest"])
                            .inc();
                    }
                    let digest_key =
                        manifest_key(upstream_ns.as_deref(), &name_clone, &digest_clone);
                    if let Err(e) = storage.put(&digest_key, &data_clone).await {
                        tracing::warn!(key = %digest_key, error = %e, "cache write failed (manifest by digest)");
                        crate::metrics::CACHE_WRITE_ERRORS
                            .with_label_values(&["docker", "manifest"])
                            .inc();
                    }

                    // Extract and save metadata
                    let metadata = extract_metadata(&data_clone, &storage, &name_clone).await;
                    // The manifest is stored first; its metadata goes under the metadata lock, so
                    // a pull's statistics on this copy cannot write over it.
                    if let Ok(meta_json) = serde_json::to_vec(&metadata) {
                        if let Err(e) = write_manifest_meta(
                            &state_clone,
                            upstream_ns.as_deref(),
                            &name_clone,
                            &reference_clone,
                            &meta_json,
                        )
                        .await
                        {
                            tracing::warn!(name = %name_clone, reference = %reference_clone, error = %e, "cache write failed (metadata by tag)");
                            crate::metrics::CACHE_WRITE_ERRORS
                                .with_label_values(&["docker", "metadata"])
                                .inc();
                        }

                        if let Err(e) = write_manifest_meta(
                            &state_clone,
                            upstream_ns.as_deref(),
                            &name_clone,
                            &digest_clone,
                            &meta_json,
                        )
                        .await
                        {
                            tracing::warn!(name = %name_clone, digest = %digest_clone, error = %e, "cache write failed (metadata by digest)");
                            crate::metrics::CACHE_WRITE_ERRORS
                                .with_label_values(&["docker", "metadata"])
                                .inc();
                        }
                    }
                    repo_index.invalidate("docker");
                });

                return Some(manifest_response(data, content_type, digest));
            }
            // An open breaker (#1198) or a rate limit (#1191) skips this upstream for the next,
            // as a failure does.
            Err(e) => {
                tracing::debug!(error = ?e, upstream = %upstream.url, name = %upstream_name, reference = %reference, "Docker manifest proxy fetch failed, trying next");
                miss.record(&e);
            }
        }
    }
    None
}

/// Whether `data` is the content a digest reference names (`sha256:` or `sha512:`, lowercase
/// hex as the OCI spec writes it). A tag names no content, so any bytes may answer it.
fn content_has_digest(reference: &str, data: &[u8]) -> bool {
    use sha2::Digest;
    if let Some(hex) = reference.strip_prefix("sha256:") {
        return hex::encode(sha2::Sha256::digest(data)) == hex;
    }
    if let Some(hex) = reference.strip_prefix("sha512:") {
        return hex::encode(sha2::Sha512::digest(data)) == hex;
    }
    true
}

/// Whether a reference is a digest (content-addressed) rather than a tag.
fn is_digest_reference(reference: &str) -> bool {
    reference.starts_with("sha256:") || reference.starts_with("sha512:")
}

/// Whether resolving a reference consults its push record: a tag whose namespaced (proxied) key
/// is not its bare (pushed) one. Only then is the tag's bare metadata needed to answer it.
fn consults_push_record(ns: Option<&str>, name: &str, local: &str, reference: &str) -> bool {
    let (key, bare) = manifest_keys(ns, name, local, reference);
    !is_digest_reference(reference) && key != bare
}

/// The stored copy that answers a manifest reference, and whether it is hosted (pushed or bare)
/// rather than proxied — one resolution for every reader: GET and HEAD, and the deletes that
/// follow a tag. A tag whose push record names the digest of the bare manifest answers with it
/// (a push answers its tag); otherwise the namespaced (proxied) copy, then the bare one.
/// Digest references are content-addressed and skip the record. A storage error other than
/// NotFound is the answer: a failed read never hands the reference to another copy.
///
/// `push_answers` is false for a routed name whose bare twin takes pushes ([`push_answers`]):
/// neither such a push nor its bare copy answers the upstream's name (A011).
async fn resolve_manifest(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    local: &str,
    reference: &str,
    pushed: Option<crate::storage::Result<PushedTag>>,
    push_answers: bool,
) -> crate::storage::Result<Option<(Bytes, bool)>> {
    use crate::storage::StorageError;
    let (key, legacy_key) = manifest_keys(ns, name, local, reference);
    let mut bare_is_push = false;
    if consults_push_record(ns, name, local, reference) {
        let pushed = match pushed {
            Some(pushed) => pushed,
            None => pushed_tag(&state.storage, local, reference).await,
        };
        if let PushedTag::Push { manifest, .. } = pushed? {
            if push_answers {
                return Ok(Some((manifest, true)));
            }
            bare_is_push = true;
        }
    }
    match state.storage.get(&key).await {
        Ok(data) => Ok(Some((data, key == legacy_key))),
        Err(StorageError::NotFound) if key != legacy_key && !bare_is_push => {
            match state.storage.get(&legacy_key).await {
                Ok(data) => Ok(Some((data, true))),
                Err(StorageError::NotFound) => Ok(None),
                Err(e) => Err(e),
            }
        }
        Err(StorageError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether a push of the canonical name answers a read of it. A name a prefix or a served host
/// routes to the fallback chain's first upstream has a bare twin on the same keys: the
/// fallback-chain name, which takes pushes [`write_gate`] does not refuse. Such a push must not
/// change what pullers of the routed name get (A011), so a push answers the routed name only
/// while `curation.internal_namespaces` lists it. A routed name without a writable twin (bound by
/// `namespaces`, or `default_action = "deny"`) holds only pushes made under it.
fn push_answers(state: &AppState, c: &Canonical) -> bool {
    if !c.routed()
        || crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Docker,
            &c.name,
        )
    {
        return true;
    }
    let bare = canonicalize(&c.name, &state.config.docker);
    !(bare.route == Route::Chain && !bare.denied && bare.namespace == c.namespace)
}

/// What a pull reads of a tag a push may answer: the one decision that the tag is the push's.
enum PushedTag {
    /// The bare metadata holds a push record and the bare manifest is stored: the tag is the push's.
    /// Its manifest answers it — whatever bytes it holds, since the bare key is written only by a
    /// push, so other bytes are a re-push in progress — and curation dates it by the record.
    Push {
        manifest: Bytes,
        record: ImageMetadata,
    },
    /// No push answers the tag: no record, or a record without its manifest (an interrupted
    /// delete left it). The bare metadata as read, for the publish date.
    NotPushed { bare_meta: Option<Bytes> },
}

/// Reads whether a push answers a tag of the repository `local` ([`Canonical::local`]): its bare
/// metadata and, with a push record ([`push_record`]) there, its bare manifest. Err on a storage
/// error other than NotFound, so that a failed read never hands the tag to another copy.
async fn pushed_tag(
    storage: &Storage,
    local: &str,
    reference: &str,
) -> crate::storage::Result<PushedTag> {
    use crate::storage::StorageError;
    let bare_meta = read_bare_meta(storage, local, reference).await?;
    let Some(record) = bare_meta.as_deref().and_then(push_record) else {
        return Ok(PushedTag::NotPushed { bare_meta });
    };
    match storage.get(&manifest_key(None, local, reference)).await {
        Ok(manifest) => Ok(PushedTag::Push { manifest, record }),
        Err(StorageError::NotFound) => Ok(PushedTag::NotPushed { bare_meta }),
        Err(e) => Err(e),
    }
}

/// The push record in a tag's bare metadata: the metadata, when it names a pushed digest
/// (`sha256:` or `sha512:`). A tag with one is the push's: the bare
/// manifest answers it and curation dates it by the push. Pure: the whole test is this function.
pub(crate) fn push_record(meta: &[u8]) -> Option<ImageMetadata> {
    serde_json::from_slice::<ImageMetadata>(meta)
        .ok()
        .filter(|m| {
            m.pushed_digest
                .as_deref()
                .is_some_and(|d| d.starts_with("sha256:") || d.starts_with("sha512:"))
        })
}

/// Whether a cached manifest may be served WITHOUT revalidating against upstream.
///
/// A **digest** reference is immutable (content-addressed) → always fresh. A **tag** on a
/// **hosted** name (no upstream to revalidate against) is locally authoritative → fresh. A
/// **tag** on a **proxied** name is mutable: it must be revalidated against upstream unless it
/// is still within a POSITIVE `metadata_ttl` staleness window. The default (and any non-positive
/// ttl) revalidates every pull, so a re-pushed upstream tag is reflected (#638).
fn manifest_cache_fresh(
    is_digest: bool,
    has_upstream: bool,
    metadata_ttl: i64,
    modified: Option<u64>,
) -> bool {
    if is_digest || !has_upstream {
        return true;
    }
    metadata_ttl > 0
        && modified
            .map(|m| crate::cache_ttl::is_within_ttl(m, metadata_ttl))
            .unwrap_or(false)
}

/// The staleness window of the tag copies stored under `namespace` (#1222): the `metadata_ttl` of
/// the upstream whose storage namespace it is (the first one with that namespace, in config
/// order), else the global `[docker] metadata_ttl`. A copy from a fallback chain is stored under
/// its first upstream's namespace, so it takes that upstream's window.
fn docker_metadata_ttl(config: &crate::config::DockerConfig, namespace: Option<&str>) -> i64 {
    namespace
        .and_then(|ns| {
            config
                .upstreams
                .iter()
                .find(|u| u.resolved_namespace() == ns)
        })
        .and_then(|u| u.metadata_ttl)
        .unwrap_or(config.metadata_ttl)
}

/// Tags that no upstream has, remembered for `miss_ttl` seconds (#1192), keyed by the proxied
/// name, its storage namespace and the reference. In memory only: a restart forgets them, which
/// costs one more upstream request per name, as the in-flight map of the proxy path does.
#[derive(Default)]
pub(crate) struct MissCache {
    until: parking_lot::RwLock<HashMap<String, std::time::Instant>>,
}

/// Past this many entries, the expired ones are dropped; past it again, the map is emptied. Only
/// the upstream requests the entries saved are lost.
const MISS_CACHE_MAX: usize = 10_000;

impl MissCache {
    /// Whether `key` was recorded as missing and its window has not ended at `now`.
    pub(crate) fn is_fresh(&self, key: &str, now: std::time::Instant) -> bool {
        self.until.read().get(key).is_some_and(|until| *until > now)
    }

    /// Record `key` as missing from `now` for `ttl`. A window that does not fit in time is not
    /// recorded.
    pub(crate) fn record(&self, key: &str, ttl: Duration, now: std::time::Instant) {
        let Some(until) = now.checked_add(ttl) else {
            return;
        };
        let mut map = self.until.write();
        if map.len() >= MISS_CACHE_MAX {
            map.retain(|_, u| *u > now);
            if map.len() >= MISS_CACHE_MAX {
                map.clear();
            }
        }
        map.insert(key.to_string(), until);
    }

    /// Forget `key`: its tag was pushed, so it exists here now.
    pub(crate) fn forget(&self, key: &str) {
        self.until.write().remove(key);
    }
}

/// The key a proxied tag's miss is remembered and shared under: its storage namespace, the
/// proxied name and the reference (#1192).
fn miss_key(namespace: Option<&str>, name: &str, reference: &str) -> String {
    format!("{}\n{name}\n{reference}", namespace.unwrap_or(""))
}

async fn get_manifest(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((name, reference)): Path<(String, String)>,
    head: bool,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let upstreams_to_try = c.upstreams_to_try(&state.config.docker.upstreams);
    let push_answers = push_answers(&state, &c);
    let ns = c.namespace;
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_docker_reference(&reference) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    // Whether a push answers the tag, read once: a tag that is the push's is dated by its record and
    // answered by its manifest; otherwise the date comes from the .meta.json sidecars (namespaced,
    // then the bare one already read) and the resolver goes on to the other copies.
    let pushed = if consults_push_record(ns.as_deref(), &name, &local, &reference) {
        Some(pushed_tag(&state.storage, &local, &reference).await)
    } else {
        None
    };
    let publish_date = match &pushed {
        Some(Ok(PushedTag::Push { record, .. })) if push_answers => {
            (record.push_timestamp > 0).then_some(record.push_timestamp as i64)
        }
        Some(Ok(pushed)) => {
            // A push the routed name does not answer with does not date it either.
            let bare_meta = match pushed {
                PushedTag::NotPushed { bare_meta } => bare_meta.clone(),
                PushedTag::Push { .. } => None,
            };
            extract_docker_publish_date(
                &state.storage,
                &name,
                &local,
                &reference,
                state.config.docker.upstreams.is_empty(),
                ns.as_deref(),
                &mut BareMeta::Read(Ok(bare_meta)),
            )
            .await
        }
        _ => {
            extract_docker_publish_date(
                &state.storage,
                &name,
                &local,
                &reference,
                state.config.docker.upstreams.is_empty(),
                ns.as_deref(),
                &mut BareMeta::Unread,
            )
            .await
        }
    };

    // Curation check — manifests carry the image identity. #733 serve-local: an internal-namespace
    // image is operator-owned — skip curation and serve any local manifest below; block the
    // upstream branch separately (never proxy an internal name).
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Docker,
        &name,
    );
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            &headers,
            crate::curation::RegistryType::Docker,
            &name,
            crate::curation::RequestVersion::Known(reference.to_string()),
            publish_date,
        ) {
            return response;
        }
    }

    let (key, legacy_key) = manifest_keys(ns.as_deref(), &name, &local, &reference);

    // Try local storage first (namespaced key, then bare-key fallback). Provenance lives in
    // the key layout: the namespaced key only ever holds an upstream-proxied copy, while the
    // bare key is what `put_manifest` writes — a bare-key hit is a locally pushed (hosted)
    // manifest. (Pre-#349 flat-keyed proxy caches are consequently read as hosted; the cost
    // is skipped tag revalidation on those legacy entries.)
    // Provenance decides freshness below, so a transient storage error must fail closed
    // (500) rather than fall through to the legacy key or the proxy: an error-driven
    // fallback silently flips WHICH copy answers (proxied-current vs legacy/hosted), and
    // an error-driven proxy would resolve a hosted name against an upstream that may be
    // squatted. Only `NotFound` may advance to the next source.
    let (cached, hosted) = match resolve_manifest(
        &state,
        ns.as_deref(),
        &name,
        &local,
        &reference,
        pushed,
        push_answers,
    )
    .await
    {
        Ok(Some((data, hosted))) => (Some(data), hosted),
        Ok(None) => (None, true),
        Err(e) => {
            tracing::error!(error = %e, name = %name, reference = %reference, "manifest read failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // A copy under a digest reference that hashes to another digest (cached before fetches were
    // checked) is not that manifest: it is neither served nor treated as cached.
    let cached = cached.filter(|data| content_has_digest(&reference, data));
    // A served copy's pull statistics live beside it: a bare-key (hosted) hit counts against
    // the pushed image's own metadata, a namespaced hit against the proxied copy's.
    let served_ns = if hosted { None } else { ns.as_deref() };
    // `Cache-Control: only-if-cached` (RFC 9111 5.2.1.7): answer from what NORA holds, never
    // from an upstream. A quarantine probe (github-actions base-image check) reads the verdict
    // of a digest without fetching it, so the probe never starts a digest's clock itself
    // (issues-maestra#1649). Not cached: 504, as the RFC says. A cached tag answers its copy,
    // fresh or not.
    if only_if_cached(&headers) {
        return match cached {
            Some(ref data) => {
                serve_cached_manifest(&state, data, &name, &local, &reference, served_ns).await
            }
            None => (
                StatusCode::GATEWAY_TIMEOUT,
                Json(json!({"errors": [{
                    "code": "MANIFEST_UNKNOWN",
                    "message": "not in NORA's cache (only-if-cached)",
                    "detail": {"name": name, "reference": reference},
                }]})),
            )
                .into_response(),
        };
    }
    // Digest references are immutable (content-addressed) → the cache is authoritative forever.
    // Tag references on PROXIED copies are MUTABLE: a tag can be re-pushed to point at a
    // different manifest, so a proxied tag must be revalidated against upstream before it is
    // served — otherwise a re-pushed upstream tag is never reflected (#638). `metadata_ttl` is
    // an optional staleness window for tags: only a POSITIVE value serves a tag from cache
    // without revalidating (within the window); otherwise the latest is fetched. A HOSTED
    // manifest (bare-key hit, or no upstreams configured) is authoritative and served without
    // any upstream round trip — before this distinction a hosted tag was revalidated against
    // an upstream that never had it, 404ing local images when upstream was down and
    // serve_stale off, and stale-marking every pull otherwise.
    let is_digest = reference.starts_with("sha256:");
    let revalidate = !hosted && !upstreams_to_try.is_empty();
    let cache_fresh = if cached.is_some() {
        let modified = if revalidate && !is_digest {
            storage_stat_with_fallback(&state.storage, &key, &legacy_key)
                .await
                .map(|m| m.modified)
        } else {
            None
        };
        manifest_cache_fresh(
            is_digest,
            revalidate,
            docker_metadata_ttl(&state.config.docker, ns.as_deref()),
            modified,
        )
    } else {
        false
    };

    // Serve fresh cache immediately
    if let Some(ref data) = cached {
        if cache_fresh {
            // An internal-namespace name is never sent upstream, not even to a date API.
            if !hosted && !internal {
                quarantine_redate_cached(&state, &upstreams_to_try, &name, &reference, data).await;
            }
            return serve_cached_manifest(&state, data, &name, &local, &reference, served_ns).await;
        }
    }

    // #733/#821: an internal-namespace image's manifest — serve any (stale) local copy, else
    // return a genuine not-found; never proxy upstream (the fresh path already returned above,
    // and this branch precedes the proxy loop — dependency-confusion defense intact). A hosted
    // image's absent tag is 404 MANIFEST_UNKNOWN, NOT 403: Docker/BuildKit treats 403 on a
    // manifest HEAD/GET as fatal, breaking push HEAD-probes and OCI referrers (sha256-<digest>)
    // lookups on locally-hosted images.
    if internal {
        if let Some(ref data) = cached {
            return serve_cached_manifest(&state, data, &name, &local, &reference, served_ns).await;
        }
        crate::metrics::record_namespace_isolation_refused("docker");
        return manifest_unknown_response(&name, &reference);
    }

    // A tag that no upstream has is remembered for `miss_ttl` seconds (#1192), so a repeat is
    // answered without asking again. Only a tag with no stored copy takes that shortcut: a copy
    // goes through the upstreams as before and, failing them, through the stale path below.
    let miss_key = miss_key(ns.as_deref(), &name, &reference);
    if cached.is_none()
        && state
            .manifest_misses
            .is_fresh(&miss_key, std::time::Instant::now())
    {
        return manifest_unknown_response(&name, &reference);
    }

    // Try upstream proxies (always if no cache, or if cache is stale).
    tracing::debug!(
        upstreams_count = upstreams_to_try.len(),
        "Trying upstream proxies"
    );
    // One record per upstream, across both names it may be asked under (library/ below).
    let mut misses: Vec<UpstreamMiss> = upstreams_to_try
        .iter()
        .map(|_| UpstreamMiss::default())
        .collect();
    let copy = cached.as_ref().map(|data| (data, served_ns));
    if let Some(response) = try_fetch_and_cache(
        &state,
        &upstreams_to_try,
        &mut misses,
        &name,
        &name,
        &reference,
        ns.as_deref(),
        copy,
    )
    .await
    {
        return response;
    }

    // Auto-prepend library/ for single-segment names (Docker Hub official images)
    // e.g., "nginx" -> "library/nginx", "alpine" -> "library/alpine"
    if !name.contains('/') {
        let library_name = format!("library/{}", name);
        if let Some(response) = try_fetch_and_cache(
            &state,
            &upstreams_to_try,
            &mut misses,
            &library_name,
            &name,
            &reference,
            ns.as_deref(),
            copy,
        )
        .await
        {
            return response;
        }
    }

    // Stale-while-error: serve stale cached manifest when upstream is unreachable
    if let Some(ref data) = cached {
        if state.config.docker.serve_stale {
            tracing::warn!(
                registry = "docker",
                name = %name,
                reference = %reference,
                "Upstream failed, serving stale cached manifest"
            );
            let mut response =
                serve_cached_manifest(&state, data, &name, &local, &reference, served_ns).await;
            response.headers_mut().insert(
                axum::http::header::HeaderName::from_static("x-nora-stale"),
                axum::http::header::HeaderValue::from_static("true"),
            );
            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::header::HeaderValue::from_static("public, max-age=0, must-revalidate"),
            );
            return response;
        }
    }

    let mut miss = UpstreamMiss::default();
    for asked in &misses {
        miss.record_upstream(asked);
    }
    // A tag every upstream answered "not found" for is remembered for `miss_ttl` (#1192). A
    // referrers tag never is: its 404 holds only while the upstream is silent.
    let miss_ttl = Duration::from_secs(state.config.docker.miss_ttl);
    if cached.is_none()
        && miss.all_not_found()
        && !miss_ttl.is_zero()
        && !is_referrers_tag(&reference)
    {
        state
            .manifest_misses
            .record(&miss_key, miss_ttl, std::time::Instant::now());
    }

    // A referrers tag (`sha256-<hex>`, OCI referrers tag schema) is how a client looks for an
    // image's signatures and attestations, and Docker ends the pull on a 5xx for it (#1253).
    // With serve_stale on, no upstream answering at all and no copy of the tag held (served
    // stale above), it is answered as a registry without referrers answers it: 404, marked
    // stale, `no-store` so no HTTP cache keeps it once the upstream is back. Any other tag
    // stays the gateway failure; a refused credential and a rate limit keep their answers.
    if state.config.docker.serve_stale && miss.unanswered() && is_referrers_tag(&reference) {
        tracing::warn!(
            registry = "docker",
            name = %name,
            reference = %reference,
            "Upstream failed and no copy of this referrers tag is cached; answering 404, no referrers"
        );
        let mut response = manifest_unknown_response(&name, &reference);
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-nora-stale"),
            axum::http::header::HeaderValue::from_static("true"),
        );
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::header::HeaderValue::from_static("no-store"),
        );
        return response;
    }
    // #1332: BuildKit and kaniko check a tag with `HEAD` before they push it, and fail on a
    // 429. A tag NORA holds no copy of, asked while the upstreams only rate-limit NORA, answers
    // that check as absent so the push goes on; nothing is remembered (no miss is recorded), and
    // a `GET` or a `HEAD` by digest keeps the retryable 429.
    if head
        && cached.is_none()
        && !is_digest_reference(&reference)
        && miss.only_rate_limited()
        && state.config.docker.head_tag_rate_limited_as_404
    {
        tracing::warn!(
            registry = "docker",
            name = %name,
            reference = %reference,
            upstream = miss.rate_limited().map_or("", |(key, _)| key),
            "Upstream is rate-limiting NORA and no copy of this tag is held; answering the HEAD 404 so a push can go on"
        );
        let mut response = manifest_unknown_response(&name, &reference);
        response.headers_mut().insert(
            axum::http::header::HeaderName::from_static("x-nora-rate-limited"),
            axum::http::header::HeaderValue::from_static("true"),
        );
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::header::HeaderValue::from_static("no-store"),
        );
        return response;
    }
    docker_miss_response(
        &miss,
        Missed::Manifest {
            name: &name,
            reference: &reference,
        },
    )
}

/// The request's `Cache-Control` holds `only-if-cached` (any case, among other directives).
fn only_if_cached(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|d| d.trim().eq_ignore_ascii_case("only-if-cached"))
}

/// Whether a reference is a tag of the OCI referrers tag schema: `sha256-<64 lowercase hex>`, the
/// tag that holds the referrers of `sha256:<hex>`. Not a digest, nor cosign's `sha256-<hex>.sig`.
/// Pure: the whole test is this function.
fn is_referrers_tag(reference: &str) -> bool {
    reference.strip_prefix("sha256-").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Serve a manifest from local cache with all required headers and side-effects.
async fn serve_cached_manifest(
    state: &AppState,
    data: &[u8],
    name: &str,
    local: &str,
    reference: &str,
    ns: Option<&str>,
) -> Response {
    // Curation integrity verification (issue #189)
    if let Some(response) = crate::curation::verify_integrity(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Docker,
        name,
        Some(reference),
        data,
    ) {
        return response;
    }

    state.metrics.record_download("docker");
    state.metrics.record_cache_hit("docker");
    state.activity.push(ActivityEntry::new(
        ActionType::Pull,
        format!(
            "{}:{}",
            ns.map_or_else(|| repository_of_local(local), |_| name),
            reference
        ),
        crate::registry_type::RegistryType::Docker,
        "LOCAL",
    ));

    // Calculate digest for Docker-Content-Digest header
    use sha2::Digest;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)));

    // Quarantine: a cached manifest still within its proxy cooldown is held. A manifest
    // with no proxy record (a local push, or a pruned entry) reads as `New` and serves —
    // only `Pending` blocks, so a local push is never held and never matures a proxy
    // digest. (A just-proxied manifest is recorded + checked on the fetch path above.)
    if let Some(resp) = quarantine_cache_serve_gate(state, &digest, Some(data)).await {
        return resp;
    }
    quarantine_readmit_referenced(state, data, &digest, ns);

    // Detect manifest media type from content
    let content_type = detect_manifest_media_type(data);

    // Count the pull OFF the request path (#1114): bump the in-memory
    // accumulator instead of rewriting `.meta.json`. A background task flushes
    // it to a `.stats.json` sidecar. No spawn, no publish lock, no storage write
    // here — so the request-path publish-date read never races a pull.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    state.pull_stats.record(
        &ns.map_or_else(
            || manifest_meta_key(None, local, reference),
            |ns| manifest_meta_key(Some(ns), name, reference),
        ),
        now,
    );

    manifest_response(Bytes::copy_from_slice(data), content_type, digest)
}

/// Return the first blob / sub-manifest digest a pushed manifest references that NORA does not
/// hold for the repository, or `None` when every referenced item exists. Per the OCI
/// Distribution Spec a manifest pointing at content we do not have must be rejected
/// (`MANIFEST_BLOB_UNKNOWN`) rather than stored as a broken image. Bodies we cannot parse return
/// `None` — malformed manifests are out of scope here.
///
/// "Holds" is what the blob HEAD reports, so a client that skipped an upload on its 200 can
/// push the manifest: the pushed copy (under `local`), or the proxied copy of `name` under `ns`. A proxied copy
/// is copied into the pushed layout — the pushed image must not depend on a cache that
/// eviction empties — unless the quarantine still holds its digest, as a mount refuses it.
/// A child manifest taken over this way has its own references checked the same way.
async fn missing_manifest_ref(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    local: &str,
    body: &[u8],
) -> Option<String> {
    let storage = &state.storage;
    let mut pending = vec![Bytes::copy_from_slice(body)];
    while let Some(body) = pending.pop() {
        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) else {
            continue;
        };

        // Image index / manifest list: referenced sub-manifests live under manifests/.
        if let Some(manifests) = json.get("manifests").and_then(|v| v.as_array()) {
            for m in manifests {
                let Some(d) = m.get("digest").and_then(|v| v.as_str()) else {
                    continue;
                };
                let pushed = manifest_key(None, local, d);
                if confirmed(state, &pushed).await {
                    continue;
                }
                let proxied = manifest_key(ns, name, d);
                let Ok(child) = storage.get(&proxied).await else {
                    return Some(d.to_string());
                };
                if proxied == pushed
                    || !content_has_digest(d, &child)
                    || quarantine_cache_serve_gate(state, d, Some(&child))
                        .await
                        .is_some()
                    || storage.put(&pushed, &child).await.is_err()
                {
                    return Some(d.to_string());
                }
                pending.push(child);
            }
            continue;
        }

        // Image manifest: the config descriptor and every layer are blobs.
        let mut refs: Vec<&str> = Vec::new();
        if let Some(d) = json
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(|v| v.as_str())
        {
            refs.push(d);
        }
        if let Some(layers) = json.get("layers").and_then(|v| v.as_array()) {
            for l in layers {
                if let Some(d) = l.get("digest").and_then(|v| v.as_str()) {
                    refs.push(d);
                }
            }
        }
        for d in refs {
            let pushed = blob_key(None, local, d);
            if confirmed(state, &pushed).await {
                continue;
            }
            let proxied = blob_key(ns, name, d);
            if proxied == pushed
                || storage.stat(&proxied).await.is_none()
                || quarantine_cache_serve_gate(state, d, None).await.is_some()
                || storage
                    .copy(&proxied, &pushed, d.strip_prefix("sha256:"))
                    .await
                    .is_err()
            {
                return Some(d.to_string());
            }
        }
    }
    None
}

/// Whether `key` exists, asked through `gc::confirm_blob`: what a manifest push found is kept
/// from the GC sweep and from a blob delete until the manifest has landed.
async fn confirmed(state: &AppState, key: &str) -> bool {
    crate::gc::confirm_blob(
        &state.config.gc,
        &state.storage,
        &state.publish_locks,
        &[key],
    )
    .await
    .is_some()
}

/// Why `body` is not a manifest NORA stores or caches, or `None` when it is one: a JSON object
/// with `schemaVersion` 2, as every OCI and Docker v2 manifest and index is.
fn manifest_invalid(body: &[u8]) -> Option<&'static str> {
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) if m.get("schemaVersion").and_then(Value::as_u64) == Some(2) => None,
        Ok(Value::Object(_)) => Some("schemaVersion must be 2"),
        _ => Some("manifest is not a JSON object"),
    }
}

/// Why a pushed manifest's `mediaType` field disagrees with the request's `Content-Type`, or
/// `None` when either is absent or they agree (media type parameters are not compared).
fn manifest_media_type_mismatch(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Option<&'static str> {
    let content_type = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let content_type = content_type.split(';').next().unwrap_or_default().trim();
    let json = serde_json::from_slice::<Value>(body).ok()?;
    let media_type = json.get("mediaType")?.as_str()?;
    (!content_type.eq_ignore_ascii_case(media_type))
        .then_some("mediaType does not match the Content-Type header")
}

/// 400 `MANIFEST_INVALID` per the OCI Distribution Spec.
fn manifest_invalid_response(reason: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "errors": [{ "code": "MANIFEST_INVALID", "message": "manifest invalid", "detail": reason }]
        })),
    )
        .into_response()
}

/// The lock that orders a push of `digest` against a tag delete deciding whether the digest
/// copy still has a tag: taken after the tag's own lock, never before it. Not the lock of the
/// digest's manifest key, which a delete by digest holds while it takes tag locks.
fn digest_refs_lock_key(name: &str, digest: &str) -> String {
    format!("{}#refs", manifest_key(None, name, digest))
}

async fn put_manifest(
    State(state): State<AppState>,
    Path((name, reference)): Path<(String, String)>,
    body: Bytes,
    actor: &str,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let name = c.name;
    let local = c.local;
    let ns = c.namespace;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_docker_reference(&reference) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    // A manifest pushed by digest is that digest's content (OCI DIGEST_INVALID otherwise).
    if !content_has_digest(&reference, &body) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "errors": [{
                    "code": "DIGEST_INVALID",
                    "message": "provided digest did not match uploaded content",
                    "detail": { "digest": reference }
                }]
            })),
        )
            .into_response();
    }

    // A body that is not a manifest is never stored: a pull would answer with it, and one
    // unreadable manifest stops the GC sweep of every repository.
    if let Some(reason) = manifest_invalid(&body) {
        return manifest_invalid_response(reason);
    }

    // Calculate digest
    use sha2::Digest;
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&body)));

    // Reject a manifest that references content (config / layers / sub-manifests) we do
    // not have — a broken image must not be pushable (OCI MANIFEST_BLOB_UNKNOWN).
    if let Some(missing) = missing_manifest_ref(&state, ns.as_deref(), &name, &local, &body).await {
        tracing::warn!(
            name = %name,
            reference = %reference,
            missing = %missing,
            "rejecting manifest push: references an absent blob/sub-manifest"
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "errors": [{
                    "code": "MANIFEST_BLOB_UNKNOWN",
                    "message": "manifest references an unknown blob",
                    "detail": { "digest": missing }
                }]
            })),
        )
            .into_response();
    }

    // Local push: NOT recorded in the quarantine ledger. The cooldown is a control on
    // content arriving from upstream; a local push has no proxy record, so the
    // cache-serve gate reads it as `New` and serves it. Not recording here also keeps a
    // local push from setting the first-seen clock for a digest later fetched upstream.

    // Store by tag/reference. Hold the SAME publish_lock key as delete_manifest so a
    // concurrent push/push or push/delete of one tag cannot interleave (the tag + digest
    // + metadata writes below stay consistent). Held until the end of the handler.
    let (lock_key, key) = manifest_keys(ns.as_deref(), &name, &local, &reference);
    let manifest_lock = state.publish_lock(&lock_key);
    let _manifest_guard = manifest_lock.lock().await;
    // The digest copy and the tag are written under the digest's reference lock, which a
    // tag delete holds while it decides whether the digest copy has another tag left.
    let refs_lock = state.publish_lock(&digest_refs_lock_key(&name, &digest));
    let _refs_guard = refs_lock.lock().await;

    // The digest copy first, the tag last: a push that fails half-way has not moved the tag
    // to a manifest that a pull by digest cannot find.
    let digest_key = manifest_key(None, &local, &digest);
    if state.storage.put(&digest_key, &body).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if key != digest_key && state.storage.put(&key, &body).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Extract and save metadata, with the record that this tag was pushed here.
    let mut metadata = extract_metadata(&body, &state.storage, &local).await;
    metadata.pushed_digest = Some(digest.clone());
    if let Ok(meta_json) = serde_json::to_vec(&metadata) {
        if let Err(e) = write_manifest_meta(&state, None, &local, &reference, &meta_json).await {
            tracing::warn!(name = %name, reference = %reference, error = %e, "cache write failed (push metadata by tag)");
            crate::metrics::CACHE_WRITE_ERRORS
                .with_label_values(&["docker", "metadata"])
                .inc();
        }

        // Also save metadata by digest
        if let Err(e) = write_manifest_meta(&state, None, &local, &digest, &meta_json).await {
            tracing::warn!(name = %name, digest = %digest, error = %e, "cache write failed (push metadata by digest)");
            crate::metrics::CACHE_WRITE_ERRORS
                .with_label_values(&["docker", "metadata"])
                .inc();
        }
    }

    // A push takes its tag back from the upstream: the proxied copy of this tag goes, with its
    // metadata (this handler holds the manifest lock; the metadata lock is taken after it).
    // Only a fallback-chain name gets here with a namespace: `write_gate` refuses a routed
    // name unless it is internal (A011). The routed name that shares these keys reads neither
    // the push nor its bare copy ([`push_answers`]): it fetches the upstream's tag again.
    if let Some(ns) = ns.as_deref() {
        if manifest_key(Some(ns), &name, &reference) != key {
            delete_proxied_tag(&state, ns, &name, &reference).await;
        }
    }

    let repository = repository_of_local(&local);
    state.metrics.record_upload("docker");
    state.activity.push(ActivityEntry::new(
        ActionType::Push,
        format!("{}:{}", repository, reference),
        crate::registry_type::RegistryType::Docker,
        "LOCAL",
    ));
    state.audit.log(AuditEntry::new(
        "push",
        actor,
        &format!("{}:{}", repository, reference),
        "docker",
        "manifest",
    ));
    state.repo_index.invalidate("docker");
    // The tag exists here now, so a miss remembered for it no longer applies (#1192).
    state
        .manifest_misses
        .forget(&miss_key(ns.as_deref(), &name, &reference));

    let location = format!("/v2/{}/manifests/{}", repository, reference);
    (
        StatusCode::CREATED,
        [
            (header::LOCATION, location),
            (HeaderName::from_static("docker-content-digest"), digest),
        ],
    )
        .into_response()
}

/// `GET /v2/<name>/tags/list[?n=<int>][&last=<tag>]`: the tags NORA holds for the repository
/// (pushed, or cached by a pull), with the upstream's for a proxied repository (R4-R09), in
/// ASCII order. `last` starts after that tag, `n` caps the page and a `Link: …; rel="next"`
/// header names the next one. A repository neither holds is 404 `NAME_UNKNOWN`.
///
/// A repository is proxied when a prefix, `namespaces` or a registry host routes it to an
/// upstream, or when nothing has been pushed to it; an internal-namespace name never is. An
/// upstream that fails leaves the local tags, or the miss's 502/503 when there are none.
async fn list_tags(
    State(state): State<AppState>,
    headers: &axum::http::HeaderMap,
    Path(raw_name): Path<String>,
    params: HashMap<String, String>,
) -> Response {
    let c = canonicalize(&raw_name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let upstreams = c.upstreams_to_try(&state.config.docker.upstreams);
    let routed = c.routed();
    let ns = c.namespace;
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    let n = match page_size(&params) {
        Ok(n) => n,
        Err(r) => return *r,
    };
    let (mut tags, mut known, hosted) =
        match repository_tags(&state, ns.as_deref(), &name, &local).await {
            Ok(found) => found,
            Err(e) => {
                tracing::error!(error = ?e, "docker: failed to list manifests for tags");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
    // No manifest yet: the repository still exists while it holds a blob (a push in flight).
    if !known {
        let blobs = blob_key(ns.as_deref(), &name, "");
        let legacy_blobs = blob_key(None, &local, "");
        for prefix in [&blobs, &legacy_blobs] {
            match state.storage.list(prefix).await {
                Ok(keys) => known |= !keys.is_empty(),
                Err(e) => {
                    tracing::error!(error = ?e, "docker: failed to list blobs for tags");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
            if known || blobs == legacy_blobs {
                break;
            }
        }
    }
    // A proxied repository: the upstream's tags with NORA's own (R4-R09).
    let internal = crate::curation::is_internal_namespace(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Docker,
        &name,
    );
    // #1218: a blocked name is refused before any upstream is asked for its tags.
    if !internal {
        if let Some(response) = crate::curation::check_download(
            &state.curation().curation_engine,
            state.bypass_token().as_deref(),
            headers,
            crate::curation::RegistryType::Docker,
            &name,
            crate::curation::RequestVersion::Unspecified,
            None,
        ) {
            return response;
        }
    }
    let mut upstream_failed = None;
    if !upstreams.is_empty() && !internal && (routed || !hosted) {
        match upstream_tags(&state, &upstreams, ns.as_deref(), &name).await {
            Ok(Some(upstream)) => {
                // #1218: an upstream entry that is no valid tag is not listed.
                tags.extend(
                    upstream
                        .into_iter()
                        .filter(|t| validate_docker_reference(t).is_ok() && !t.contains(':')),
                );
                tags.sort();
                tags.dedup();
                known = true;
            }
            Ok(None) => {}
            Err(miss) => upstream_failed = Some(miss),
        }
    }
    // No local tag to fall back on (a repository held only by digest or blob has none): the
    // upstream's failure, not an empty list or "unknown".
    // #1218: local tags without a failed upstream's are served only as stale, under serve_stale.
    let stale = upstream_failed.is_some();
    if let Some(miss) =
        upstream_failed.filter(|_| tags.is_empty() || !state.config.docker.serve_stale)
    {
        return docker_miss_response(&miss, Missed::Tags { name: &name });
    }
    if !known {
        return name_unknown_response(&name);
    }
    // Under enforce a tag answered 403 (its digest held, no admitted copy) is left out while
    // the digest is held, as npm and helm indexes leave out held versions: a client taking the
    // newest tag (Renovate) does not ask for it on every run. A tag NORA has not resolved stays.
    let (q_mode, q_secs) = resolve_quarantine(&state);
    if matches!(q_mode, crate::digest_quarantine::QuarantineMode::Enforce) {
        let hidden =
            state
                .docker_upstream_tags
                .held_tags(&held_tags_key(ns.as_deref(), &name), |digest| {
                    matches!(
                        state.digest_store.check("docker", digest, q_secs),
                        crate::digest_quarantine::QuarantineStatus::Pending { .. }
                    ) && state.quarantine_exceptions.covering(digest).is_none()
                });
        if !hidden.is_empty() {
            tags.retain(|t| !hidden.contains(t));
        }
    }
    let base = format!("/v2/{raw_name}/tags/list?");
    let link = page(&mut tags, n, params.get("last"), &base);
    let mut response = with_link(
        (StatusCode::OK, Json(json!({"name": name, "tags": tags}))).into_response(),
        link,
    );
    if stale {
        let headers = response.headers_mut();
        headers.insert(
            axum::http::header::HeaderName::from_static("x-nora-stale"),
            axum::http::HeaderValue::from_static("true"),
        );
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("public, max-age=0, must-revalidate"),
        );
    }
    response
}

/// The upstream's tags of a proxied repository: `Ok(None)` when every upstream asked said it has
/// no such repository, `Err` with the miss when none answered. Single-segment names are asked
/// again as `library/<name>`, as a manifest is. The answer is kept per repository: reused within
/// a positive `metadata_ttl`, as a proxied tag is, and served stale under `serve_stale` when an
/// upstream failed and none answered. It is keyed by the upstream entries asked too: a name the
/// chain answered from a later upstream is not the answer of a route to the first one alone,
/// nor one entry's answer (its credential) another's on the same url. An upstream that failed
/// makes the miss a failure (502/503), never "no such repository".
async fn upstream_tags(
    state: &AppState,
    upstreams: &[&crate::config::DockerUpstream],
    ns: Option<&str>,
    name: &str,
) -> Result<Option<Vec<String>>, UpstreamMiss> {
    let entries: Vec<Option<usize>> = upstreams
        .iter()
        .map(|u| {
            state
                .config
                .docker
                .upstreams
                .iter()
                .position(|c| std::ptr::eq(c, *u))
        })
        .collect();
    let key = format!("{entries:?} {}/{name}", ns.unwrap_or_default());
    let cached = state.docker_upstream_tags.get(&key);
    if let Some((fetched, tags)) = &cached {
        if crate::cache_ttl::mutable_ref_fresh(
            true,
            state.config.docker.metadata_ttl,
            Some(*fetched),
        ) {
            return Ok(Some(tags.to_vec()));
        }
    }
    let mut asked_as = vec![name.to_string()];
    if !name.contains('/') {
        asked_as.push(format!("library/{name}"));
    }
    // The answers other than "no such repository": one leaves the repository unknown.
    let mut failures = UpstreamMiss::default();
    let mut all_absent = true;
    for upstream_name in &asked_as {
        for upstream in upstreams {
            // Redirects stay on the upstream's origin, as its next pages do.
            match fetch_tags_from_upstream(
                &state.http_client_same_origin,
                &upstream.url,
                upstream_name,
                &state.docker_auth,
                state.config.docker.proxy_timeout,
                expose_opt(&upstream.auth),
                &state.circuit_breaker,
            )
            .await
            {
                Ok(tags) => {
                    state.docker_upstream_tags.put(key, tags.clone());
                    return Ok(Some(tags));
                }
                Err(e) if UpstreamMiss::of(&e).status() == StatusCode::NOT_FOUND => {
                    tracing::debug!(upstream = %upstream.url, name = %upstream_name, "upstream has no such repository");
                }
                Err(e) => {
                    all_absent = false;
                    failures.record_from(&upstream.url, &e);
                }
            }
        }
    }
    if all_absent {
        // Gone upstream: a later failure must not serve the old answer stale.
        state.docker_upstream_tags.remove(&key);
        return Ok(None);
    }
    match cached {
        Some((_, tags)) if state.config.docker.serve_stale => {
            tracing::warn!(
                registry = "docker",
                name,
                "upstream failed, serving its stale tag list"
            );
            Ok(Some(tags.to_vec()))
        }
        _ => Err(failures),
    }
}

/// Bytes of upstream tag lists [`UpstreamTags`] keeps at once.
const UPSTREAM_TAGS_CACHE_BYTES: usize = 32 << 20;

/// Upstream answers to `tags/list` by repository, with when they were fetched (Unix seconds).
/// In-memory and rebuildable: empty after a restart.
#[derive(Default)]
pub(crate) struct UpstreamTags(parking_lot::Mutex<UpstreamTagsInner>);

#[derive(Default)]
struct UpstreamTagsInner {
    /// Repository → (fetched at, tags, bytes counted for the entry).
    entries: HashMap<String, (u64, Arc<[String]>, usize)>,
    bytes: usize,
    /// Repository ([`held_tags_key`]) → tag → the held digest it was refused for.
    held: HashMap<String, HashMap<String, String>>,
    held_count: usize,
}

/// Tags [`UpstreamTags::hold_tag`] keeps at once.
const HELD_TAGS_MAX: usize = 65_536;

/// The repository key of [`UpstreamTags::hold_tag`]: the storage namespace and canonical name,
/// as both the manifest fetch and `tags/list` resolve them.
fn held_tags_key(ns: Option<&str>, name: &str) -> String {
    format!("{}/{name}", ns.unwrap_or_default())
}

impl UpstreamTags {
    /// Remember that `tag` of `repo` was refused for the held `digest`. In memory: after a
    /// restart the tag is listed until its next refusal.
    fn hold_tag(&self, repo: String, tag: &str, digest: &str) {
        let mut inner = self.0.lock();
        // ponytail: full = the tag stays listed (today's behaviour); evict if that ever shows.
        if inner.held_count >= HELD_TAGS_MAX {
            return;
        }
        let previous = inner
            .held
            .entry(repo)
            .or_default()
            .insert(tag.to_string(), digest.to_string());
        if previous.is_none() {
            inner.held_count += 1;
        }
    }

    /// Forget a held `tag` of `repo`: it resolved to a digest NORA serves.
    fn release_tag(&self, repo: &str, tag: &str) {
        let mut inner = self.0.lock();
        let Some(tags) = inner.held.get_mut(repo) else {
            return;
        };
        if tags.remove(tag).is_some() {
            if tags.is_empty() {
                inner.held.remove(repo);
            }
            inner.held_count -= 1;
        }
    }

    /// The tags of `repo` whose digest `still_held` says is held; the others are forgotten.
    fn held_tags(&self, repo: &str, still_held: impl Fn(&str) -> bool) -> HashSet<String> {
        let mut inner = self.0.lock();
        let Some(tags) = inner.held.get_mut(repo) else {
            return HashSet::new();
        };
        let before = tags.len();
        tags.retain(|_, digest| still_held(digest));
        let (left, held) = (tags.len(), tags.keys().cloned().collect());
        if left == 0 {
            inner.held.remove(repo);
        }
        inner.held_count -= before - left;
        held
    }

    fn get(&self, key: &str) -> Option<(u64, Arc<[String]>)> {
        let inner = self.0.lock();
        inner
            .entries
            .get(key)
            .map(|(fetched, tags, _)| (*fetched, tags.clone()))
    }

    fn remove(&self, key: &str) {
        let mut inner = self.0.lock();
        if let Some((_, _, freed)) = inner.entries.remove(key) {
            inner.bytes -= freed;
        }
    }

    fn put(&self, key: String, tags: Vec<String>) {
        let size = key.len() + tags.iter().map(|t| t.len() + 24).sum::<usize>();
        if size > UPSTREAM_TAGS_CACHE_BYTES {
            return;
        }
        let mut inner = self.0.lock();
        if let Some((_, _, old)) = inner.entries.remove(&key) {
            inner.bytes -= old;
        }
        if inner.bytes + size > UPSTREAM_TAGS_CACHE_BYTES {
            // Oldest first, ordered once per insertion.
            let mut by_age: Vec<(u64, String)> = inner
                .entries
                .iter()
                .map(|(k, (fetched, _, _))| (*fetched, k.clone()))
                .collect();
            by_age.sort_unstable();
            for (_, oldest) in by_age {
                if inner.bytes + size <= UPSTREAM_TAGS_CACHE_BYTES {
                    break;
                }
                if let Some((_, _, freed)) = inner.entries.remove(&oldest) {
                    inner.bytes -= freed;
                }
            }
        }
        inner.bytes += size;
        inner
            .entries
            .insert(key, (crate::cache_ttl::now_unix(), tags.into(), size));
    }
}

// ============================================================================
// Delete handlers (Docker Registry V2 spec)
// ============================================================================

// ── Manifest metadata (`*.meta.json`) ──────────────────────────────────────────────
//
// Only the functions in this section build a metadata key — `manifest_meta_key`'s callers are
// `write_manifest_meta`, `delete_manifest_and_meta`, `delete_proxied_tag`, `update_metadata_on_pull`
// and the readers `extract_docker_publish_date` and `read_bare_meta` (checked by
// `only_the_metadata_section_builds_metadata_keys`).
// They keep one order:
// - a manifest is written and deleted under its own lock (push, delete); its metadata under the
//   metadata lock, taken after the manifest's and never the other way round;
// - a manifest is deleted before its metadata, and its metadata only once it is gone;
// - a pull's statistics take only the metadata lock and write only while the manifest is stored.

/// Write a manifest's metadata (push, proxy fill) under the metadata lock: a pull's statistics
/// that read the file before this write cannot write the old contents back over it. A push
/// calls it while holding the manifest's lock.
async fn write_manifest_meta(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    reference: &str,
    json: &[u8],
) -> crate::storage::Result<()> {
    let key = manifest_meta_key(ns, name, reference);
    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;
    state.storage.put(&key, json).await
}

/// Delete the namespaced copy of an object and its bare one. Ok when either was deleted,
/// NotFound when neither was there, and any other failure is the answer, so the client
/// retries instead of believing the object gone.
async fn delete_copies(
    storage: &Storage,
    key: &str,
    legacy_key: &str,
) -> crate::storage::Result<()> {
    use crate::storage::StorageError;
    let mut results = vec![storage.delete(key).await];
    if legacy_key != key {
        results.push(storage.delete(legacy_key).await);
    }
    let (mut failure, mut deleted) = (None, false);
    for r in results {
        match r {
            Ok(()) => deleted = true,
            Err(StorageError::NotFound) => {}
            Err(e) => {
                failure.get_or_insert(e);
            }
        }
    }
    match (failure, deleted) {
        (Some(e), _) => Err(e),
        (None, true) => Ok(()),
        (None, false) => Err(StorageError::NotFound),
    }
}

/// Delete a manifest — the namespaced copy and the bare one (`both`), or the namespaced copy
/// and, when it is missing, the bare one — and then, once the manifest is gone, its metadata
/// (namespaced and bare), each under the metadata lock. The caller holds the manifest's lock.
/// Returns the manifest delete's result.
async fn delete_manifest_and_meta(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    local: &str,
    reference: &str,
) -> crate::storage::Result<()> {
    let (key, legacy_key) = manifest_keys(ns, name, local, reference);
    // Every copy goes, the namespaced one and a pre-migration bare one: a read falls back to the
    // bare copy, so a delete that stopped at the first copy left the manifest served. A failure
    // other than "not there" is the answer, so the client retries instead of believing it gone.
    let result = delete_copies(&state.storage, &key, &legacy_key).await;
    // Metadata goes only once the manifest is gone (deleted now, or not there at all).
    if matches!(result, Ok(()) | Err(crate::storage::StorageError::NotFound)) {
        let mut meta_keys = vec![manifest_meta_key(None, local, reference)];
        if let Some(ns) = ns {
            meta_keys.insert(0, manifest_meta_key(Some(ns), name, reference));
        }
        for meta_key in meta_keys {
            let lock = state.publish_lock(&meta_key);
            let _guard = lock.lock().await;
            let _ = state.storage.delete(&meta_key).await;
            // #1114: drop the pull-stats sidecar under the same lock, so a
            // concurrent flush cannot leave a stale .stats.json for a gone manifest.
            let _ = state.storage.delete(&manifest_stats_key(&meta_key)).await;
        }
    }
    result
}

/// A tag's bare metadata as one request reads it. A push records itself there: a tag with a push
/// record is answered by the bare manifest and dated by the push, and a tag without one takes its
/// publish date from it when no proxied metadata exists. `get_manifest` lets the publish date read
/// it and hands what was read to the resolver; the deletes, which need only the push record, leave
/// it unread.
enum BareMeta {
    /// Not read: the reader that needs it reads it.
    Unread,
    /// Read once: Ok(None) when the tag has none; Err on a storage error other than NotFound.
    Read(crate::storage::Result<Option<Bytes>>),
}

/// A tag's bare metadata (see [`BareMeta`]). Err on a storage error other than NotFound.
async fn read_bare_meta(
    storage: &Storage,
    name: &str,
    reference: &str,
) -> crate::storage::Result<Option<Bytes>> {
    match storage.get(&manifest_meta_key(None, name, reference)).await {
        Ok(meta) => Ok(Some(meta)),
        Err(crate::storage::StorageError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Remove the proxied copy of a tag that has just been pushed, then its metadata under the
/// metadata lock. The caller holds the manifest's lock; the bare (pushed) copy is untouched.
async fn delete_proxied_tag(state: &AppState, ns: &str, name: &str, reference: &str) {
    let proxied = manifest_key(Some(ns), name, reference);
    if let Err(e) = state.storage.delete(&proxied).await {
        if !matches!(e, crate::storage::StorageError::NotFound) {
            tracing::warn!(key = %proxied, error = %e, "push: proxied copy of the tag not removed");
            return;
        }
    }
    let meta_key = manifest_meta_key(Some(ns), name, reference);
    let lock = state.publish_lock(&meta_key);
    let _guard = lock.lock().await;
    let _ = state.storage.delete(&meta_key).await;
}

/// The tags of a repository, sorted and distinct: the tag files under its namespaced and bare
/// manifest prefixes (digest copies and sidecars are not tags), whether the repository holds
/// any manifest file at all, and whether it holds one under the bare prefix, where pushes go.
/// Err when either listing fails: a partial list is not the list.
async fn repository_tags(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    local: &str,
) -> crate::storage::Result<(Vec<String>, bool, bool)> {
    let legacy_prefix = manifest_prefix(None, local);
    let prefix = ns.map_or_else(
        || legacy_prefix.clone(),
        |ns| manifest_prefix(Some(ns), name),
    );
    let mut keys = state.storage.list(&prefix).await?;
    let mut hosted = prefix == legacy_prefix && !keys.is_empty();
    if prefix != legacy_prefix {
        let bare = state.storage.list(&legacy_prefix).await?;
        hosted = !bare.is_empty();
        keys.extend(bare);
    }
    let mut tags: Vec<String> = keys
        .iter()
        .filter_map(|k| {
            k.strip_prefix(&prefix)
                .or_else(|| k.strip_prefix(&legacy_prefix))
                .and_then(tag_from_manifest_file)
                .map(String::from)
        })
        .collect();
    tags.sort();
    tags.dedup();
    Ok((tags, !keys.is_empty(), hosted))
}

/// The tags of a repository that answer with the manifest `digest`, each resolved as a read
/// resolves it. Err when the listing or any tag cannot be read. Only deletes ask, and
/// [`write_gate`] lets a delete through only where a push answers its name.
async fn tags_resolving_to(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    local: &str,
    digest: &str,
) -> crate::storage::Result<Vec<String>> {
    use sha2::Digest as _;
    let mut resolving = Vec::new();
    for tag in repository_tags(state, ns, name, local).await?.0 {
        if let Some((data, _)) = resolve_manifest(state, ns, name, local, &tag, None, true).await? {
            if format!("sha256:{}", hex::encode(sha2::Sha256::digest(&data))) == digest {
                resolving.push(tag);
            }
        }
    }
    Ok(resolving)
}

/// Delete every tag manifest that resolves to `digest` (#658).
///
/// NORA stores a tag and its digest as independent files, so deleting a manifest
/// by digest would otherwise leave the tag still serving it. Every tag is resolved
/// first, deleting nothing: a listing or a tag that cannot be read is the answer (Err),
/// so a delete never leaves a tag serving a manifest it removed. Each candidate tag
/// is then locked and re-read under the lock, and only deleted if it *still* hashes
/// to `digest`, so a concurrent re-tag is never clobbered.
async fn delete_tags_for_digest(
    state: &AppState,
    ns: Option<&str>,
    name: &str,
    local: &str,
    digest: &str,
) -> crate::storage::Result<()> {
    use sha2::Digest as _;

    let resolves_to_digest =
        |data: &Bytes| format!("sha256:{}", hex::encode(sha2::Sha256::digest(data))) == digest;
    // Every tag resolved before anything is deleted: an unreadable one stops the delete here.
    for tag in tags_resolving_to(state, ns, name, local, digest).await? {
        let (key, _) = manifest_keys(ns, name, local, &tag);
        // Serialize with put_manifest on this tag.
        let lock = state.publish_lock(&key);
        let _guard = lock.lock().await;
        // Re-read under the lock, as a read resolves the tag (a recorded push first); only delete if
        // it STILL resolves to `digest`.
        match resolve_manifest(state, ns, name, local, &tag, None, true).await? {
            Some((data, _)) if resolves_to_digest(&data) => {}
            _ => continue,
        }
        let _ = delete_manifest_and_meta(state, ns, name, local, &tag).await;
        tracing::info!(
            name = %name, tag = %tag, digest = %digest,
            "Docker tag removed because its manifest was deleted by digest (#658)"
        );
    }
    Ok(())
}

async fn delete_manifest(
    State(state): State<AppState>,
    Path((name, reference)): Path<(String, String)>,
    actor: &str,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let ns = c.namespace;
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_docker_reference(&reference) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    let (key, _) = manifest_keys(ns.as_deref(), &name, &local, &reference);

    // Serialize tag delete with put_manifest via publish_lock to prevent
    // concurrent put from updating the tag between our read and delete
    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;

    // If reference is a tag, also delete the digest-keyed copy — unless another tag of the
    // repository still answers with that digest: the copy is theirs too, and a client that
    // resolved the other tag pulls it by digest. `_refs_guard` is held to the end of the
    // handler, so a push of the same digest cannot land between the check and the delete.
    let is_tag = !reference.starts_with("sha256:");
    let _refs_guard = if is_tag {
        // The manifest the tag answers with, as a read resolves it (a recorded push first). A read
        // that fails is the answer: a delete that cannot tell what the tag answers with removes
        // nothing, as a pull of the tag answers 500 — never the tag without its manifest.
        match resolve_manifest(&state, ns.as_deref(), &name, &local, &reference, None, true).await {
            Ok(Some((data, _))) => {
                use sha2::Digest;
                let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&data)));
                let refs_lock = state.publish_lock(&digest_refs_lock_key(&name, &digest));
                let guard = refs_lock.lock_owned().await;
                match tags_resolving_to(&state, ns.as_deref(), &name, &local, &digest).await {
                    Ok(tags) if tags.iter().any(|t| *t != reference) => {
                        tracing::debug!(name = %name, reference = %reference, digest = %digest, "delete: the digest copy stays, another tag answers with it");
                    }
                    // Delete from both namespaced and legacy locations, then the metadata.
                    Ok(_) => {
                        let _ =
                            delete_manifest_and_meta(&state, ns.as_deref(), &name, &local, &digest)
                                .await;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, name = %name, reference = %reference, "delete: reading the other tags of the digest failed; nothing deleted");
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                }
                Some(guard)
            }
            Ok(None) => None,
            Err(e) => {
                tracing::error!(error = %e, name = %name, reference = %reference, "delete: reading what the tag answers with failed; nothing deleted");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    } else {
        // #658: deleting by digest must also drop the tags that resolve to it,
        // so the registry stops serving a tag whose manifest is now gone. A tag
        // that cannot be read stops the delete before anything is removed.
        if let Err(e) =
            delete_tags_for_digest(&state, ns.as_deref(), &name, &local, &reference).await
        {
            tracing::error!(error = %e, name = %name, reference = %reference, "delete by digest: reading the tags failed; nothing deleted");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        None
    };

    // Delete manifest — try namespaced key first, then legacy fallback — then its metadata.
    match delete_manifest_and_meta(&state, ns.as_deref(), &name, &local, &reference).await {
        Ok(()) => {
            state.audit.log(AuditEntry::new(
                "delete",
                actor,
                &format!("{}:{}", repository_of_local(&local), reference),
                "docker",
                "manifest",
            ));
            state.repo_index.invalidate("docker");
            tracing::info!(name = %name, reference = %reference, "Docker manifest deleted");
            StatusCode::ACCEPTED.into_response()
        }
        Err(crate::storage::StorageError::NotFound) => manifest_unknown_response(&name, &reference),
        Err(e) => {
            tracing::error!(error = %e, key = %key, name = %name, reference = %reference, "Failed to delete manifest");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn delete_blob(
    State(state): State<AppState>,
    Path((name, digest)): Path<(String, String)>,
    actor: &str,
) -> Response {
    let c = canonicalize(&name, &state.config.docker);
    if let Some(r) = c.denied_response() {
        return r;
    }
    let ns = c.namespace;
    let name = c.name;
    let local = c.local;
    if let Err(e) = validate_docker_name(&name) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }
    if let Err(e) = validate_digest(&digest) {
        return (StatusCode::BAD_REQUEST, e.to_string()).into_response();
    }

    let (key, legacy_key) = blob_keys(ns.as_deref(), &name, &local, &digest);
    // Under the publish locks `gc::confirm_blob` and the GC sweep take: a copy a client was told
    // exists within `gc.grace_secs` (blob HEAD, mount, a manifest push checking its layers) may
    // be what a manifest about to land references, so the sweep keeps it and so does a delete.
    let lock = state.publish_lock(&key);
    let _guard = lock.lock().await;
    let legacy_lock = (legacy_key != key).then(|| state.publish_lock(&legacy_key));
    let _legacy_guard = match &legacy_lock {
        Some(lock) => Some(lock.lock().await),
        None => None,
    };
    let grace = state.config.gc.grace_secs;
    let refused = || {
        tracing::warn!(name = %name, digest = %digest, "blob delete refused: a push confirmed it within gc.grace_secs");
        (
            StatusCode::CONFLICT,
            Json(json!({
                "errors": [{
                    "code": "DENIED",
                    "message": "blob was confirmed to a push within gc.grace_secs; retry later",
                    "detail": { "digest": digest }
                }]
            })),
        )
            .into_response()
    };
    if crate::gc::recently_confirmed(&key, grace)
        || crate::gc::recently_confirmed(&legacy_key, grace)
    {
        return refused();
    }
    // Both copies go — the namespaced (proxied) one and the bare one a push writes — and the
    // answer is theirs together: deleted if either was there, unknown only if neither was.
    let delete = delete_copies(&state.storage, &key, &legacy_key);
    let deleted = if state.config.gc.enabled {
        // A push in another process confirms in storage (R37): the sweep's handshake first.
        let keys: &[&str] = if legacy_key == key {
            &[&key]
        } else {
            &[&key, &legacy_key]
        };
        match crate::gc::delete_unless_confirmed(&state.storage, keys, grace, delete).await {
            Ok(Some(deleted)) => deleted,
            Ok(None) => return refused(),
            Err(e) => {
                tracing::error!(error = %e, key = %key, name = %name, digest = %digest, "blob delete refused: the GC handshake did not complete, retry later");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
    } else {
        delete.await
    };
    match deleted {
        Ok(()) => {
            state.audit.log(AuditEntry::new(
                "delete",
                actor,
                &format!(
                    "{}@{}",
                    repository_of_local(&local),
                    &digest[..19.min(digest.len())]
                ),
                "docker",
                "blob",
            ));
            state.repo_index.invalidate("docker");
            tracing::info!(name = %name, digest = %digest, "Docker blob deleted");
            StatusCode::ACCEPTED.into_response()
        }
        Err(crate::storage::StorageError::NotFound) => blob_unknown_response(&digest),
        Err(e) => {
            tracing::error!(error = %e, key = %key, name = %name, digest = %digest, "Failed to delete blob");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// ============================================================================

mod pull_stats;
mod upstream;
pub(crate) use pull_stats::*;
pub use upstream::*;

/// Detect manifest media type from its JSON content
/// Build a standard Docker manifest response with Content-Type and Docker-Content-Digest headers.
fn manifest_response(data: impl Into<Bytes>, content_type: String, digest: String) -> Response {
    let body: Bytes = data.into();
    let content_length = body.len().to_string();
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (HeaderName::from_static("docker-content-digest"), digest),
            (header::CONTENT_LENGTH, content_length),
        ],
        body,
    )
        .into_response()
}

/// Extract publish date from Docker manifest `.meta.json` sidecar.
///
/// Docker metadata sidecar stores `push_timestamp` (Unix seconds) when the
/// manifest was first pushed or cached. This is a NORA-side timestamp (not an
/// upstream-supplied date), so it is unaffected by `server.trust_upstream_dates`
/// (#513) — there is no spoofable upstream date on this path.
async fn extract_docker_publish_date(
    storage: &Storage,
    name: &str,
    local: &str,
    reference: &str,
    upstreams_empty: bool,
    ns: Option<&str>,
    bare: &mut BareMeta,
) -> Option<i64> {
    // The .meta.json sidecar (has push_timestamp) — namespaced, then legacy. The legacy (bare) one is
    // read only when no namespaced one exists, and not again when the request already holds it. (A
    // tag a push answers is dated by its record before this is asked: see `get_manifest`.)
    let legacy_meta = manifest_meta_key(None, local, reference);
    let meta = ns.map_or_else(
        || legacy_meta.clone(),
        |ns| manifest_meta_key(Some(ns), name, reference),
    );
    let namespaced = if meta != legacy_meta {
        Some(storage.get(&meta).await)
    } else {
        None
    };
    let read = match namespaced {
        Some(Ok(data)) => Some(data),
        Some(Err(crate::storage::StorageError::NotFound)) | None => {
            if let BareMeta::Unread = bare {
                *bare = BareMeta::Read(read_bare_meta(storage, local, reference).await);
            }
            match bare {
                BareMeta::Read(Ok(Some(data))) => Some(data.clone()),
                _ => None,
            }
        }
        Some(Err(_)) => None,
    };
    if let Some(data) = read {
        if let Ok(meta) = serde_json::from_slice::<ImageMetadata>(&data) {
            if meta.push_timestamp > 0 {
                return Some(meta.push_timestamp as i64);
            }
        }
    }

    // mtime fallback — only for hosted mode (no upstreams configured)
    if upstreams_empty {
        let (key, legacy) = manifest_keys(ns, name, local, reference);
        // Try namespaced first, then legacy
        if let Some(date) = crate::curation::extract_mtime_as_publish_date(storage, &key).await {
            return Some(date);
        }
        if key != legacy {
            return crate::curation::extract_mtime_as_publish_date(storage, &legacy).await;
        }
    }

    None
}

/// Extract metadata from a Docker manifest
/// Handles both single-arch manifests and multi-arch indexes
async fn extract_metadata(manifest: &[u8], storage: &Storage, name: &str) -> ImageMetadata {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let mut metadata = ImageMetadata {
        push_timestamp: now,
        last_pulled: 0,
        downloads: 0,
        ..Default::default()
    };

    let Ok(json) = serde_json::from_slice::<Value>(manifest) else {
        return metadata;
    };

    // Check if this is a manifest list/index (multi-arch)
    if json.get("manifests").is_some() {
        // For multi-arch, extract info from the first platform manifest
        if let Some(manifests) = json.get("manifests").and_then(|m| m.as_array()) {
            // Sum sizes from all platform manifests
            let total_size: u64 = manifests
                .iter()
                .filter_map(|m| m.get("size").and_then(|s| s.as_u64()))
                .sum();
            metadata.size_bytes = total_size;

            // Get OS/arch from first platform (usually linux/amd64)
            if let Some(first) = manifests.first() {
                if let Some(platform) = first.get("platform") {
                    metadata.os = platform
                        .get("os")
                        .and_then(|v| v.as_str())
                        .unwrap_or("multi-arch")
                        .to_string();
                    metadata.arch = platform
                        .get("architecture")
                        .and_then(|v| v.as_str())
                        .unwrap_or("multi")
                        .to_string();
                    metadata.variant = platform
                        .get("variant")
                        .and_then(|v| v.as_str())
                        .map(String::from);
                }
            }
        }
        return metadata;
    }

    // Single-arch manifest - extract layers
    if let Some(layers) = json.get("layers").and_then(|l| l.as_array()) {
        let mut total_size: u64 = 0;
        for layer in layers {
            let digest = layer
                .get("digest")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string();
            let size = layer.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
            total_size += size;
            metadata.layers.push(LayerInfo { digest, size });
        }
        metadata.size_bytes = total_size;
    }

    // Try to get OS/arch from config blob
    if let Some(config) = json.get("config") {
        if let Some(config_digest) = config.get("digest").and_then(|d| d.as_str()) {
            let (os, arch, variant) = get_config_info(storage, name, config_digest).await;
            metadata.os = os;
            metadata.arch = arch;
            metadata.variant = variant;
        }
    }

    // If we couldn't get OS/arch, set defaults
    if metadata.os.is_empty() {
        metadata.os = "unknown".to_string();
    }
    if metadata.arch.is_empty() {
        metadata.arch = "unknown".to_string();
    }

    metadata
}

/// The platform fields of an image config; the rest of the blob is skipped, not built.
#[derive(Deserialize)]
struct ConfigPlatform {
    os: Option<String>,
    architecture: Option<String>,
    variant: Option<String>,
}

/// Get OS/arch information from a config blob. Only a valid digest whose blob is at most
/// [`MAX_CONFIG_BYTES`] is read: push and proxy fill both land here.
async fn get_config_info(
    storage: &Storage,
    name: &str,
    config_digest: &str,
) -> (String, String, Option<String>) {
    let unknown = || ("unknown".to_string(), "unknown".to_string(), None);
    if validate_digest(config_digest).is_err() {
        return unknown();
    }
    let key = blob_key(None, name, config_digest);
    match storage.stat(&key).await {
        Some(meta) if meta.size <= MAX_CONFIG_BYTES => {}
        _ => return unknown(),
    }
    let Ok(data) = storage.get(&key).await else {
        return unknown();
    };
    let Ok(config) = serde_json::from_slice::<ConfigPlatform>(&data) else {
        return unknown();
    };
    (
        config.os.unwrap_or_else(|| "unknown".to_string()),
        config.architecture.unwrap_or_else(|| "unknown".to_string()),
        config.variant,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod index_cost_tests;

/// Review round 4: chunked uploads honour Content-Range and report their status (R4-R08), a
/// refused or session-less finalize (R4-R19), blob DELETE/HEAD answers (R4-R05, R4-R21), a
/// pushed manifest over proxied content (R4-R06) and Range without a full read (R4-P15).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod r4_upload_and_blob_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod stream_spool_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod upstream_resume_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod blob_single_flight_tests;

/// Review round 4, R4-R11: a write is gated on the repository it lands in — the canonical
/// name, after routing — not on the name in the URL.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod r4_write_gate_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod breaker_probe_tests;

#[cfg(test)]
mod upstream_failure_cases;

#[cfg(test)]
mod upstream_failure_edge_cases;

/// A hosted pull's statistics and a re-push write the same metadata file: the pull's write
/// is held after its read, a re-push lands, then the held write is released — the push date
/// curation reads must be the re-push's, not the first push's.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod hosted_pull_stats_and_re_push;

/// Every writer and deleter of a manifest's metadata takes the lock a hosted pull's statistics
/// take: a delete by tag or by digest, a re-push, the legacy key, a mixed-case tag. Each test holds
/// one side between its read and its write while the other runs.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod hosted_pull_stats_every_writer_takes_the_lock;

/// A pull's statistics are recorded only while the manifest it was served from is stored: the
/// statistics task runs at any later point, and after a delete it must not bring the deleted
/// manifest's metadata back.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod hosted_pull_stats_after_a_delete;

/// A manifest and its metadata keep one order: a manifest is written and deleted under its lock
/// and its metadata under the metadata lock taken after it; a manifest goes before its metadata; a
/// pull's statistics take only the metadata lock and write only while the manifest is stored.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod manifest_before_metadata_one_lock_order;

/// Only the metadata section builds a manifest metadata key: `manifest_meta_key` is called, and
/// `.meta.json` written, in no other production function — so every write and delete of a
/// manifest's metadata goes through the helpers that keep the order "manifest, then metadata,
/// manifest lock before metadata lock". A white list, not a list of forbidden forms, which
/// would miss the next form.
#[cfg(test)]
mod only_the_metadata_section_builds_metadata_keys;

/// Review round 4: a tag delete keeps a shared digest copy (R4-R01), tags/list pages and knows
/// an unknown repository (R4-R09), a push stores only a manifest and moves the tag last
/// (R4-R14), an upstream answer is capped and must be a manifest (R4-R15), and one fetch
/// caches under one namespace (R4-R16).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod r4_manifest_and_tag_tests;
