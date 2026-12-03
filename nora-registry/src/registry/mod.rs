// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
// Production code only: tests may seed storage and build a backend. Handlers name no concrete storage backend (clippy.toml).
#![cfg_attr(not(test), deny(clippy::disallowed_types))]

pub(crate) mod ansible;
pub(crate) mod apk;
pub(crate) mod cargo_registry;
pub(crate) mod composer;
mod conan;
pub(crate) mod cpan;
#[cfg(feature = "deb")]
pub(crate) mod deb;
#[cfg(feature = "deb")]
pub(crate) mod deb_proxy;
pub mod docker;
pub mod docker_auth;
mod docker_dates;
pub(crate) mod gems;
pub(crate) mod github;
mod go;
pub(crate) mod hashicorp;
pub(crate) mod helm;
pub(crate) mod hf;
mod maven;
pub(crate) mod npm;
pub(crate) mod nuget;
#[cfg(any(feature = "rpm", feature = "deb"))]
mod os_repo;
pub(crate) mod pub_dart;
pub(crate) mod pypi;
pub(crate) mod range;
pub(crate) mod raw;
#[cfg(feature = "rpm")]
pub(crate) mod rpm;
pub(crate) mod terraform;
mod upstream_dates;

// Cross-registry regression suite for namespace isolation on metadata paths (#732).
#[cfg(test)]
mod artifact_streaming_tests;
#[cfg(test)]
mod ns_isolation_metadata_tests;

pub use ansible::routes as ansible_routes;
pub use apk::routes as apk_routes;
pub(crate) use cargo_registry::canonical_crate_name;
pub use cargo_registry::rebuild_crate_name_records as rebuild_cargo_name_records;
pub use cargo_registry::routes as cargo_routes;
pub use composer::routes as composer_routes;
pub use conan::routes as conan_routes;
pub use cpan::routes as cpan_routes;
#[cfg(feature = "deb")]
pub use deb::routes as deb_routes;
pub use docker::routes as docker_routes;
pub use docker_auth::DockerAuth;
pub use docker_dates::Walks as DockerDateWalks;
pub use gems::routes as gems_routes;
pub use github::routes as github_routes;
pub(crate) use go::is_canonical_go_version;
pub use go::routes as go_routes;
pub use hashicorp::routes as hashicorp_routes;
pub use helm::routes as helm_routes;
pub use hf::routes as hf_routes;
pub use maven::routes as maven_routes;
pub use npm::routes as npm_routes;
pub use upstream_dates::Memo as UpstreamDateMemo;

// Storage-key builders reused by `nora import` so imported keys are
// byte-identical to the keys these handlers serve — GC/retention/UI browse walk
// keys as strings (review R7, contract `import-key-format-equals-handler-key-format`).
pub(crate) use maven::artifact_metadata_lock_key as maven_artifact_metadata_lock_key;
pub(crate) use maven::reconcile_metadata_after_retention as maven_reconcile_metadata_after_retention;
pub(crate) use maven::reconcile_version_metadata_after_retention as maven_reconcile_version_metadata_after_retention;
pub(crate) use maven::storage_key as maven_storage_key;
pub(crate) use maven::MavenVersionFile;
pub use nuget::alias_routes as nuget_alias_routes;
pub use nuget::routes as nuget_routes;
pub(crate) use nuget::HostedIndex as NugetHostedIndex;
pub(crate) use nuget::{
    imported_package as nuget_imported_package, package_key as nuget_package_key,
    ImportedPackageError as NugetImportedPackageError,
};
pub use pub_dart::routes as pub_dart_routes;
pub use pypi::routes as pypi_routes;
pub(crate) use pypi::{
    claim_imported_project as pypi_claim_imported_project, own_file_key as pypi_own_file_key,
    record_own_file as pypi_record_own_file, record_stored_file as pypi_record_stored_file,
    storage_key as pypi_storage_key, OWN_PREFIX as PYPI_OWN_PREFIX,
};
// Retention retires a PyPI file's hash markers together with the file.
pub(crate) use pypi::HASH_MARKER_PREFIX as PYPI_HASH_MARKER_PREFIX;
// Retention and the repo index tell distribution files from sidecars and group releases.
pub(crate) use pypi::is_valid_pypi_filename as is_pypi_dist_filename;
pub(crate) use pypi::version_from_filename as pypi_version_from_filename;
pub use raw::routes as raw_routes;
pub(crate) use raw::storage_key as raw_storage_key;
#[cfg(feature = "rpm")]
pub use rpm::routes as rpm_routes;
pub use terraform::routes as terraform_routes;

use crate::circuit_breaker::{BreakerScope, CircuitBreakerRegistry};
use crate::config::UpstreamAuth;
use crate::metrics::{UPSTREAM_POLICY_BLOCKED_TOTAL, UPSTREAM_REQUEST_DURATION};
use crate::AppState;
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use std::time::{Duration, Instant};

/// The body of a publish handler that needs it whole in memory (npm, Maven, Cargo, Composer,
/// deb, rpm), capped at `server.publish_body_limit_mb` instead of the global
/// `body_limit_mb` that streamed Docker uploads need. A bigger body is a 413 as soon
/// as the cap is crossed, before it is buffered whole. All of them together hold at most
/// `server.publish_inflight_mb` (A072): one that would pass it is a 503 as its body
/// arrives, and one that sends nothing for [`PUBLISH_BODY_IDLE`] is a 408.
pub(crate) struct PublishBody(pub Bytes);

/// In-memory budget of the buffered publish bodies, one permit per MiB; `None` = none.
pub(crate) type PublishBudget = Option<std::sync::Arc<tokio::sync::Semaphore>>;

pub(crate) fn publish_budget(config: &crate::config::Config) -> PublishBudget {
    let mib = config
        .server
        .publish_inflight_mb
        .min(tokio::sync::Semaphore::MAX_PERMITS as u64);
    (mib > 0).then(|| std::sync::Arc::new(tokio::sync::Semaphore::new(mib as usize)))
}

/// How long a publish body may send nothing before the publish is refused.
const PUBLISH_BODY_IDLE: Duration = Duration::from_secs(60);

/// A buffered publish body and its budget permits, returned when its last clone drops.
struct BudgetedBody {
    bytes: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl AsRef<[u8]> for BudgetedBody {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl PublishBody {
    /// Read `body` whole under the publish cap and the in-flight budget. Handlers that
    /// decide on the URL first (namespace scope) take the raw body and call this after.
    pub(crate) async fn read(
        state: &AppState,
        registry: &str,
        body: Body,
    ) -> Result<Self, Response> {
        let server = &state.config.server;
        let mut cap = server.publish_body_limit();
        if server.publish_inflight_mb > 0 {
            // A body bigger than the whole budget could never pass: a 413, not a 503.
            cap = cap.min((server.publish_inflight_mb as usize).saturating_mul(MIB as usize));
        }
        let too_large = || {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("Publish body too large. Max size: {cap} bytes"),
            )
                .into_response()
        };
        let mut stream = body.into_data_stream();
        let mut buf = Vec::new();
        let mut held: Option<tokio::sync::OwnedSemaphorePermit> = None;
        loop {
            let chunk = match tokio::time::timeout(PUBLISH_BODY_IDLE, stream.next()).await {
                Err(_) => {
                    return Err(
                        (StatusCode::REQUEST_TIMEOUT, "Publish body stalled").into_response()
                    )
                }
                Ok(None) => break,
                // As before: a body the length limit or the client cut short is refused.
                Ok(Some(Err(_))) => return Err(too_large()),
                Ok(Some(Ok(chunk))) => chunk,
            };
            let len = buf.len() + chunk.len();
            if len > cap {
                return Err(too_large());
            }
            if len > buf.capacity() {
                // The permits cover the allocation, not only the bytes in it: grow by doubling
                // within the cap, or to exactly what is needed when the budget is short.
                let doubled = len.max(buf.capacity() * 2).min(cap);
                let mut target = doubled;
                if let Some(permits) = &state.publish_budget {
                    let have = held.as_ref().map_or(0, |p| p.num_permits());
                    let acquire = |bytes: usize| {
                        let need = (bytes as u64).div_ceil(MIB) as usize;
                        std::sync::Arc::clone(permits)
                            .try_acquire_many_owned(need.saturating_sub(have) as u32)
                    };
                    let more = match acquire(doubled) {
                        Ok(more) => more,
                        Err(_) => {
                            target = len;
                            let Ok(more) = acquire(len) else {
                                tracing::warn!(
                                    registry,
                                    "publish refused: in-flight body budget full"
                                );
                                crate::metrics::SPOOL_FAILURES
                                    .with_label_values(&[registry, "publish_busy"])
                                    .inc();
                                return Err((
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    [(header::RETRY_AFTER, "10")],
                                    "Too many publishes in progress, retry later",
                                )
                                    .into_response());
                            };
                            more
                        }
                    };
                    match &mut held {
                        Some(h) => h.merge(more),
                        None => held = Some(more),
                    }
                }
                buf.reserve_exact(target - buf.len());
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Self(match held {
            Some(permit) => {
                debug_assert!(buf.capacity() as u64 <= permit.num_permits() as u64 * MIB);
                Bytes::from_owner(BudgetedBody {
                    bytes: buf,
                    _permit: permit,
                })
            }
            None => Bytes::from(buf),
        }))
    }
}

impl axum::extract::FromRequest<AppState> for PublishBody {
    type Rejection = Response;

    async fn from_request(req: axum::extract::Request, state: &AppState) -> Result<Self, Response> {
        let registry = req.uri().path().split('/').nth(1).unwrap_or("").to_owned();
        Self::read(state, &registry, req.into_body()).await
    }
}

/// Remove the files directly in `dir` whose last write is at least `max_age` ago.
///
/// For the dedicated temp directories of streamed uploads and proxy fetches: a
/// transfer in progress keeps writing its file, so it never gets that old, while a
/// file orphaned by a crash (SIGKILL, OOM) or a failed commit stops changing and is
/// reaped. A missing directory is not an error. Returns how many files were removed.
pub(crate) fn remove_stale_temp_files(dir: &std::path::Path, max_age: Duration) -> u64 {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(e) => {
            tracing::warn!(path = %dir.display(), error = %e, "Failed to read temp directory for cleanup");
            return 0;
        }
    };
    let mut removed = 0u64;
    for entry in entries.flatten() {
        let is_stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= max_age);
        if is_stale && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 405 Method Not Allowed with `Allow` header (RFC 9110 §15.5.6).
pub(crate) fn method_not_allowed(allow: &'static str) -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, allow)]).into_response()
}

/// How many JSON sidecars an index rebuild fetches from storage at once.
/// The rpm/deb rebuild runs inside every publish request; sequential reads
/// made each PUT O(repo size) in storage round-trips (~2 min per upload at
/// ~1.7k packages on GCS).
const SIDECAR_READ_CONCURRENCY: usize = 32;

#[cfg(any(feature = "rpm", feature = "deb"))]
/// Read and parse every JSON sidecar under `prefix`, fetching concurrently.
///
/// Returns records in arbitrary order — callers sort for deterministic
/// index output, so ordering here is free to follow fetch completion.
pub(crate) async fn read_json_sidecars<T: serde::de::DeserializeOwned>(
    storage: &crate::storage::Storage,
    prefix: &str,
) -> Result<Vec<T>, String> {
    use futures::TryStreamExt;
    let keys = storage
        .list(prefix)
        .await
        .map_err(|e| format!("list sidecars: {e}"))?;
    futures::stream::iter(keys)
        .map(|key| async move {
            let data = storage
                .get(&key)
                .await
                .map_err(|e| format!("read sidecar {key}: {e}"))?;
            serde_json::from_slice::<T>(&data).map_err(|e| format!("parse sidecar {key}: {e}"))
        })
        .buffer_unordered(SIDECAR_READ_CONCURRENCY)
        .try_collect()
        .await
}

/// Read every key under `prefix` concurrently, returning each key and its bytes.
///
/// [`read_json_sidecars`] drops the key and parses each record; a packument rebuild keeps the
/// key, which *is* the version or the tag. A key that cannot be read fails the whole read with
/// that key and its error — leaving it out would assemble a document without it, and a tag left
/// out of a packument moves `latest` — while a key gone since the listing is passed over. Same
/// concurrency, same reason: on an object store each read is a network round-trip, and a package
/// with a few thousand versions paid them one at a time.
pub(crate) async fn read_keyed_blobs(
    storage: &crate::storage::Storage,
    prefix: &str,
) -> Result<Vec<(String, axum::body::Bytes)>, (String, crate::storage::StorageError)> {
    use futures::TryStreamExt;
    let keys = storage
        .list(prefix)
        .await
        .map_err(|e| (prefix.to_string(), e))?;
    let read: Vec<Option<(String, axum::body::Bytes)>> = futures::stream::iter(keys)
        .map(|key| async move {
            match storage.get(&key).await {
                Ok(data) => Ok(Some((key, data))),
                Err(crate::storage::StorageError::NotFound) => Ok(None),
                Err(e) => Err((key, e)),
            }
        })
        .buffer_unordered(SIDECAR_READ_CONCURRENCY)
        .try_collect()
        .await?;
    Ok(read.into_iter().flatten().collect())
}

#[cfg(any(feature = "rpm", feature = "deb"))]
/// 409 for a write against a pull-through repo (rpm/deb `proxies` entry) —
/// its content mirrors the upstream; local publish/delete/reindex would
/// diverge from (and be clobbered by) the next upstream metadata refresh.
pub(crate) fn proxied_repo_conflict() -> Response {
    (
        StatusCode::CONFLICT,
        "Repository is a pull-through proxy (read-only)",
    )
        .into_response()
}

pub(crate) use nora_registry::upstream_url::ends as upstream_url_ends;

/// Build NORA base URL from config (for URL rewriting).
///
/// Thin wrapper over [`ServerConfig::public_base_url`] — the single source of
/// truth for client-facing URLs.
pub(crate) fn nora_base_url(state: &AppState) -> String {
    state.config.server.public_base_url()
}

#[derive(Debug, Clone)]
pub(crate) enum ProxyError {
    NotFound,
    Upstream(u16),
    // The messages and the status below are read through `Debug` only, in the logs.
    Network(#[allow(dead_code)] String),
    CircuitOpen(String),
    /// The request (connect, headers or body) exceeded its timeout.
    Timeout(#[allow(dead_code)] String),
    /// Upstream answered 429 (or a 403 that says it is a rate limit) to a fetch that does not
    /// keep a rate-limit window; carries its `Retry-After` value, if any. Answered 503 +
    /// `Retry-After` (fork). Upstream's windowed 429 (#1191) is `RateLimited`.
    Throttled(Option<String>),
    /// Upstream answered 401/403: a credential or policy refusal, not a missing artifact.
    /// With the reason its body gives, when it is a JSON error with a `message`
    /// (GitHub's API: `message` and `documentation_url`).
    Denied(#[allow(dead_code)] u16, Option<String>),
    /// The body could not be spooled locally: nora's own disk or budget, not upstream.
    Spool(SpoolError),
    /// The upstream answered and would not let NORA in: it refused the credential configured
    /// for it, or asked for one and none is configured (#1196). Alive, not down.
    CredentialsRefused,
    /// The upstream answered 429, or is still inside the window of an earlier 429: alive, said
    /// nothing about the artifact, and may be asked again at `until`, `retry_after` seconds from
    /// when the error was made (#1191). A miss answers from `until` (#1339).
    RateLimited {
        key: String,
        /// What the upstream said; answers are made from `until` (read by tests).
        #[cfg_attr(not(test), allow(dead_code))]
        retry_after: u64,
        until: tokio::time::Instant,
    },
}

/// Classify a transport-level reqwest failure.
fn transport_error(e: reqwest::Error) -> ProxyError {
    if e.is_timeout() {
        ProxyError::Timeout(e.to_string())
    } else {
        ProxyError::Network(e.to_string())
    }
}

/// Classify an upstream 4xx. Only a plain 4xx (404/410…) means "no such artifact";
/// throttling and auth refusals must not reach clients as a cacheable 404.
/// A 403 is a rate limit (GitHub's API sends its limits that way) only when it says so:
/// a `Retry-After`, or `x-ratelimit-remaining: 0`; any other 403 stays a refusal.
pub(crate) fn upstream_4xx(status: u16, headers: &reqwest::header::HeaderMap) -> ProxyError {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let retry_after = header(reqwest::header::RETRY_AFTER.as_str()).map(str::to_owned);
    let exhausted = header("x-ratelimit-remaining").is_some_and(|v| v.trim() == "0");
    match status {
        429 => ProxyError::Throttled(retry_after),
        403 if retry_after.is_some() || exhausted => {
            ProxyError::Throttled(retry_after.or_else(|| {
                // `x-ratelimit-reset` is the unix second the budget refills.
                let reset: i64 = header("x-ratelimit-reset")?.trim().parse().ok()?;
                Some((reset - crate::datetime::now_unix()).max(1).to_string())
            }))
        }
        401 | 403 => ProxyError::Denied(status, None),
        _ => ProxyError::NotFound,
    }
}

/// The reason a 401/403 body gives, read up to 4 KiB: a JSON error's `message`, with its
/// `documentation_url` (GitHub: an organisation's IP allow list, SSO, a token's reach).
/// `None` for any other body. The body is the upstream's; it never holds our credential.
async fn denied_reason(mut response: reqwest::Response) -> Option<String> {
    let mut body = Vec::new();
    while body.len() < 4096 {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = 4096 - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            _ => break,
        }
    }
    let doc: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let message: String = doc["message"].as_str()?.chars().take(300).collect();
    Some(match doc["documentation_url"].as_str() {
        Some(url) => format!("{message} ({url})"),
        None => message,
    })
}

/// Client response for an upstream fetch that failed with nothing cached to fall
/// back on. Only an upstream not-found is a 404: NuGet, npm and pip treat 404 as
/// "package does not exist" and do not retry, while they retry 502/503/504.
pub(crate) fn proxy_error_response(registry: &str, url: &str, err: &ProxyError) -> Response {
    let status = match err {
        ProxyError::NotFound => return StatusCode::NOT_FOUND.into_response(),
        ProxyError::CircuitOpen(reg) => return circuit_open_response(reg),
        ProxyError::Spool(e) => return e.response(registry),
        // #1191: answered as a miss of that upstream is, 429 with its Retry-After.
        ProxyError::RateLimited { .. } => return UpstreamMiss::of(err).response(registry, url),
        ProxyError::Throttled(retry_after) => {
            tracing::warn!(
                registry,
                url,
                ?retry_after,
                "upstream rate-limited the request, returning 503"
            );
            let value = retry_after
                .as_deref()
                .and_then(|v| HeaderValue::from_str(v).ok())
                .unwrap_or_else(|| HeaderValue::from_static("30"));
            // The body follows #1335's wording and names no upstream; an HTTP-date Retry-After
            // is not spelled out in it.
            let body = match value.to_str().ok().and_then(|v| v.trim().parse().ok()) {
                Some(secs) => rate_limited_body(secs),
                None => RATE_LIMITED_BODY.to_string(),
            };
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, value)],
                body,
            )
                .into_response();
        }
        ProxyError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
        ProxyError::Denied(..)
        | ProxyError::CredentialsRefused
        | ProxyError::Upstream(_)
        | ProxyError::Network(_) => StatusCode::BAD_GATEWAY,
    };
    tracing::warn!(registry, url, error = ?err, status = status.as_u16(), "upstream fetch failed");
    status.into_response()
}

/// Outcome of a cache read on a proxy path: `Ok(Some)` hit, `Ok(None)` go upstream,
/// `Err` respond now. A storage fault is a retryable 503, never a 404; a cached
/// object failing its pin is refetched, except for an internal (never proxied) name.
#[allow(clippy::result_large_err)] // the Err is the response returned at once
pub(crate) fn cache_read<T>(
    result: crate::storage::Result<T>,
    registry: &str,
    key: &str,
    internal: bool,
) -> Result<Option<T>, Response> {
    use crate::storage::StorageError;
    match result {
        Ok(v) => Ok(Some(v)),
        Err(StorageError::NotFound) => Ok(None),
        Err(StorageError::IntegrityViolation) => {
            tracing::warn!(registry, key, "cached object failed integrity verification");
            if internal {
                Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
            } else {
                Ok(None)
            }
        }
        Err(e) => {
            tracing::warn!(registry, key, error = %e, "cache read failed, returning 503");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, HeaderValue::from_static("10"))],
                "storage temporarily unavailable",
            )
                .into_response())
        }
    }
}

/// The `Authorization` value for an upstream request, built before the breaker is
/// consulted: a credential that cannot be a header is a configuration fault, not an
/// upstream outage, so it must neither reach the wire nor count toward opening the
/// breaker. Config loading rejects such tokens first (#1055); this is the backstop.
fn upstream_auth_header(
    auth: Option<UpstreamAuth<'_>>,
) -> Result<Option<reqwest::header::HeaderValue>, ProxyError> {
    auth.map(UpstreamAuth::header_value)
        .transpose()
        // `InvalidHeaderValue` displays a fixed text, never the header bytes — the
        // token cannot leak into the error (http 1.5 `header/value.rs`).
        .map_err(|e| ProxyError::Network(format!("upstream credential rejected: {e}")))
}

/// What the upstreams of a cold miss said, to answer it once every upstream was asked. A
/// miss is "not found" only when an upstream said so; when every upstream failed (5xx after
/// the retry, unreachable, breaker open) it is a gateway failure: a client that records a
/// 404 as "this artifact does not exist" (Maven) must not learn that from an outage.
/// One upstream answering "not found" decides 404 while another failed, as a group
/// repository skips a member that is down; with no upstream configured it is 404. An upstream
/// that refused NORA's credentials did not say "not found" either: it fails the miss like an
/// outage, and the answer says which it was (#1196). An upstream skipped for its open breaker
/// was not asked: with no answer from another upstream the miss is the 503 an open breaker is,
/// with `Retry-After` (#1198). An upstream whose body NORA itself could not take (over the size
/// cap, spool busy or failing) has the artifact: that miss is the spool's answer, never a 404
/// another upstream's "not found" decides (a 641 MB Maven jar was a 404). Otherwise an upstream
/// that rate-limited NORA may have the artifact and can be asked again soon: that decides the
/// miss over every other answer, as a 429 with the shortest `Retry-After` among them, since
/// clients retry a 429 and not a 5xx (#1191).
#[derive(Debug, Default)]
pub(crate) struct UpstreamMiss {
    not_found: bool,
    failed: bool,
    refused: bool,
    /// The first upstream body NORA refused (size cap, spool budget, local disk).
    spool: Option<SpoolError>,
    /// The breaker key of the first upstream skipped for its open breaker.
    open: Option<String>,
    /// `upstream: answer` of each upstream asked through [`Self::record_from`], for the log.
    answers: Vec<String>,
    /// The rate-limited upstreams and the end of each one's window (the latest seen for a key);
    /// the miss answers with the one that ends first, at the time it answers (#1339).
    limited: Vec<(String, tokio::time::Instant)>,
}

impl UpstreamMiss {
    /// The miss of a format with a single upstream, from its one answer.
    pub(crate) fn of(e: &ProxyError) -> Self {
        let mut miss = Self::default();
        miss.record(e);
        miss
    }

    /// Record one upstream's answer. Any 4xx is an answer, even where a fetch reports it as
    /// `Upstream(4xx)` rather than `NotFound` (Docker manifests); 5xx and network errors are
    /// failures; a refused credential and an open breaker are kinds of their own.
    /// [`Self::record`], keeping `upstream`'s answer for the miss's log line.
    pub(crate) fn record_from(&mut self, upstream: &str, e: &ProxyError) {
        self.answers.push(format!("{upstream}: {e:?}"));
        self.record(e);
    }

    pub(crate) fn record(&mut self, e: &ProxyError) {
        match e {
            ProxyError::NotFound => self.not_found = true,
            ProxyError::Upstream(code) if (400..500).contains(code) => self.not_found = true,
            ProxyError::Spool(e) => {
                self.spool.get_or_insert_with(|| e.clone());
            }
            // Throttling, auth refusals and timeouts are never "not found".
            ProxyError::Upstream(_)
            | ProxyError::Network(_)
            | ProxyError::Timeout(_)
            | ProxyError::Throttled(_)
            | ProxyError::Denied(..) => self.failed = true,
            ProxyError::CredentialsRefused => self.refused = true,
            ProxyError::CircuitOpen(key) => {
                self.open.get_or_insert_with(|| key.clone());
            }
            ProxyError::RateLimited { key, until, .. } => self.limit(key, *until),
        }
    }

    /// Record the end of `key`'s window: for one upstream the latest (a window only grows).
    fn limit(&mut self, key: &str, until: tokio::time::Instant) {
        match self.limited.iter_mut().find(|(k, _)| k == key) {
            Some((_, held)) => *held = (*held).max(until),
            None => self.limited.push((key.to_string(), until)),
        }
    }

    /// Fold in one upstream that was asked under several names (Docker's `library/` fallback
    /// asks it for `alpine` and `library/alpine`): it said "not found" only if it failed
    /// under none of them, since a 4xx for one name says nothing about the other.
    pub(crate) fn record_upstream(&mut self, asked: &UpstreamMiss) {
        self.answers.extend(asked.answers.iter().cloned());
        if self.spool.is_none() {
            self.spool.clone_from(&asked.spool);
        }
        // A rate limit under one name is no "not found" for the other either (#1191).
        for (key, until) in &asked.limited {
            self.limit(key, *until);
        }
        if asked.failed || asked.refused || asked.open.is_some() {
            self.failed |= asked.failed;
            self.refused |= asked.refused;
            if self.open.is_none() {
                self.open.clone_from(&asked.open);
            }
        } else if asked.not_found && asked.limited.is_empty() {
            self.not_found = true;
        }
    }

    /// The status for the miss: the spool's ([`SpoolError::response`]: 507 over NORA's size cap
    /// `server.proxy_max_buffered_mb` / `proxy_max_artifact_mb` or a full volume, 503 busy, 500)
    /// when NORA refused an upstream's body; else 429 when an upstream rate-limited NORA; else
    /// 404 when an upstream said "not found" or none was asked; otherwise 503 when one was
    /// skipped for its open breaker, 502 when every one failed or refused NORA's credentials.
    pub(crate) fn status(&self) -> StatusCode {
        if let Some(e) = &self.spool {
            e.status()
        } else if !self.limited.is_empty() {
            StatusCode::TOO_MANY_REQUESTS
        } else if self.not_found {
            StatusCode::NOT_FOUND
        } else if self.open.is_some() {
            StatusCode::SERVICE_UNAVAILABLE
        } else if self.failed || self.refused {
            StatusCode::BAD_GATEWAY
        } else {
            StatusCode::NOT_FOUND
        }
    }

    /// Whether no upstream answered at all: every one asked failed (5xx, unreachable, timed out)
    /// or was skipped for its open breaker, and none said "not found", refused NORA's credentials
    /// or rate-limited it. The miss is then an outage, and says nothing of the artifact.
    pub(crate) fn unanswered(&self) -> bool {
        (self.failed || self.open.is_some())
            && !self.not_found
            && !self.refused
            && self.limited.is_empty()
    }

    /// Whether an upstream rate-limited NORA and every other one asked said "not found": none
    /// failed, was skipped for its open breaker or refused NORA's credentials (#1332). Such a
    /// miss is a rate limit alone, which no other kind of failure hides.
    pub(crate) fn only_rate_limited(&self) -> bool {
        !self.limited.is_empty() && !self.failed && !self.refused && self.open.is_none()
    }

    /// Whether every upstream asked said "not found", and none failed, was skipped for its open
    /// breaker, refused NORA's credentials or rate-limited it: a miss that is safe to remember,
    /// since no upstream that may hold the artifact went unasked or unanswered (#1192).
    pub(crate) fn all_not_found(&self) -> bool {
        self.not_found
            && !self.failed
            && !self.refused
            && self.open.is_none()
            && self.limited.is_empty()
    }

    /// The breaker key of the first upstream skipped for its open breaker, when that made the
    /// miss a 503.
    pub(crate) fn open_key(&self) -> Option<&str> {
        self.open
            .as_deref()
            .filter(|_| self.spool.is_none() && self.status() == StatusCode::SERVICE_UNAVAILABLE)
    }

    /// Whether the miss is a 502 at least one of whose upstreams refused NORA's credentials.
    pub(crate) fn credentials_refused(&self) -> bool {
        self.refused && self.status() == StatusCode::BAD_GATEWAY
    }

    /// The rate-limited upstream that made the miss a 429, and the seconds left of its window
    /// now: of several, the one whose window ends first (#1339). Read once per answer: two reads
    /// across a second boundary differ.
    pub(crate) fn rate_limited(&self) -> Option<(&str, u64)> {
        if self.status() != StatusCode::TOO_MANY_REQUESTS {
            return None;
        }
        let now = tokio::time::Instant::now();
        self.limited
            .iter()
            .min_by_key(|(_, until)| *until)
            .map(|(key, until)| (key.as_str(), crate::circuit_breaker::secs_left(*until, now)))
    }

    /// The response for the miss, logging a gateway failure for the operator.
    pub(crate) fn response(&self, registry: &str, path: &str) -> Response {
        if let Some((key, secs)) = self.rate_limited() {
            tracing::warn!(
                registry,
                path,
                upstream = key,
                retry_after = secs,
                "an upstream rate-limited NORA and none served the request, returning 429"
            );
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, secs.to_string())],
                rate_limited_body(secs),
            )
                .into_response();
        }
        let status = self.status();
        // Every miss leaves a line with what each upstream answered (debug alone hid the
        // 641 MB jar's 404).
        tracing::warn!(
            registry,
            path,
            status = status.as_u16(),
            answers = ?self.answers,
            "proxy miss"
        );
        if let Some(e) = &self.spool {
            return e.response(registry);
        }
        if let (StatusCode::SERVICE_UNAVAILABLE, Some(key)) = (status, &self.open) {
            tracing::warn!(
                registry,
                path,
                breaker = %key,
                "no upstream answered and one was skipped for its open circuit breaker, returning 503"
            );
            return circuit_open_response(registry);
        }
        if self.credentials_refused() {
            tracing::warn!(
                registry,
                path,
                "an upstream refused NORA's credentials and none answered, returning 502"
            );
        } else if status == StatusCode::BAD_GATEWAY {
            tracing::warn!(registry, path, "every upstream failed, returning 502");
        }
        status.into_response()
    }
}

/// A read of a stored copy split into what it found and why it failed: `(Some, None)` the copy,
/// `(None, None)` nothing stored there, `(None, Some)` the store failed and says nothing either
/// way. A cache read may treat the last two alike; a package served only from local copies may
/// not (see [`local_copy_unreadable`]).
pub(crate) fn cached_read<T>(
    read: Result<T, crate::storage::StorageError>,
) -> (Option<T>, Option<crate::storage::StorageError>) {
    match read {
        Ok(found) => (Some(found), None),
        Err(crate::storage::StorageError::NotFound) => (None, None),
        Err(e) => (None, Some(e)),
    }
}

/// What the `.sha256` sidecar written beside a cached copy says of the copy's bytes.
pub(crate) enum Sidecar {
    /// It names these bytes, or none was written (a copy cached before sidecars were, or whose
    /// sidecar write failed): nothing contradicts the copy.
    Holds,
    /// It names other bytes: the copy is not the one cached.
    Differs { expected: String, computed: String },
    /// The store could not read it: the copy cannot be checked, and is not served unchecked. A
    /// copy NORA owns is unavailable; a proxied one is fetched again, as on a cache miss.
    Unreadable(crate::storage::StorageError),
}

/// Check the cached copy `data` of `key` against the `.sha256` sidecar written beside it.
pub(crate) async fn check_sidecar(storage: &crate::Storage, key: &str, data: &[u8]) -> Sidecar {
    use sha2::Digest;
    check_sidecar_digest(storage, key, || hex::encode(sha2::Sha256::digest(data))).await
}

/// [`check_sidecar`] for a copy whose lowercase hex SHA-256 the caller can give
/// (`computed` runs only when there is a sidecar to compare with).
pub(crate) async fn check_sidecar_digest(
    storage: &crate::Storage,
    key: &str,
    computed: impl FnOnce() -> String,
) -> Sidecar {
    match storage.get(&format!("{key}.sha256")).await {
        Ok(stored) => {
            let computed = computed();
            let expected = String::from_utf8_lossy(&stored).into_owned();
            if computed == expected {
                Sidecar::Holds
            } else {
                Sidecar::Differs { expected, computed }
            }
        }
        Err(crate::storage::StorageError::NotFound) => Sidecar::Holds,
        Err(e) => Sidecar::Unreadable(e),
    }
}

/// Whether anything reads the release date of a proxied download of `rt`: the running curation's
/// release-age rule (global or `rt`'s own), or the quarantine of `rt` when upstream dates are
/// trusted — only a trusted date seeds its first-seen. A format asks an upstream for a date only
/// when this holds.
pub(crate) fn release_date_read(state: &AppState, rt: crate::registry_type::RegistryType) -> bool {
    state.curation().curation_engine.reads_release_date(rt)
        || (state.config.server.trust_upstream_dates
            && state.config.quarantine_mode_for(rt)
                != crate::digest_quarantine::QuarantineMode::Off)
}

/// 503 for a package served only from local copies (one in an internal namespace) whose copy the
/// store could not be asked about. The package is unavailable, not absent: a 403 or a 404 here
/// sends a client with several feeds to look for the name in the next one.
pub(crate) fn storage_unavailable(registry: &str, key: &str) -> Response {
    tracing::warn!(
        registry,
        key,
        "storage cannot be read for a package served only from local copies, returning 503"
    );
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("retry-after", "30")],
        "storage temporarily unavailable",
    )
        .into_response()
}

/// The answer for a package served only from local copies when the store failed to read its copy
/// at `key`: 500 for a copy that failed its integrity check, else [`storage_unavailable`].
pub(crate) fn local_copy_unreadable(
    registry: &str,
    key: &str,
    error: &crate::storage::StorageError,
) -> Response {
    if matches!(error, crate::storage::StorageError::IntegrityViolation) {
        tracing::error!(registry, key, "stored copy failed its integrity check");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "stored copy failed its integrity check",
        )
            .into_response();
    }
    tracing::warn!(registry, key, error = %error, "storage read failed");
    storage_unavailable(registry, key)
}

/// 503 response for circuit breaker open state with Retry-After header. The body does not name
/// the upstream: its address (a private mirror's host) is the operator's, and goes to the log
/// only (#1335).
pub(crate) fn circuit_open_response(key: &str) -> Response {
    tracing::debug!(upstream = key, "circuit breaker open, returning 503");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("retry-after", "30")],
        CIRCUIT_OPEN_BODY,
    )
        .into_response()
}

/// The body of a 503 for an open breaker.
pub(crate) const CIRCUIT_OPEN_BODY: &str = "upstream temporarily unavailable";

/// The body of a 429 for a rate-limited upstream: what to do and when, without the upstream's
/// address (#1335).
pub(crate) fn rate_limited_body(secs: u64) -> String {
    format!("upstream is rate-limiting NORA, retry after {secs} seconds")
}

/// [`rate_limited_body`] when the wait is not a number of seconds (fork: a `Retry-After` date).
pub(crate) const RATE_LIMITED_BODY: &str =
    "upstream is rate-limiting NORA, retry after the Retry-After interval";

/// Detect a policy/geo block signature on an upstream 4xx response, returning a
/// bounded reason label (low metric cardinality) or `None` for a genuine 4xx.
///
/// Currently keys off `x-amzn-waf-reason`, which AWS CloudFront + WAF sets when a
/// rule blocks a request — a trade-control/geo rule returns it as a 404 that is
/// otherwise indistinguishable from a not-found (#881). More signatures can be
/// added here without touching the call site.
fn policy_block_reason(headers: &reqwest::header::HeaderMap) -> Option<&'static str> {
    let reason = headers.get("x-amzn-waf-reason")?;
    let is_geo = reason
        .to_str()
        .map(|v| v.eq_ignore_ascii_case("geo"))
        .unwrap_or(false);
    Some(if is_geo { "geo" } else { "waf" })
}

/// Where a redirect the client handed back unfollowed points, resolved against the URL that
/// answered: `None` for one pointing nowhere readable.
fn unfollowed_redirect(response: &reqwest::Response) -> Option<reqwest::Url> {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| response.url().join(v).ok())
}

/// Core fetch logic with retry. Callers provide a response extractor.
///
/// `timeout` bounds each attempt from connect to the end of the body, or, with
/// `headers_only`, to the response headers: the extractor then reads the body
/// under its own idle timeout, so a large artifact is bounded by progress, not by
/// `timeout` x bandwidth (R2-39).
#[allow(clippy::too_many_arguments)]
async fn proxy_fetch_core<T, F, Fut>(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    headers_only: bool,
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    extract: F,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<T, ProxyError>
where
    F: Fn(reqwest::Response) -> Fut + Copy,
    Fut: std::future::Future<Output = Result<T, ProxyError>>,
{
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, On429::NotFound),
        headers_only,
        auth,
        extra_headers,
        (extract, |_: &reqwest::Response| None),
        (cb, scope.into()),
        false,
    )
    .await
}

/// What an upstream `429` is to the caller of the plain fetch (#1325).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum On429 {
    /// A "not found", like any other 4xx: the caller answers it as missing (the 1.4.8 behaviour,
    /// kept for every format not yet moved).
    NotFound,
    /// A rate limit: the upstream's window is recorded, every attempt checks it first, and the
    /// caller's miss answers `429` with `Retry-After`.
    RateLimited,
}

/// Whether an upstream request that failed — a 5xx, a network error, a timeout — is sent once
/// more, a second later, before the caller gets the failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retry {
    /// Sent once more: the caller has nothing else to answer with.
    Once,
    /// Not sent again: the caller answers from a stored copy when the upstream fails, and a
    /// second attempt would hold that answer back by another timeout (#1230).
    Never,
}

impl Retry {
    /// [`Retry::Never`] for a caller that falls back to a stored copy when the upstream fails,
    /// [`Retry::Once`] for one that has nothing to fall back to.
    pub(crate) fn unless_fallback(fallback: bool) -> Self {
        if fallback {
            Retry::Never
        } else {
            Retry::Once
        }
    }

    /// How many times a request is sent at most.
    fn attempts(self) -> u32 {
        match self {
            Retry::Once => 2,
            Retry::Never => 1,
        }
    }
}

/// [`proxy_fetch_core`] reading a response with `(extract, redirected)`: a redirect handed back
/// unfollowed is answered by `redirected` when it makes something of it, else an `Upstream`
/// error of its status.
#[allow(clippy::too_many_arguments)]
async fn proxy_fetch_core_with<T, F, Fut, R>(
    client: &reqwest::Client,
    url: &str,
    (timeout, retry, on_429): (Duration, Retry, On429),
    headers_only: bool,
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    reading: (F, R),
    breaker: (&CircuitBreakerRegistry, BreakerScope<'_>),
    only_404: bool,
) -> Result<T, ProxyError>
where
    F: Fn(reqwest::Response) -> Fut + Copy,
    Fut: std::future::Future<Output = Result<T, ProxyError>>,
    R: Fn(&reqwest::Response) -> Option<T>,
{
    let auth_header = upstream_auth_header(auth)?;
    proxy_fetch_prepared(
        client,
        url,
        (timeout, retry, on_429),
        headers_only,
        auth_header,
        extra_headers,
        reading,
        breaker,
        only_404,
    )
    .await
}

/// [`proxy_fetch_core_with`] with the `Authorization` value already built: what a fetch
/// that outlives its request (a detached artifact fill) owns instead of the borrowed
/// credential. With `only_404`, a 4xx [`upstream_4xx`] calls not-found is `Upstream(status)`
/// unless it is a 404: a lookup that reads not-found as an answer takes no other 4xx as one.
#[allow(clippy::too_many_arguments)]
async fn proxy_fetch_prepared<T, F, Fut, R>(
    client: &reqwest::Client,
    url: &str,
    (timeout, retry, on_429): (Duration, Retry, On429),
    headers_only: bool,
    auth_header: Option<reqwest::header::HeaderValue>,
    extra_headers: Option<(&str, &str)>,
    (extract, redirected): (F, R),
    (cb, scope): (&CircuitBreakerRegistry, BreakerScope<'_>),
    only_404: bool,
) -> Result<T, ProxyError>
where
    F: Fn(reqwest::Response) -> Fut + Copy,
    Fut: std::future::Future<Output = Result<T, ProxyError>>,
    R: Fn(&reqwest::Response) -> Option<T>,
{
    let registry_str = scope.registry().as_str();
    let cb_key = scope.key();
    let limited = on_429 == On429::RateLimited;
    if limited {
        cb.rate_limits().check(&cb_key)?;
    }
    let probe = cb.check(&cb_key)?;
    let attempts = retry.attempts();

    for attempt in 0..attempts {
        let last = attempt + 1 == attempts;
        // A second attempt follows a 5xx or a network error a second later; a 429 another request
        // got from this upstream meanwhile opened its window, which this attempt respects too.
        if limited && attempt > 0 {
            if let Err(e) = cb.rate_limits().check(&cb_key) {
                cb.record_failure(&cb_key, probe);
                return Err(e);
            }
        }
        let mut request = client.get(url);
        if !headers_only {
            request = request.timeout(timeout);
        }
        if let Some(value) = &auth_header {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        if let Some((key, val)) = extra_headers {
            request = request.header(key, val);
        }

        let upstream_start = Instant::now();
        let sent = if headers_only {
            match tokio::time::timeout(timeout, request.send()).await {
                Ok(sent) => sent.map_err(transport_error),
                Err(_) => Err(ProxyError::Timeout(format!(
                    "no response headers within {timeout:?}"
                ))),
            }
        } else {
            request.send().await.map_err(transport_error)
        };
        match sent {
            Ok(response) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                if response.status().is_success() {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "2xx"])
                        .observe(elapsed);
                    let result = extract(response).await;
                    match &result {
                        // A local spool refusal or failure is nora's, not upstream's.
                        Ok(_) | Err(ProxyError::Spool(_)) => cb.record_success(&cb_key, probe),
                        // The headers came in time and only the whole-body deadline ran
                        // out: the object's size and the link decide that, not upstream
                        // availability, so it never charges the shared breaker (A026).
                        Err(ProxyError::Timeout(_)) if !headers_only => {
                            body_timeout_is_alive(cb, &cb_key, probe, url)
                        }
                        // 2xx but the body could not be read (e.g. a mid-stream
                        // drop) — treat as a fetch failure for the breaker.
                        Err(_) => cb.record_failure(&cb_key, probe),
                    }
                    return result;
                }
                let status = response.status().as_u16();
                if response.status().is_redirection() {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "3xx"])
                        .observe(elapsed);
                    // The upstream answered, and pointed elsewhere: not asked again, and alive
                    // to the breaker. What follows is the caller's.
                    cb.record_alive(&cb_key, probe);
                    return redirected(&response).ok_or(ProxyError::Upstream(status));
                }
                if (400..500).contains(&status) {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "4xx"])
                        .observe(elapsed);
                    // A policy/geo block (e.g. an AWS WAF geo rule) is a 4xx that is
                    // effectively an outage dressed up as a not-found: it logs nothing,
                    // never moves the breaker, and only bumps the 4xx metric — so an
                    // operator cannot tell it apart from a genuine 404. Surface it
                    // distinctly when the response carries a block signature (#881).
                    // A plain 4xx (no signature) stays silent, exactly as before.
                    if let Some(reason) = policy_block_reason(response.headers()) {
                        UPSTREAM_POLICY_BLOCKED_TOTAL
                            .with_label_values(&[registry_str, reason])
                            .inc();
                        tracing::warn!(
                            registry = registry_str,
                            url,
                            status,
                            reason,
                            "upstream returned a policy/geo block (not a genuine not-found) — check egress/region"
                        );
                    }
                    // A 4xx means the upstream is alive and answered — not an
                    // availability failure. `record_alive` closes the breaker
                    // from HalfOpen (so it recovers instead of slow-probing) but
                    // is a no-op in Closed, so a 4xx never clears a real failure
                    // tally (#606). A 429 is the exception: back off.
                    if limited && status == 429 {
                        // #1325: the window goes up before the breaker lets the next probe
                        // through, and the miss answers 429 (not the fork's Throttled 503).
                        let retry_after = response.headers().get(header::RETRY_AFTER);
                        let e = cb
                            .rate_limits()
                            .limited(&cb_key, retry_after.map(|v| v.as_bytes()));
                        cb.record_alive(&cb_key, probe);
                        return Err(e);
                    }
                    let mut err = upstream_4xx(status, response.headers());
                    if only_404 && status != 404 && matches!(err, ProxyError::NotFound) {
                        err = ProxyError::Upstream(status);
                    }
                    if matches!(err, ProxyError::Throttled(_)) {
                        cb.record_failure(&cb_key, probe);
                    } else {
                        cb.record_alive(&cb_key, probe);
                    }
                    if let ProxyError::Denied(_, reason) = &mut err {
                        if !headers_only {
                            *reason = denied_reason(response).await;
                        }
                    }
                    return Err(err);
                }
                if !last {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "5xx"])
                        .observe(elapsed);
                    tracing::debug!(url, status, "upstream 5xx, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, "5xx"])
                    .observe(elapsed);
                cb.record_failure(&cb_key, probe);
                return Err(ProxyError::Upstream(status));
            }
            Err(e) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                let status_label = if matches!(e, ProxyError::Timeout(_)) {
                    "timeout"
                } else {
                    "error"
                };
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, status_label])
                    .observe(elapsed);
                if !last {
                    tracing::debug!(url, error = ?e, "upstream error, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                cb.record_failure(&cb_key, probe);
                return Err(e);
            }
        }
    }
    cb.record_failure(&cb_key, probe);
    Err(ProxyError::Network("max retries exceeded".into()))
}

/// A 2xx whose body outlived the whole-request deadline: the upstream answered, so
/// it is alive to the breaker (a no-op in Closed, closes a half-open probe), never a
/// failure — five slow objects must not answer 503 to every reader of the format.
fn body_timeout_is_alive(
    cb: &CircuitBreakerRegistry,
    key: &str,
    probe: crate::circuit_breaker::ProbeToken,
    url: &str,
) {
    tracing::debug!(
        breaker = key,
        url,
        "upstream sent 2xx headers but the body outlived the proxy timeout; breaker not charged"
    );
    cb.record_alive(key, probe);
}

/// `server.proxy_max_buffered_mb` in bytes (`u64::MAX` = no cap): the largest upstream
/// body the buffered fetchers below read into memory (R4-P14).
// ponytail: process-wide, set once at startup, because the ~60 call sites of the
// buffered fetchers take no `AppState`; pass it as an argument if it ever has to
// differ per registry.
static MAX_BUFFERED_BODY: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(512 * MIB);

/// Set the cap of [`read_buffered`] from the configuration (`None` = no cap).
pub(crate) fn set_max_buffered_body(cap: Option<u64>) {
    MAX_BUFFERED_BODY.store(
        cap.unwrap_or(u64::MAX),
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// An upstream body read whole into memory, refused above
/// `server.proxy_max_buffered_mb`: every metadata fetch comes through here.
async fn read_buffered(response: reqwest::Response) -> Result<Vec<u8>, ProxyError> {
    let cap = MAX_BUFFERED_BODY.load(std::sync::atomic::Ordering::Relaxed);
    read_capped(response, cap).await
}

/// A body of at most `cap` bytes, refused on its `Content-Length` or as soon as the
/// running count crosses the cap, instead of being buffered whole. The chunks land
/// in one `Vec`: no second copy of the body is made.
async fn read_capped(mut response: reqwest::Response, cap: u64) -> Result<Vec<u8>, ProxyError> {
    let too_large = || ProxyError::Spool(SpoolError::TooLarge(cap));
    let declared = response.content_length();
    if declared.is_some_and(|n| n > cap) {
        return Err(too_large());
    }
    // A declared length is a hint, not a promise: never reserve more than 64 MiB on it.
    let mut body = Vec::with_capacity(declared.unwrap_or(0).min(64 * MIB) as usize);
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if (body.len() + chunk.len()) as u64 > cap {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch binary content from upstream proxy with timeout and 1 retry.
pub(crate) async fn proxy_fetch(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Vec<u8>, ProxyError> {
    proxy_fetch_core(
        client,
        url,
        timeout,
        false,
        auth,
        None,
        read_buffered,
        cb,
        scope,
    )
    .await
}

/// [`proxy_fetch`] with what an upstream `429` is chosen by the caller (#1325).
pub(crate) async fn proxy_fetch_on_429(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
    on_429: On429,
) -> Result<Vec<u8>, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, on_429),
        false,
        auth,
        None,
        (read_buffered, |_: &reqwest::Response| None),
        (cb, scope.into()),
        false,
    )
    .await
}

/// [`proxy_fetch_text`] with the retry the caller chooses: a caller that
/// answers from a stored copy when the upstream fails asks it once ([`Retry::Never`]), so the copy
/// comes within one timeout (#1230).
pub(crate) async fn proxy_fetch_text_with_retry(
    client: &reqwest::Client,
    url: &str,
    (timeout, retry): (Duration, Retry),
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<String, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, retry, On429::NotFound),
        false,
        auth,
        extra_headers,
        (
            // As `proxy_fetch_text`: a UTF-8 body, capped.
            |r: reqwest::Response| async {
                let body = read_buffered(r).await?;
                Ok(match String::from_utf8(body) {
                    Ok(text) => text,
                    Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
                })
            },
            |_: &reqwest::Response| None,
        ),
        (cb, scope.into()),
        false,
    )
    .await
}

/// What one request of a redirect chain NORA walks itself gave, with a client that follows no
/// redirect (`build_no_redirect_client`).
#[derive(Debug)]
pub(crate) enum Hopped {
    /// The body.
    Body(Vec<u8>),
    /// A redirect, to this URL, not followed: the caller decides on the next hop.
    Redirect(reqwest::Url),
}

/// [`proxy_fetch`] of one URL of a redirect chain: a redirect the client hands back is the
/// answer, [`Hopped::Redirect`].
pub(crate) async fn proxy_fetch_hop(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Hopped, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, On429::NotFound),
        false,
        auth,
        None,
        (
            |r: reqwest::Response| async { read_buffered(r).await.map(Hopped::Body) },
            |r: &reqwest::Response| unfollowed_redirect(r).map(Hopped::Redirect),
        ),
        (cb, scope.into()),
        false,
    )
    .await
}

/// [`proxy_fetch_bytes`] refusing a body above `cap` bytes, on its `Content-Length` or
/// as soon as the running count crosses it, instead of buffering it whole.
pub(crate) async fn proxy_fetch_capped(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
    cap: u64,
) -> Result<Bytes, ProxyError> {
    proxy_fetch_capped_as(client, url, timeout, auth, (cb, scope.into()), cap, false).await
}

/// [`proxy_fetch_capped`] whose only not-found is a 404 (`only_404` of
/// [`proxy_fetch_prepared`]): for a lookup that takes not-found as an answer (R40).
pub(crate) async fn proxy_fetch_capped_as(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    breaker: (&CircuitBreakerRegistry, BreakerScope<'_>),
    cap: u64,
    only_404: bool,
) -> Result<Bytes, ProxyError> {
    proxy_fetch_core_with(
        client,
        url,
        (timeout, Retry::Once, On429::NotFound),
        false,
        auth,
        None,
        (
            // The caller's cap, never above `server.proxy_max_buffered_mb`.
            move |r| async move {
                let cap = cap.min(MAX_BUFFERED_BODY.load(std::sync::atomic::Ordering::Relaxed));
                read_capped(r, cap).await.map(Bytes::from)
            },
            |_: &reqwest::Response| None,
        ),
        breaker,
        only_404,
    )
    .await
}

/// [`proxy_fetch`] returning the body as one refcounted `Bytes`, so the
/// response and the cache write can share it instead of each copying it.
pub(crate) async fn proxy_fetch_bytes(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Bytes, ProxyError> {
    proxy_fetch_core(
        client,
        url,
        timeout,
        false,
        auth,
        None,
        |r| async { read_buffered(r).await.map(Bytes::from) },
        cb,
        scope,
    )
    .await
}

/// The upstream URL is `{upstream}/{path}`: a control byte, `?` or `#` in the path ends that
/// URL, and the upstream fetches another file. So a proxied path holds only the bytes of its
/// format, checked before the upstream is asked. Both formats admit ASCII letters, digits, `.` and
/// `/`, and the bytes their check lists beside them.
fn path_bytes_within(path: &str, extra: &[u8]) -> bool {
    path.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/' || extra.contains(&b))
}

/// A proxied Debian path. dpkg's version grammar (`Dpkg/Version.pm`: `[-+:.0-9a-zA-Z~]`) admits
/// `- + : . ~` and alphanumerics; package names add `+`, and `_` separates the fields of a pool
/// file name. `^` is not a Debian version byte and stays refused.
pub(crate) fn deb_upstream_path_ok(path: &str) -> bool {
    path_bytes_within(path, b"-_+~:")
}

/// A proxied RPM path. The rpm library's version and release check (`rpm-0.25.1` `src/rpm/util.rs`,
/// `validate_version`) admits alphanumerics and `._+%{}~^`. `^` is the RPM snapshot operator, which
/// the URL parser keeps, so it is admitted here. `%` and `{}` are not: a `%` past the edge check is
/// refused anyway, and `{}` are spec-macro bytes that no lead or measurement asked for.
#[cfg(feature = "rpm")]
pub(crate) fn rpm_upstream_path_ok(path: &str) -> bool {
    path_bytes_within(path, b"-_+~:^")
}

/// Run a cold-miss artifact `fetch` for storage `key` under single-flight (#595):
/// concurrent misses share one upstream fetch and one in-memory body. The flag is
/// true for the caller whose own `fetch` ran — the only one that should cache it.
pub(crate) async fn proxy_fetch_shared(
    state: &AppState,
    key: &str,
    registry: &'static str,
    proxy_timeout_secs: u64,
    fetch: impl std::future::Future<Output = Result<Bytes, ProxyError>>,
) -> Result<(Bytes, bool), ProxyError> {
    if !state.config.server.proxy_coalesce {
        return fetch.await.map(|b| (b, true));
    }
    // `fetch` runs at most once per caller: as the leader, or as a follower whose
    // leader was cancelled or outlasted the budget. Its own result wins over a shared one.
    let mut own = None;
    let own_slot = &mut own;
    let shared = state
        .proxy_coalesce
        .coalesced_try(
            &format!("fetch:{key}"),
            registry,
            crate::proxy_coalesce::follower_budget(proxy_timeout_secs),
            move || async move {
                let result = fetch.await;
                let shared = match &result {
                    Ok(value) => Ok(value.clone()),
                    Err(e) => Err(Some(e.clone())),
                };
                *own_slot = Some(result);
                shared
            },
        )
        .await;
    match own {
        Some(result) => result.map(|b| (b, true)),
        // A follower: the leader's body, or the leader's own failure (R4-P08).
        None => shared.map(|b| (b, false)).map_err(|e| {
            e.unwrap_or_else(|| ProxyError::Network("coalesced fetch returned nothing".into()))
        }),
    }
}

// ============================================================================
// Bounded-memory proxied artifacts (C17/C74)
// ============================================================================

/// Subdirectories of `server.spool_dir`: proxied downloads, NuGet pushes, PyPI
/// uploads, raw uploads, Hugging Face cache fills.
pub(crate) const PROXY_SPOOL_SUBDIR: &str = "proxy-spool";
pub(crate) const NUGET_UPLOAD_SUBDIR: &str = "nuget-uploads";
pub(crate) const PYPI_UPLOAD_SUBDIR: &str = "pypi-uploads";
pub(crate) const RAW_UPLOAD_SUBDIR: &str = "raw-uploads";
pub(crate) const HF_FILL_SUBDIR: &str = "hf-proxy";
const SPOOL_SUBDIRS: [&str; 5] = [
    PROXY_SPOOL_SUBDIR,
    NUGET_UPLOAD_SUBDIR,
    PYPI_UPLOAD_SUBDIR,
    RAW_UPLOAD_SUBDIR,
    HF_FILL_SUBDIR,
];

/// Spool files older than this are orphans (crash, OOM) and reaped: a transfer in
/// progress keeps writing, and a served download is unlinked when its last reader ends.
const SPOOL_MAX_AGE: Duration = Duration::from_secs(4 * 60 * 60);

/// Remove orphaned spool files from every spool directory (startup and the
/// periodic maintenance tick).
pub(crate) fn cleanup_spool_dirs(spool_dir: &std::path::Path) {
    for sub in SPOOL_SUBDIRS {
        let dir = spool_dir.join(sub);
        let removed = remove_stale_temp_files(&dir, SPOOL_MAX_AGE);
        if removed > 0 {
            tracing::info!(removed, dir = %dir.display(), "Cleaned up stale spool files");
        }
    }
}

const MIB: u64 = 1024 * 1024;
/// A spool of unknown length reserves budget in steps of this many MiB.
const SPOOL_STEP_MIB: u64 = 8;
/// Free space a spool always leaves on its filesystem, so that with `spool_dir` on
/// the data volume the tokens and the quarantine ledger can still be written.
const SPOOL_FREE_FLOOR: u64 = 64 * MIB;

/// Why a body could not be spooled. Never an upstream failure.
#[derive(Debug)]
pub(crate) enum SpoolError {
    /// The budget (`server.spool_max_mb`, `docker.proxy_spool_max_mb`) is in use by
    /// other transfers: retry shortly.
    Busy,
    /// Larger than the cap (bytes) or than the whole budget: no retry can fit it.
    TooLarge(u64),
    /// Local disk failure (path in the message).
    Io(std::io::Error),
}

/// A copy for the followers of a failed flight (`InflightMap::coalesced_try`).
impl Clone for SpoolError {
    fn clone(&self) -> Self {
        match self {
            SpoolError::Busy => SpoolError::Busy,
            SpoolError::TooLarge(n) => SpoolError::TooLarge(*n),
            SpoolError::Io(e) => SpoolError::Io(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

impl SpoolError {
    /// A local I/O error on `path`, the path kept in its message for the log.
    pub(crate) fn io(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Self + '_ {
        move |e| {
            SpoolError::Io(std::io::Error::new(
                e.kind(),
                format!("{}: {e}", path.display()),
            ))
        }
    }

    /// The client response, logged and counted in `nora_spool_failures_total`:
    /// 503 + `Retry-After` while the budget is busy (NuGet, npm and pip retry it),
    /// 507 when the body cannot fit or the volume is full, 500 for another local
    /// failure. Never 502: nothing here is upstream's fault.
    /// Whether this is the volume running out of room rather than another disk failure.
    fn no_space(&self) -> bool {
        matches!(self, SpoolError::Io(e) if matches!(
            e.kind(),
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
        ))
    }

    /// The status of [`Self::response`].
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            SpoolError::Busy => StatusCode::SERVICE_UNAVAILABLE,
            SpoolError::TooLarge(_) => StatusCode::INSUFFICIENT_STORAGE,
            SpoolError::Io(_) if self.no_space() => StatusCode::INSUFFICIENT_STORAGE,
            SpoolError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub(crate) fn response(&self, registry: &str) -> Response {
        let status = self.status();
        let (reason, response) = match self {
            SpoolError::Busy => (
                "busy",
                (
                    status,
                    [(header::RETRY_AFTER, HeaderValue::from_static("10"))],
                    "spool budget in use, retry shortly",
                )
                    .into_response(),
            ),
            SpoolError::TooLarge(cap) => (
                "too_large",
                (
                    status,
                    format!("body exceeds the {} MiB spool cap", cap / MIB),
                )
                    .into_response(),
            ),
            SpoolError::Io(_) if self.no_space() => ("no_space", status.into_response()),
            SpoolError::Io(_) => ("io", status.into_response()),
        };
        if let SpoolError::Io(e) = self {
            tracing::error!(registry, reason, error = %e, "local spool failure (not upstream)");
        } else {
            tracing::warn!(registry, reason, error = ?self, "spool refused the body");
        }
        crate::metrics::SPOOL_FAILURES
            .with_label_values(&[registry, reason])
            .inc();
        response
    }
}

/// The disk spool directory and its byte budget (`server.spool_dir`,
/// `server.spool_max_mb`), shared by proxied downloads, NuGet pushes, PyPI and raw
/// uploads and Hugging Face cache fills.
#[derive(Debug)]
pub(crate) struct SpoolBudget {
    dir: std::path::PathBuf,
    /// One permit per MiB; `None` = no budget.
    permits: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    total_mib: u64,
}

impl SpoolBudget {
    pub(crate) fn new(config: &crate::config::Config) -> Self {
        Self::at(
            config.server.spool_dir(&config.storage.path),
            config.server.spool_max_mb,
        )
    }

    /// A budget of `total_mib` MiB (0 = none) for spools under `dir`.
    pub(crate) fn at(dir: std::path::PathBuf, total_mib: u64) -> Self {
        let total_mib = total_mib.min(tokio::sync::Semaphore::MAX_PERMITS as u64);
        Self {
            dir,
            permits: (total_mib > 0)
                .then(|| std::sync::Arc::new(tokio::sync::Semaphore::new(total_mib as usize))),
            total_mib,
        }
    }

    /// `{spool_dir}/{sub}`.
    pub(crate) fn dir(&self, sub: &str) -> std::path::PathBuf {
        self.dir.join(sub)
    }

    /// Reserve room for a spool of `len` bytes; [`SpoolReservation::grow`] adds more.
    /// Never waits: a busy budget is an immediate [`SpoolError::Busy`].
    pub(crate) fn reserve(&self, len: u64) -> Result<SpoolReservation, SpoolError> {
        let mut reservation = SpoolReservation {
            permits: self.permits.clone(),
            held: None,
            mib: 0,
            total_mib: self.total_mib,
            dir: self.dir.clone(),
        };
        reservation.grow(len)?;
        Ok(reservation)
    }
}

/// Budget held by one spool file; released when dropped.
#[derive(Debug)]
pub(crate) struct SpoolReservation {
    permits: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    held: Option<tokio::sync::OwnedSemaphorePermit>,
    mib: u64,
    total_mib: u64,
    dir: std::path::PathBuf,
}

impl SpoolReservation {
    /// Make room for `len` bytes in all, if the budget and the filesystem's free
    /// space (above [`SPOOL_FREE_FLOOR`]) have it.
    pub(crate) fn grow(&mut self, len: u64) -> Result<(), SpoolError> {
        let need = len.div_ceil(MIB);
        if need <= self.mib {
            return Ok(());
        }
        if self.total_mib > 0 && need > self.total_mib {
            return Err(SpoolError::TooLarge(self.total_mib * MIB));
        }
        // ponytail: concurrent spools check the free space independently; the
        // budget, sized below the spool volume, is the hard bound.
        if free_space(&self.dir)
            .is_some_and(|free| free < (need - self.mib) * MIB + SPOOL_FREE_FLOOR)
        {
            return Err(SpoolError::Io(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                format!("{}: below the spool free-space floor", self.dir.display()),
            )));
        }
        // A step ahead when the budget has it, else exactly what is needed.
        let step = need.next_multiple_of(SPOOL_STEP_MIB);
        let step = if self.total_mib > 0 {
            step.min(self.total_mib)
        } else {
            step
        };
        if let Some(permits) = &self.permits {
            let acquire = |mib: u64| {
                std::sync::Arc::clone(permits).try_acquire_many_owned((mib - self.mib) as u32)
            };
            let (permit, got) = match acquire(step) {
                Ok(p) => (p, step),
                Err(_) => (acquire(need).map_err(|_| SpoolError::Busy)?, need),
            };
            match &mut self.held {
                Some(held) => held.merge(permit),
                None => self.held = Some(permit),
            }
            self.mib = got;
        } else {
            self.mib = step;
        }
        Ok(())
    }
}

/// Bytes available to an unprivileged writer on the filesystem of `dir` (or of its
/// nearest existing ancestor); `None` where that cannot be told.
fn free_space(dir: &std::path::Path) -> Option<u64> {
    #[cfg(unix)]
    {
        dir.ancestors()
            .find_map(|p| rustix::fs::statvfs(p).ok())
            .map(|s| s.f_bavail.saturating_mul(s.f_frsize))
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        None
    }
}

/// An upstream body spooled to a temp file with its SHA-256 computed on the way in.
/// The file is removed, and its budget released, when the last holder (response,
/// follower, cache write) drops.
#[derive(Debug)]
pub(crate) struct SpoolFile {
    path: std::path::PathBuf,
    sha256: String,
    len: u64,
    _reservation: SpoolReservation,
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A response's read handle on a spool file that also holds the spool, so its path and
/// its share of `spool_max_mb` last until the response body is sent or dropped (A071).
struct HeldSpool {
    file: tokio::fs::File,
    _spool: std::sync::Arc<SpoolFile>,
}

impl tokio::io::AsyncRead for HeldSpool {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.file).poll_read(cx, buf)
    }
}

/// A proxied artifact body: in memory, or spooled to disk when it is larger than
/// `server.stream_threshold_mb`. Cloning is O(1) either way.
#[derive(Clone, Debug)]
pub(crate) enum ProxyBody {
    Mem(Bytes),
    File(std::sync::Arc<SpoolFile>),
}

/// The next body chunk, failing as a timeout when upstream sends nothing for `idle`.
async fn next_chunk(
    response: &mut reqwest::Response,
    idle: Duration,
) -> Result<Option<Bytes>, ProxyError> {
    match tokio::time::timeout(idle, response.chunk()).await {
        Ok(chunk) => chunk.map_err(transport_error),
        Err(_) => Err(ProxyError::Timeout(format!(
            "upstream body stalled for {idle:?}"
        ))),
    }
}

/// The byte cap of a proxied artifact. With spooling off (`threshold == 0`) the whole
/// artifact is held in memory: it is a buffered body, under `buffered`
/// (`server.proxy_max_buffered_mb`) as well as under `cap`.
fn artifact_cap(threshold: u64, cap: Option<u64>, buffered: u64) -> Option<u64> {
    if threshold == 0 {
        Some(cap.map_or(buffered, |cap| cap.min(buffered)))
    } else {
        cap
    }
}

/// Read an upstream response body, each chunk under the `idle` timeout: whole into
/// memory up to `threshold` bytes (0 = always), else to a spool file under `spool`'s
/// budget with a running SHA-256, never holding more than one chunk of it. A body
/// above `cap` is refused on its `Content-Length` before any of it is read, or as
/// soon as the running count crosses the cap. With `live`, every non-empty body is
/// spooled from its first chunk and each write is published to it as it lands;
/// one that fits in memory while the spool budget is busy is read whole instead
/// (`live` is then never started).
async fn read_or_spool(
    mut response: reqwest::Response,
    spool: &SpoolBudget,
    threshold: u64,
    cap: Option<u64>,
    idle: Duration,
    live: Option<&LiveTx>,
) -> Result<ProxyBody, ProxyError> {
    use sha2::Digest;
    use tokio::io::AsyncWriteExt;
    let cap = artifact_cap(
        threshold,
        cap,
        MAX_BUFFERED_BODY.load(std::sync::atomic::Ordering::Relaxed),
    );
    let over_cap = |len: u64| cap.is_some_and(|cap| len > cap);
    let too_large = || ProxyError::Spool(SpoolError::TooLarge(cap.unwrap_or_default()));
    let fits = |len: u64| threshold == 0 || len <= threshold;
    let mut live = live;
    let declared = response.content_length();
    if declared.is_some_and(over_cap) {
        return Err(too_large());
    }
    // A body that would spill (or stream) reserves its declared length before any of
    // it is read. A live body that fits in memory falls back to the memory path when
    // the spool budget is busy, rather than failing a small download.
    let mut reservation = None;
    if let Some(n) = declared.filter(|&n| live.is_some() || !fits(n)) {
        match spool.reserve(n) {
            Ok(r) => reservation = Some(r),
            Err(_) if live.is_some() && fits(n) => live = None,
            Err(e) => return Err(ProxyError::Spool(e)),
        }
    }
    // Buffer until the threshold, then spill.
    let mut head = Vec::with_capacity(declared.unwrap_or(0).min(threshold) as usize);
    let mut reservation = loop {
        let Some(chunk) = next_chunk(&mut response, idle).await? else {
            return Ok(ProxyBody::Mem(Bytes::from(head)));
        };
        head.extend_from_slice(&chunk);
        let n = head.len() as u64;
        if over_cap(n) {
            return Err(too_large());
        }
        if live.is_none() && fits(n) {
            continue;
        }
        if let Some(r) = reservation.take() {
            break r;
        }
        match spool.reserve(n) {
            Ok(r) => break r,
            Err(_) if live.is_some() && fits(n) => live = None,
            Err(e) => return Err(ProxyError::Spool(e)),
        }
    };
    let mut len = head.len() as u64;
    let dir = spool.dir(PROXY_SPOOL_SUBDIR);
    let path = dir.join(uuid::Uuid::new_v4().to_string());
    let local = |e| ProxyError::Spool(SpoolError::io(&path)(e));
    let mut guard = TempFileGuard::new(path.clone());
    tokio::fs::create_dir_all(&dir).await.map_err(local)?;
    let mut file = tokio::fs::File::create(&path).await.map_err(local)?;
    let mut hasher = sha2::Sha256::new();
    hasher.update(&head);
    file.write_all(&head).await.map_err(local)?;
    drop(head);
    if let Some(live) = live {
        file.flush().await.map_err(local)?;
        live.start(&path, declared, len).await.map_err(local)?;
    }
    while let Some(chunk) = next_chunk(&mut response, idle).await? {
        len += chunk.len() as u64;
        if over_cap(len) {
            return Err(too_large());
        }
        reservation.grow(len).map_err(ProxyError::Spool)?;
        hasher.update(&chunk);
        file.write_all(&chunk).await.map_err(local)?;
        if let Some(live) = live {
            // Flushed before it is published: a reader's own handle sees it then.
            file.flush().await.map_err(local)?;
            live.shared.progress.send_modify(|s| s.written = len);
        }
    }
    // Durable before the cache write renames a link to it into place (local backend).
    file.sync_all().await.map_err(local)?;
    guard.disarm();
    Ok(ProxyBody::File(std::sync::Arc::new(SpoolFile {
        path,
        sha256: hex::encode(hasher.finalize()),
        len,
        _reservation: reservation,
    })))
}

/// How long a coalesced follower waits for the leader's artifact download. The
/// leader is bounded by progress (idle timeout) rather than total time, and a
/// follower that gave up would download and spool the same body again.
const ARTIFACT_FOLLOWER_BUDGET: Duration = Duration::from_secs(30 * 60);

/// Cold-miss fetch of a proxied artifact (NuGet `.nupkg`, npm tarball, PyPI file)
/// for storage `key`, with bounded memory and under single-flight (#595).
///
/// A body above `server.stream_threshold_mb` is spooled to disk instead of
/// buffered, within the spool budget; concurrent misses on one key share one
/// upstream fetch and one body (the same spool file). `timeout_secs` bounds the
/// response headers of each attempt and every stall of the body, not the whole
/// download. The [`CacheDuty`] is owed to the caller whose own fetch ran — the only one
/// that should cache it — and is settled once its gates ran.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_fetch_artifact(
    state: &AppState,
    key: &str,
    registry: &'static str,
    url: &str,
    timeout_secs: u64,
    auth: Option<UpstreamAuth<'_>>,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<(ProxyBody, CacheDuty), ProxyError> {
    proxy_fetch_artifact_with(
        state,
        &state.http_client,
        key,
        registry,
        url,
        timeout_secs,
        auth,
        scope,
    )
    .await
}

/// How long the fill of a request that went away is kept for its retry: the body
/// stays in the flight, and the first request to ask for it gets it and caches it.
const ORPHAN_FILL_HOLD: Duration = Duration::from_secs(120);

/// In-memory bodies kept for a retry, all fills together: past it an orphaned fill is
/// dropped instead of kept (a spooled one is under the spool budget already). Clients
/// that start many small downloads and leave cannot pin more than this.
const ORPHAN_MEM_MAX: u64 = 256 * MIB;
static ORPHAN_MEM_HELD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A share of [`ORPHAN_MEM_MAX`], given back on drop.
struct OrphanMem(u64);

impl OrphanMem {
    /// Room for keeping `body`; `None` when the kept in-memory bodies are at their limit.
    fn reserve(body: &ProxyBody) -> Option<Self> {
        Self::reserve_len(match body {
            ProxyBody::Mem(b) => b.len() as u64,
            ProxyBody::File(_) => 0,
        })
    }

    fn reserve_len(len: u64) -> Option<Self> {
        use std::sync::atomic::Ordering;
        ORPHAN_MEM_HELD
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held + len <= ORPHAN_MEM_MAX).then_some(held + len)
            })
            .ok()
            .map(|_| OrphanMem(len))
    }
}

impl Drop for OrphanMem {
    fn drop(&mut self) {
        ORPHAN_MEM_HELD.fetch_sub(self.0, std::sync::atomic::Ordering::AcqRel);
    }
}

/// How long a fill goes on after the request that started it went away. An attended
/// download is bounded by progress alone (the idle timeout); one nobody asked to finish
/// must not hold an upstream connection and a spool reservation for as long as the
/// upstream keeps trickling bytes.
const UNATTENDED_FILL_LIMIT: Duration = Duration::from_secs(30 * 60);

/// Fills running with nobody waiting, all keys together. Each holds at most the
/// in-memory head of a body (`server.stream_threshold_mb`; the rest is under the spool
/// budget), so this bounds what requests that started a download and left can pin.
const UNATTENDED_FILLS_MAX: usize = 16;
static UNATTENDED_FILLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// One of the [`UNATTENDED_FILLS_MAX`] places, given back on drop.
struct UnattendedFill;

impl UnattendedFill {
    fn take() -> Option<Self> {
        use std::sync::atomic::Ordering;
        UNATTENDED_FILLS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < UNATTENDED_FILLS_MAX).then_some(n + 1)
            })
            .ok()
            .map(|_| UnattendedFill)
    }
}

impl Drop for UnattendedFill {
    fn drop(&mut self) {
        UNATTENDED_FILLS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The requests waiting on one artifact flight right now, whatever their role in it.
#[derive(Default)]
struct Waiters {
    count: std::sync::atomic::AtomicUsize,
    changed: tokio::sync::Notify,
}

/// Waiters of every running flight, by flight key.
static FLIGHT_WAITERS: std::sync::LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, std::sync::Arc<Waiters>>>,
> = std::sync::LazyLock::new(Default::default);

/// A hold on a flight's [`Waiters`]: a request's (`counted`, dropped with the request
/// future, so a disconnect is seen at once) or its fill task's. The entry leaves the
/// map with the last hold.
struct Seat {
    key: String,
    waiters: std::sync::Arc<Waiters>,
    counted: bool,
}

impl Seat {
    /// The seat of a request that waits on flight `key`.
    fn waiting(key: &str) -> Self {
        let waiters =
            std::sync::Arc::clone(FLIGHT_WAITERS.lock().entry(key.to_string()).or_default());
        waiters
            .count
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        waiters.changed.notify_waiters();
        Seat {
            key: key.to_string(),
            waiters,
            counted: true,
        }
    }

    /// The seat of the task that fetches for this request: it keeps the entry, and
    /// does not count as a waiter.
    fn of_task(&self) -> Self {
        let mut map = FLIGHT_WAITERS.lock();
        // Re-insert under the lock: the entry may have left with another seat.
        let waiters = std::sync::Arc::clone(
            map.entry(self.key.clone())
                .or_insert_with(|| std::sync::Arc::clone(&self.waiters)),
        );
        Seat {
            key: self.key.clone(),
            waiters,
            counted: false,
        }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let mut map = FLIGHT_WAITERS.lock();
        if self.counted {
            self.waiters.count.fetch_sub(1, Ordering::AcqRel);
            self.waiters.changed.notify_waiters();
        }
        // The map's hold and this one: nobody else is on the flight.
        if std::sync::Arc::strong_count(&self.waiters) <= 2
            && map
                .get(&self.key)
                .is_some_and(|w| std::sync::Arc::ptr_eq(w, &self.waiters))
        {
            map.remove(&self.key);
        }
    }
}

/// `fetch`, given up once nobody has waited on its flight for [`UNATTENDED_FILL_LIMIT`]
/// in a row, or at once when [`UNATTENDED_FILLS_MAX`] other fills already run unattended.
/// A retry that joins the flight makes it attended again.
async fn while_attended<T>(
    fetch: impl std::future::Future<Output = Result<T, ProxyError>>,
    waiters: &Waiters,
) -> Result<T, ProxyError> {
    let unattended = async {
        loop {
            let changed = waiters.changed.notified();
            tokio::pin!(changed);
            // Registered before the count is read: a change in between is not missed.
            changed.as_mut().enable();
            if waiters.count.load(std::sync::atomic::Ordering::Acquire) > 0 {
                changed.await;
                continue;
            }
            let Some(_place) = UnattendedFill::take() else {
                return "too many fills already run with nobody waiting";
            };
            tokio::select! {
                () = tokio::time::sleep(UNATTENDED_FILL_LIMIT) => {
                    return "nobody waited for it for 30 minutes";
                }
                () = &mut changed => {}
            }
        }
    };
    tokio::select! {
        result = fetch => result,
        why = unattended => Err(ProxyError::Timeout(format!("fill abandoned: {why}"))),
    }
}

/// Whether the request that got a cold-miss body caches it, and until it decides
/// ([`Self::settle`]) the body's claim on its flight: dropped undecided (the request
/// went away while its gates ran), the body goes to the next request for the key, as
/// the fill of a request that left mid-download does.
pub(crate) struct CacheDuty {
    owed: bool,
    handoff: Option<Handoff>,
}

/// What an undecided [`CacheDuty`] gives back when dropped.
enum Handoff {
    /// This request's own fill: the flight stays for [`ORPHAN_FILL_HOLD`], the body
    /// offered (`orphaned` set) unless that happened when it was published.
    Own {
        lease: crate::proxy_coalesce::Lease<ArtifactFill, ProxyError>,
        orphaned: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        body: ProxyBody,
    },
    /// An orphaned fill this request took: offered again.
    Taken(std::sync::Arc<std::sync::atomic::AtomicBool>),
}

impl CacheDuty {
    /// A body this request alone holds: it caches it, nobody else can.
    pub(crate) fn owed() -> Self {
        Self::plain(true)
    }

    fn plain(owed: bool) -> Self {
        CacheDuty {
            owed,
            handoff: None,
        }
    }

    /// The decision: whether this request caches the body. Called once its gates have
    /// run (refused or not), so the body is never offered to another request after it.
    pub(crate) fn settle(mut self) -> bool {
        self.handoff = None;
        self.owed
    }
}

impl std::fmt::Debug for CacheDuty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheDuty")
            .field("owed", &self.owed)
            .field("handoff", &self.handoff.is_some())
            .finish()
    }
}

impl Drop for CacheDuty {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        match self.handoff.take() {
            None => {}
            Some(Handoff::Taken(flag)) => flag.store(true, Ordering::Release),
            Some(Handoff::Own {
                lease,
                orphaned,
                body,
            }) => {
                let Some(room) = OrphanMem::reserve(&body) else {
                    return; // No room to keep it in memory: the flight ends.
                };
                let Ok(rt) = tokio::runtime::Handle::try_current() else {
                    return;
                };
                if let Some(flag) = orphaned {
                    flag.store(true, Ordering::Release);
                }
                rt.spawn(async move {
                    tokio::time::sleep(ORPHAN_FILL_HOLD).await;
                    drop((lease, room));
                });
            }
        }
    }
}

/// What a cold-miss artifact flight shares: the body, and whether it still has to be
/// cached by whoever takes it (the request that led the fill went away).
#[derive(Clone)]
pub(crate) struct ArtifactFill {
    body: ProxyBody,
    orphaned: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What one upstream request of an artifact fetch gave.
enum Fetched {
    Body(ProxyBody),
    /// A redirect the no-redirect client handed back unfollowed.
    Redirect(reqwest::Url),
}

/// What [`fill_detached`] gives its caller.
enum Filled {
    /// This caller's own fetch ran; the duty is owed for a body.
    Own(Fetched, CacheDuty),
    /// Another request's fill, owed when this caller must cache it.
    Shared(ProxyBody, CacheDuty),
}

/// The upstream request of an artifact fetch as a future that owns everything it
/// reads, so it can outlive the request that started it. `redirects`: hand an
/// unfollowed redirect back as [`Fetched::Redirect`] instead of failing on it. `live`:
/// publish the body to a streaming response as it lands ([`proxy_stream_artifact`]).
#[allow(clippy::too_many_arguments)]
fn owned_artifact_fetch(
    state: &AppState,
    client: &reqwest::Client,
    url: &str,
    timeout_secs: u64,
    auth: Option<UpstreamAuth<'_>>,
    scope: BreakerScope<'_>,
    redirects: bool,
    live: Option<LiveTx>,
    cap: Option<u64>,
    on_429: On429,
) -> Result<
    impl std::future::Future<Output = Result<Fetched, ProxyError>> + Send + 'static,
    ProxyError,
> {
    let auth_header = upstream_auth_header(auth)?;
    let (state, client, url) = (state.clone(), client.clone(), url.to_string());
    let (registry_type, upstream) = (scope.registry(), scope.upstream_url().map(str::to_string));
    Ok(async move {
        let spool = state.spool.as_ref();
        let threshold = state.config.server.stream_threshold();
        // The caller's own `limit` (`go.max_zip_size`) only ever lowers NORA's cap. A body
        // declared over it is refused as over it, even when NORA's own cap is lower.
        let limit = cap;
        let cap = state
            .config
            .server
            .proxy_max_artifact()
            .into_iter()
            .chain(limit)
            .min();
        let timeout = Duration::from_secs(timeout_secs);
        let scope = match &upstream {
            Some(upstream) => BreakerScope::upstream(registry_type, upstream),
            None => registry_type.into(),
        };
        let live = live.as_ref();
        proxy_fetch_prepared(
            &client,
            &url,
            (timeout, Retry::Once, on_429),
            true,
            auth_header,
            None,
            (
                move |r: reqwest::Response| async move {
                    if let Some(limit) =
                        limit.filter(|&l| r.content_length().is_some_and(|n| n > l))
                    {
                        return Err(ProxyError::Spool(SpoolError::TooLarge(limit)));
                    }
                    read_or_spool(r, spool, threshold, cap, timeout, live)
                        .await
                        .map(Fetched::Body)
                },
                move |r: &reqwest::Response| {
                    redirects
                        .then(|| unfollowed_redirect(r))
                        .flatten()
                        .map(Fetched::Redirect)
                },
            ),
            (&state.circuit_breaker, scope),
            false,
        )
        .await
    })
}

/// Run a cold-miss artifact `fetch` for storage `key` under single-flight, in a task of
/// its own (R4-P03): a client that gives up mid-download (pip after 15 s without a
/// byte, NuGet after 100 s) no longer cancels the fetch and discards the bytes already
/// spooled. Its retry joins the same flight; when the fill ends with nobody waiting, the
/// body is kept for [`ORPHAN_FILL_HOLD`] and the first request to ask for it takes it,
/// runs its own gates, and caches it. So is a body whose request got it and went away
/// before settling its [`CacheDuty`]. `Err(None)`: the leader had nothing to share (a
/// redirect), ask again.
async fn fill_detached(
    state: &AppState,
    key: &str,
    registry: &'static str,
    budget: Duration,
    fetch: impl std::future::Future<Output = Result<Fetched, ProxyError>> + Send + 'static,
) -> Result<Filled, Option<ProxyError>> {
    use futures::FutureExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    let flights = state.artifact_flights.clone();
    let flight_key = format!("fetch:{key}");
    let (tx, rx) = tokio::sync::oneshot::channel();
    // Dropped with this request's future: the flight sees a disconnect at once.
    let seat = Seat::waiting(&flight_key);
    let task_seat = seat.of_task();
    let task = async move {
        let orphaned = std::sync::Arc::new(AtomicBool::new(false));
        // `fetch` runs at most once per caller: as the leader, or as a follower whose
        // leader was cancelled or outlasted the budget. Its own result wins.
        let mut own = None;
        // Whether the body was offered to the flight's followers when it was published.
        let mut offered = false;
        let (own_slot, offered_slot, flag, waiting, waiters) = (
            &mut own,
            &mut offered,
            std::sync::Arc::clone(&orphaned),
            &tx,
            task_seat.waiters.as_ref(),
        );
        let shared = flights
            .coalesced_try_leased(&flight_key, registry, budget, move || async move {
                // A request that left before its fetch started (a follower whose wait
                // ran out, or whose leader was cancelled) starts none.
                if waiting.is_closed() {
                    return Err(None);
                }
                let result = while_attended(fetch, waiters).await;
                let shared = match &result {
                    Ok(Fetched::Body(body)) => {
                        // Nobody is waiting for this answer any more: whoever takes
                        // the body from the flight caches it.
                        *offered_slot = waiting.is_closed();
                        flag.store(*offered_slot, Ordering::Release);
                        Ok(ArtifactFill {
                            body: body.clone(),
                            orphaned: flag,
                        })
                    }
                    // A redirect is this caller's answer only: no detail to share.
                    Ok(Fetched::Redirect(_)) => Err(None),
                    Err(e) => Err(Some(e.clone())),
                };
                *own_slot = Some(result);
                shared
            })
            .await;
        let answer = match (own, shared) {
            (Some(Ok(Fetched::Body(body))), shared) => {
                // The flight lives on with the body until the request settles its duty.
                let handoff = shared
                    .ok()
                    .and_then(|(_, lease)| lease)
                    .map(|lease| Handoff::Own {
                        lease,
                        // Offered at publish already, and maybe taken since: never twice.
                        orphaned: (!offered).then_some(orphaned),
                        body: body.clone(),
                    });
                Ok(Filled::Own(
                    Fetched::Body(body),
                    CacheDuty {
                        owed: true,
                        handoff,
                    },
                ))
            }
            (Some(result), _) => result
                .map(|fetched| Filled::Own(fetched, CacheDuty::owed()))
                .map_err(Some),
            // A follower: the leader's body, or the leader's own failure (R4-P08).
            (None, Ok((fill, _))) => {
                let take = fill.orphaned.swap(false, Ordering::AcqRel);
                let duty = CacheDuty {
                    owed: take,
                    handoff: take.then_some(Handoff::Taken(fill.orphaned)),
                };
                Ok(Filled::Shared(fill.body, duty))
            }
            (None, Err(e)) => Err(e),
        };
        // A request that went away (now, or before the fill ended) drops the answer here,
        // and with it the duty: its body goes to the next request for the key.
        let _ = tx.send(answer);
    };
    tokio::spawn(async move {
        if let Err(panic) = std::panic::AssertUnwindSafe(task).catch_unwind().await {
            crate::supervise::report_panic("artifact_fill", &panic);
        }
    });
    let answer = rx.await.unwrap_or_else(|_| {
        Err(Some(ProxyError::Network(
            "artifact fill ended without an answer".into(),
        )))
    });
    drop(seat);
    answer
}

/// True when both URLs have the same scheme, host and port.
pub(crate) fn same_origin(a: &str, b: &str) -> bool {
    match (reqwest::Url::parse(a), reqwest::Url::parse(b)) {
        (Ok(a), Ok(b)) => {
            a.scheme() == b.scheme()
                && a.host_str() == b.host_str()
                && a.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

/// The client for a file URL an upstream's metadata names (a Helm chart, a PyPI file or its
/// `.metadata`, a Terraform provider or module archive), or 502 when it may not be fetched.
/// Such a URL is the upstream's, not the operator's: unless `allow_private` (the registry's
/// own switch) it never reaches a loopback, private, link-local or metadata address, on the
/// first request, on a redirect hop or through a name that resolves to one. That client
/// reads with `read_timeout_secs` and connects directly, DNS pinned; with an outbound proxy
/// set it goes through the proxy, which resolves the name, as every other upstream request
/// does (review R35), and never to the proxy's own host. The switch gives the shared
/// upstream client, private addresses allowed.
pub(crate) fn content_url_client(
    state: &AppState,
    registry: &'static str,
    url: &str,
    allow_private: bool,
    read_timeout_secs: u64,
) -> Result<reqwest::Client, StatusCode> {
    if allow_private {
        if state.config.server.allow_private_upstreams {
            return Ok(state.http_client.clone());
        }
        // The shared client refuses private addresses (#236); the switch allows them here.
        static OPEN: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        return Ok(OPEN
            .get_or_init(|| crate::build_upstream_client(&state.config.tls, true))
            .clone());
    }
    let proxy_hosts = crate::outbound_proxy_hosts();
    if refused_content_host(url, &proxy_hosts) {
        tracing::warn!(registry, url = %crate::import::http::redact_url(url), "upstream metadata names a file on a loopback/private address or the outbound proxy's host, refusing it (the registry's allow_private switch allows it)");
        return Err(StatusCode::BAD_GATEWAY);
    }
    static GUARDED: std::sync::LazyLock<
        std::sync::Mutex<std::collections::BTreeMap<u64, reqwest::Client>>,
    > = std::sync::LazyLock::new(Default::default);
    let mut clients = GUARDED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(client) = clients.get(&read_timeout_secs) {
        return Ok(client.clone());
    }
    let read_timeout = Duration::from_secs(read_timeout_secs.max(1));
    let client =
        guarded_content_client(&state.config.tls, read_timeout, proxy_hosts).map_err(|e| {
            tracing::error!(registry, error = %e, "no SSRF-guarded client, refusing a download");
            StatusCode::BAD_GATEWAY
        })?;
    clients.insert(read_timeout_secs, client.clone());
    Ok(client)
}

/// A file URL [`content_url_client`] refuses: an IP literal never reaches the guard's
/// resolver, and the resolver lets the outbound proxies' names through.
pub(crate) fn refused_content_host(url: &str, proxy_hosts: &[String]) -> bool {
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string));
    crate::import::http::is_blocked_url_host(url, false)
        || host.is_some_and(|h| proxy_hosts.iter().any(|p| p.eq_ignore_ascii_case(&h)))
}

/// The guarded client of [`content_url_client`]: direct and DNS pinned with no outbound proxy
/// set, else through the proxy (a direct client cannot leave a proxy-only network).
fn guarded_content_client(
    tls: &crate::config::TlsConfig,
    read_timeout: Duration,
    proxy_hosts: Vec<String>,
) -> Result<reqwest::Client, String> {
    if proxy_hosts.is_empty() {
        crate::import::http::build_import_client(tls, Duration::from_secs(10), read_timeout, false)
    } else {
        crate::build_guarded_proxied_client(tls, read_timeout, proxy_hosts)
            .map_err(|e| e.to_string())
    }
}

/// [`proxy_fetch_artifact`] over `client` instead of the shared one (a file URL an
/// upstream's metadata names: [`content_url_client`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_fetch_artifact_with(
    state: &AppState,
    client: &reqwest::Client,
    key: &str,
    registry: &'static str,
    url: &str,
    timeout_secs: u64,
    auth: Option<UpstreamAuth<'_>>,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<(ProxyBody, CacheDuty), ProxyError> {
    proxy_fetch_artifact_on_429(
        state,
        client,
        key,
        registry,
        (url, timeout_secs),
        auth,
        scope,
        On429::NotFound,
    )
    .await
}

/// [`proxy_fetch_artifact_with`] with what an upstream `429` is chosen by the caller (#1325).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_fetch_artifact_on_429(
    state: &AppState,
    client: &reqwest::Client,
    key: &str,
    registry: &'static str,
    (url, timeout_secs): (&str, u64),
    auth: Option<UpstreamAuth<'_>>,
    scope: impl Into<BreakerScope<'_>>,
    on_429: On429,
) -> Result<(ProxyBody, CacheDuty), ProxyError> {
    let fetch = owned_artifact_fetch(
        state,
        client,
        url,
        timeout_secs,
        auth,
        scope.into(),
        false,
        None,
        None,
        on_429,
    )?;
    run_artifact_fill(state, key, registry, timeout_secs, fetch).await
}

/// [`proxy_fetch_artifact`] under the caller's byte `cap` as well as NORA's (`go.max_zip_size`).
/// A body declared over `cap` is refused on its `Content-Length` before any of it is read, as
/// [`SpoolError::TooLarge`]`(cap)` even when NORA's own cap is lower. Any other body is refused
/// once its declared length or running count crosses the lower of the two caps, as
/// `TooLarge` of that lower cap. Go answers 413 only for `TooLarge(go.max_zip_size)`, so it
/// depends on the first case reporting `cap` itself.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_fetch_artifact_capped(
    state: &AppState,
    key: &str,
    registry: &'static str,
    url: &str,
    timeout_secs: u64,
    auth: Option<UpstreamAuth<'_>>,
    scope: impl Into<BreakerScope<'_>>,
    cap: u64,
) -> Result<(ProxyBody, CacheDuty), ProxyError> {
    let fetch = owned_artifact_fetch(
        state,
        &state.http_client,
        url,
        timeout_secs,
        auth,
        scope.into(),
        false,
        None,
        Some(cap),
        On429::NotFound,
    )?;
    run_artifact_fill(state, key, registry, timeout_secs, fetch).await
}

/// Run a body `fetch` (no redirects) of [`proxy_fetch_artifact_with`]: under
/// single-flight and detached from the request with `proxy_coalesce`, else inline.
async fn run_artifact_fill(
    state: &AppState,
    key: &str,
    registry: &'static str,
    timeout_secs: u64,
    fetch: impl std::future::Future<Output = Result<Fetched, ProxyError>> + Send + 'static,
) -> Result<(ProxyBody, CacheDuty), ProxyError> {
    let body_of = |fetched, duty| match fetched {
        Fetched::Body(body) => Ok((body, duty)),
        // Unreachable: without `redirects` a redirect is an `Upstream` error.
        Fetched::Redirect(_) => Err(ProxyError::Network("unexpected redirect".into())),
    };
    if !state.config.server.proxy_coalesce {
        return body_of(fetch.await?, CacheDuty::owed());
    }
    let budget = crate::proxy_coalesce::follower_budget(timeout_secs).max(ARTIFACT_FOLLOWER_BUDGET);
    match fill_detached(state, key, registry, budget, fetch).await {
        Ok(Filled::Own(fetched, duty)) => body_of(fetched, duty),
        Ok(Filled::Shared(body, duty)) => Ok((body, duty)),
        Err(e) => {
            Err(e.unwrap_or_else(|| ProxyError::Network("coalesced fetch returned nothing".into())))
        }
    }
}

/// The read side of a fill that a response streams from: published by
/// [`read_or_spool`] once the spool file holds the first chunk.
pub(crate) struct LiveStart {
    file: tokio::fs::File,
    /// The upstream's declared length.
    len: Option<u64>,
    progress: tokio::sync::watch::Receiver<docker::SpoolStatus>,
}

/// What a fill and the task that answers for it share: the bytes written so far and,
/// set by that task only, the verdict on the whole body.
struct LiveShared {
    progress: tokio::sync::watch::Sender<docker::SpoolStatus>,
    started: std::sync::atomic::AtomicBool,
}

/// The fill's end of a streamed fetch ([`proxy_stream_artifact`]).
pub(crate) struct LiveTx {
    start: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<LiveStart>>>,
    shared: std::sync::Arc<LiveShared>,
}

impl LiveTx {
    /// Hand the request a read handle on the spool at `path`, `written` bytes in.
    async fn start(
        &self,
        path: &std::path::Path,
        len: Option<u64>,
        written: u64,
    ) -> std::io::Result<()> {
        let file = tokio::fs::File::open(path).await?;
        self.shared.progress.send_modify(|s| s.written = written);
        self.shared
            .started
            .store(true, std::sync::atomic::Ordering::Release);
        if let Some(tx) = self.start.lock().take() {
            let _ = tx.send(LiveStart {
                file,
                len,
                progress: self.shared.progress.subscribe(),
            });
        }
        Ok(())
    }
}

/// Aborts the task when dropped: the task of a streamed fill lives as long as its
/// response, so a client that leaves leaves the fill unattended (R4-P03 hold).
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A cold miss answered while it downloads ([`proxy_stream_artifact`]).
pub(crate) struct LiveFill {
    /// The upstream's declared length, if any.
    pub(crate) len: Option<u64>,
    bytes: std::pin::Pin<Box<dyn futures::Stream<Item = std::io::Result<Bytes>> + Send>>,
    task: AbortOnDrop,
    /// The finished body, set by the task: the response holds its spool until it ends.
    hold: SpoolHold,
}

type SpoolHold = std::sync::Arc<parking_lot::Mutex<Option<ProxyBody>>>;

impl LiveFill {
    /// The next bytes of the body as they land; the last byte only once the whole body
    /// passed its verdict, an error if it did not or the fill failed.
    pub(crate) async fn next(&mut self) -> Option<std::io::Result<Bytes>> {
        use futures::StreamExt as _;
        self.bytes.next().await
    }

    /// Response body: `head` (bytes already taken with [`Self::next`]), then the rest
    /// as it lands, checked against `sha256` (lowercase hex) at the end when given.
    pub(crate) fn into_body(self, head: Bytes, sha256: Option<String>, key: &str) -> Body {
        use futures::StreamExt as _;
        let LiveFill {
            bytes, task, hold, ..
        } = self;
        let head = (!head.is_empty()).then_some(Ok(head));
        let stream = futures::stream::iter(head).chain(bytes).map(move |chunk| {
            let _alive = (&task, &hold);
            chunk
        });
        let reader = tokio_util::io::StreamReader::new(Box::pin(stream));
        nora_registry::verified::stream_body(nora_registry::verified::verify_while_streaming(
            Box::pin(reader),
            sha256,
            key.to_string(),
            None,
        ))
    }
}

/// How a [`proxy_stream_artifact`] cold miss is answered.
pub(crate) enum Served {
    /// This request's own fetch is running: the body streams from its spool.
    Live(LiveFill),
    /// The whole body, as [`proxy_fetch_artifact_with`] gives it (a follower of another
    /// request's fill, a body that ended at once, or streaming off).
    Whole(ProxyBody, CacheDuty),
}

/// [`proxy_fetch_artifact_with`] that answers as soon as the first chunk is spooled
/// instead of after the whole download (R4-P03): the body follows the spool file as it
/// grows, docker's blob fill reused ([`docker::spool_follower`]). The last byte is held
/// until `verdict` accepts the complete body; then it is cached, and a refused body or a
/// failed fill aborts the response short, so a client never completes a bad download and
/// nothing is cached. The fill runs as before (single-flight, kept for a retry when the
/// client leaves); a request that only follows another's fill gets [`Served::Whole`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_stream_artifact<V, VF>(
    state: &AppState,
    client: &reqwest::Client,
    key: &str,
    registry: &'static str,
    url: &str,
    timeout_secs: u64,
    auth: Option<UpstreamAuth<'_>>,
    scope: impl Into<BreakerScope<'_>>,
    verdict: V,
) -> Result<Served, ProxyError>
where
    V: FnOnce(ProxyBody) -> VF + Send + 'static,
    VF: std::future::Future<Output = Result<(), String>> + Send,
{
    // Streaming spools from the first byte: not with spooling off.
    if state.config.server.stream_threshold() == 0 {
        return proxy_fetch_artifact_with(
            state,
            client,
            key,
            registry,
            url,
            timeout_secs,
            auth,
            scope,
        )
        .await
        .map(|(body, duty)| Served::Whole(body, duty));
    }
    let (start_tx, start_rx) = tokio::sync::oneshot::channel();
    let shared = std::sync::Arc::new(LiveShared {
        progress: tokio::sync::watch::channel(docker::SpoolStatus::default()).0,
        started: std::sync::atomic::AtomicBool::new(false),
    });
    let live = LiveTx {
        start: parking_lot::Mutex::new(Some(start_tx)),
        shared: std::sync::Arc::clone(&shared),
    };
    let fetch = owned_artifact_fetch(
        state,
        client,
        url,
        timeout_secs,
        auth,
        scope.into(),
        false,
        Some(live),
        None,
        On429::NotFound,
    )?;
    let (whole_tx, whole_rx) = tokio::sync::oneshot::channel();
    let (state, key) = (state.clone(), key.to_string());
    let hold = SpoolHold::default();
    let task_hold = std::sync::Arc::clone(&hold);
    let task = tokio::spawn(async move {
        let result = run_artifact_fill(&state, &key, registry, timeout_secs, fetch).await;
        if !shared.started.load(std::sync::atomic::Ordering::Acquire) {
            let _ = whole_tx.send(result);
            return;
        }
        if let Ok((body, _)) = &result {
            *task_hold.lock() = Some(body.clone());
        }
        let done = match result {
            // A response dropped while the verdict runs drops `duty` undecided: the body
            // goes to the next request.
            Ok((body, duty)) => match verdict(body.clone()).await {
                // Cached before the verdict releases the last byte: a client that got
                // the whole body never races the cache write.
                Ok(()) => {
                    if duty.settle() {
                        spawn_cache_body(&state, registry, key, body);
                    }
                    Ok(())
                }
                Err(why) => {
                    duty.settle();
                    tracing::warn!(registry, key = %key, reason = %why, "streamed artifact refused at its end, not cached");
                    Err(why)
                }
            },
            Err(e) => Err(format!("{e:?}")),
        };
        shared.progress.send_modify(|s| s.done = Some(done));
    });
    let task = AbortOnDrop(task.abort_handle());
    match start_rx.await {
        Ok(start) => {
            let stall =
                Duration::from_secs(timeout_secs.saturating_mul(2)) + Duration::from_secs(30);
            Ok(Served::Live(LiveFill {
                len: start.len,
                bytes: Box::pin(docker::spool_follower(
                    start.file,
                    start.progress,
                    0,
                    stall,
                    false,
                )),
                task,
                hold,
            }))
        }
        // The fill never streamed: its whole result.
        Err(_) => match whole_rx.await {
            Ok(result) => result.map(|(body, duty)| Served::Whole(body, duty)),
            Err(_) => Err(ProxyError::Network(
                "artifact fill ended without an answer".into(),
            )),
        },
    }
}

/// What one request of a redirect chain an artifact fetch walks itself gave.
pub(crate) enum ArtifactHop {
    /// The body and its [`CacheDuty`], as [`proxy_fetch_artifact_with`] gives them.
    Body(ProxyBody, CacheDuty),
    /// A redirect the no-redirect client handed back unfollowed: the caller decides on the hop.
    Redirect(reqwest::Url),
}

/// [`proxy_fetch_artifact_with`] for one URL of a redirect chain (npm tarballs, upstream
/// 1.4.3): a body is spooled and shared as any artifact's; a redirect is the answer,
/// [`ArtifactHop::Redirect`], one request per hop. A body or a failure is shared (the
/// flights hold bodies): a follower whose leader got a redirect asks the hop itself.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_fetch_artifact_hop(
    state: &AppState,
    client: &reqwest::Client,
    key: &str,
    registry: &'static str,
    url: &str,
    timeout_secs: u64,
    auth: Option<UpstreamAuth<'_>>,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<ArtifactHop, ProxyError> {
    let scope = scope.into();
    let fetch = || {
        owned_artifact_fetch(
            state,
            client,
            url,
            timeout_secs,
            auth,
            scope,
            true,
            None,
            None,
            On429::NotFound,
        )
    };
    let hop = |fetched: Fetched, duty: CacheDuty| match fetched {
        Fetched::Body(body) => ArtifactHop::Body(body, duty),
        Fetched::Redirect(next) => ArtifactHop::Redirect(next),
    };
    if !state.config.server.proxy_coalesce {
        return fetch()?.await.map(|f| hop(f, CacheDuty::owed()));
    }
    let budget = crate::proxy_coalesce::follower_budget(timeout_secs).max(ARTIFACT_FOLLOWER_BUDGET);
    match fill_detached(state, key, registry, budget, fetch()?).await {
        Ok(Filled::Own(fetched, duty)) => Ok(hop(fetched, duty)),
        Ok(Filled::Shared(body, duty)) => Ok(ArtifactHop::Body(body, duty)),
        // The leader's failure is the flight's (R4-P08); its redirect is not ours.
        Err(Some(e)) => Err(e),
        Err(None) => fetch()?.await.map(|f| hop(f, CacheDuty::owed())),
    }
}

impl ProxyBody {
    /// Lowercase hex SHA-256 of the body (computed now for an in-memory one).
    pub(crate) fn sha256(&self) -> String {
        use sha2::Digest;
        match self {
            ProxyBody::Mem(b) => hex::encode(sha2::Sha256::digest(b)),
            ProxyBody::File(f) => f.sha256.clone(),
        }
    }

    /// `sha256:<hex>`, the form the digest gates take.
    pub(crate) fn digest(&self) -> String {
        format!("sha256:{}", self.sha256())
    }

    pub(crate) fn len(&self) -> u64 {
        match self {
            ProxyBody::Mem(b) => b.len() as u64,
            ProxyBody::File(f) => f.len,
        }
    }

    /// The digest `D` of the body, taken on the blocking pool (a spool file is read back).
    pub(crate) async fn hash<D: sha2::Digest + Send + 'static>(&self) -> std::io::Result<Vec<u8>> {
        let body = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut hasher = D::new();
            match &body {
                ProxyBody::Mem(b) => hasher.update(b),
                ProxyBody::File(spool) => {
                    use std::io::Read;
                    let mut file = std::fs::File::open(&spool.path)?;
                    let mut chunk = vec![0u8; 64 * 1024];
                    loop {
                        let n = file.read(&mut chunk)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&chunk[..n]);
                    }
                }
            }
            Ok(hasher.finalize().to_vec())
        })
        .await
        .map_err(std::io::Error::other)?
    }

    /// Response body: the buffer itself, or the spool file streamed through an EOF
    /// check against the digest taken while spooling.
    pub(crate) async fn into_body(self, key: &str) -> std::io::Result<Body> {
        match self {
            ProxyBody::Mem(b) => Ok(Body::from(b)),
            ProxyBody::File(spool) => {
                // The body holds the spool: its budget is counted until the body ends.
                let file = tokio::fs::File::open(&spool.path).await?;
                let sha256 = spool.sha256.clone();
                let stream = nora_registry::verified::verify_while_streaming(
                    Box::pin(HeldSpool {
                        file,
                        _spool: spool,
                    }),
                    Some(sha256),
                    key.to_string(),
                    None,
                );
                Ok(nora_registry::verified::stream_body(stream))
            }
        }
    }

    /// The first `n` bytes (all of a shorter body), read back from a spool file.
    pub(crate) async fn head(&self, n: usize) -> std::io::Result<Bytes> {
        match self {
            ProxyBody::Mem(b) => Ok(b.slice(..n.min(b.len()))),
            ProxyBody::File(spool) => {
                use tokio::io::AsyncReadExt;
                let mut head = Vec::with_capacity(n);
                tokio::fs::File::open(&spool.path)
                    .await?
                    .take(n as u64)
                    .read_to_end(&mut head)
                    .await?;
                Ok(Bytes::from(head))
            }
        }
    }

    /// The 200 of a cold-miss body: `with` builds it around [`Self::into_body`], and its
    /// `Content-Length` is set; a spool file that cannot be read back is a 500.
    pub(crate) async fn serve(
        self,
        registry: &str,
        key: &str,
        with: impl FnOnce(Body) -> Response,
    ) -> Response {
        let len = self.len();
        match self.into_body(key).await {
            Ok(body) => {
                let mut response = with(body);
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
                response
            }
            Err(e) => {
                tracing::warn!(registry, key = %key, error = %e, "spooled artifact unreadable");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        }
    }

    /// Cache the body at `key`; when `immutable`, only if nothing is stored there
    /// yet. A spool file goes in through `put_from_path` (`put_from_path_if_absent` when
    /// immutable), pinned to its digest, from a hard link (or a copy) of the spool,
    /// because the backend consumes its source while followers may still be reading the
    /// spool. Returns whether it wrote.
    ///
    /// An immutable write runs under the key's publish lock, as an upload of the same
    /// file does (PyPI `store_file`), and is created only while the key is free in the
    /// store itself: whichever comes first wins and the other leaves it as is, also
    /// across processes over one bucket. Across processes this holds where the store
    /// writes conditionally; an object store that answers "not implemented" falls back to
    /// a checked copy, where a publish landing between the last check and the copy is
    /// replaced (counted in `nora_storage_conditional_fallback_total`).
    pub(crate) async fn cache(
        &self,
        state: &AppState,
        key: &str,
        immutable: bool,
    ) -> crate::storage::Result<bool> {
        let lock = immutable.then(|| state.publish_lock(key));
        let _guard = match &lock {
            Some(lock) => Some(lock.lock().await),
            None => None,
        };
        self.cache_locked(&state.storage, key, immutable).await
    }

    /// [`cache`](Self::cache) for a caller that holds the key's publish lock already.
    pub(crate) async fn cache_locked(
        &self,
        storage: &crate::Storage,
        key: &str,
        immutable: bool,
    ) -> crate::storage::Result<bool> {
        let spool = match self {
            ProxyBody::Mem(b) if immutable => return storage.put_if_absent(key, b.clone()).await,
            ProxyBody::Mem(b) => return storage.put_bytes(key, b.clone()).await.map(|()| true),
            ProxyBody::File(spool) => spool,
        };
        if immutable && storage.stat(key).await.is_some() {
            return Ok(false);
        }
        let src = spool.path.with_extension("put");
        let mut guard = TempFileGuard::new(src.clone());
        if tokio::fs::hard_link(&spool.path, &src).await.is_err() {
            tokio::fs::copy(&spool.path, &src).await?;
        }
        // Immutable: created only while the key is free in the store itself, as a buffered
        // body's `put_if_absent` is; the publish lock is this process's alone. `src` may be
        // consumed either way: the guard removes what is left of it.
        if immutable {
            return storage
                .put_from_path_if_absent(key, &src, &spool.sha256)
                .await;
        }
        storage
            .put_from_path(key, &src, Some(&spool.sha256))
            .await?;
        guard.disarm();
        Ok(true)
    }
}

/// [`ProxyBody::cache`] (immutable) in the background, as `spawn_cache_immutable`
/// does for a buffer: index invalidated after the write, failures counted.
pub(crate) fn spawn_cache_body(
    state: &AppState,
    registry: &'static str,
    key: String,
    body: ProxyBody,
) {
    let state = state.clone();
    let writes = state.cache_writes.clone();
    writes.spawn(registry, async move {
        match body.cache(&state, &key, true).await {
            Ok(true) => state.repo_index.invalidate(registry),
            Ok(false) => {}
            Err(e) => crate::record_cache_write_error(registry, &key, &e),
        }
    });
}

/// A cached proxied artifact: read whole and gated, or (above
/// `server.stream_threshold_mb`) an open reader to stream with its pin.
pub(crate) enum CachedArtifact {
    /// `sha256`: lowercase hex, the pin the read verified, or for a copy without a
    /// pin the digest taken once when it was read (R4-P05).
    Buffered { data: Bytes, sha256: String },
    Streamed {
        len: u64,
        sha256: String,
        reader: std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    },
}

impl CachedArtifact {
    /// `sha256:<hex>` of the artifact: the pin its read verified (or, streamed, checks
    /// as it goes), else the digest taken when it was read. Never hashes.
    pub(crate) fn digest(&self) -> String {
        match self {
            CachedArtifact::Buffered { sha256, .. } | CachedArtifact::Streamed { sha256, .. } => {
                format!("sha256:{sha256}")
            }
        }
    }

    pub(crate) fn len(&self) -> u64 {
        match self {
            CachedArtifact::Buffered { data, .. } => data.len() as u64,
            CachedArtifact::Streamed { len, .. } => *len,
        }
    }

    /// Response body. A streamed one is checked against its pin as it goes: a
    /// mismatch aborts the body one frame short, counts as an integrity failure and,
    /// for a provable proxy copy of a non-internal name, deletes the bad copy so the
    /// next request refetches it (C54, [`drop_proxied_copy`]).
    pub(crate) fn into_body(
        self,
        state: &AppState,
        registry: &'static str,
        key: &str,
        internal: bool,
    ) -> Body {
        match self {
            CachedArtifact::Buffered { data, .. } => Body::from(data),
            CachedArtifact::Streamed { sha256, reader, .. } => {
                let state = state.clone();
                let heal_key = key.to_string();
                let heal: Box<dyn FnOnce() + Send + Sync> = Box::new(move || {
                    crate::metrics::STORAGE_OPERATIONS
                        .with_label_values(&["get", "integrity_fail"])
                        .inc();
                    if !internal {
                        let writes = state.cache_writes.clone();
                        writes.spawn(registry, async move {
                            drop_proxied_copy(&state, registry, &heal_key).await;
                        });
                    }
                });
                nora_registry::verified::stream_body(
                    nora_registry::verified::verify_while_streaming(
                        reader,
                        Some(sha256),
                        key.to_string(),
                        Some(heal),
                    ),
                )
            }
        }
    }

    /// The 200 built by `with` around [`Self::into_body`], with its `Content-Length`.
    pub(crate) fn serve(
        self,
        state: &AppState,
        registry: &'static str,
        key: &str,
        internal: bool,
        with: impl FnOnce(Body) -> Response,
    ) -> Response {
        let len = self.len();
        let mut response = with(self.into_body(state, registry, key, internal));
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        response
    }

    /// The 206 (or 416) of a `Range` request; `None` (no or a malformed range): serve the 200.
    /// A buffered copy is cut from the bytes already read (C23), a streamed one is one ranged
    /// read of the stored copy whose pin the gates judged (#1153). It sits after the caller's
    /// gates: a partial body cannot be rehashed, so it relies on the client's own checksum. A
    /// range of a whole streamed copy is `None` too: its 200 is checked against the pin.
    // Not an `async fn`: the open reader is not `Sync`, so a future holding `&self` is not `Send`.
    pub(crate) fn range<'a>(
        &self,
        storage: &'a crate::Storage,
        key: &'a str,
        headers: &'a axum::http::HeaderMap,
        content_type: &'a str,
        extra: &'a [(header::HeaderName, String)],
    ) -> impl std::future::Future<Output = Option<Response>> + Send + 'a {
        let streamed = match self {
            CachedArtifact::Buffered { data, .. } => Err(range::range_response_from_bytes(
                data,
                headers,
                content_type,
                extra,
            )),
            CachedArtifact::Streamed { len, .. }
                if headers
                    .get(header::RANGE)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| range::parse_byte_range(v, *len))
                    == Some(range::ParsedRange::Satisfiable(0, len.saturating_sub(1))) =>
            {
                Err(None)
            }
            CachedArtifact::Streamed { len, sha256, .. } => Ok((*len, sha256.clone())),
        };
        async move {
            let (len, pin) = match streamed {
                Ok(streamed) => streamed,
                Err(buffered) => return buffered,
            };
            range::range_response_of(
                storage,
                &[key],
                headers,
                len,
                Some(&pin),
                content_type,
                extra,
            )
            .await
        }
    }
}

/// Whether the cached copy at `key` provably came from an upstream. NuGet's flat
/// container holds only proxy fills (hosted packages live under `nuget/hosted/`).
/// npm tarballs and PyPI files share their key space with publishes, uploads and
/// imports: only the provenance record a proxy fill writes (`.nora-origins/<key>`,
/// whose last line is the digest it cached, as GC's eviction reads it) proves one,
/// and only while that digest is still the object's pin.
pub(crate) async fn is_proxied_copy(storage: &crate::Storage, key: &str) -> bool {
    // Pull-through only: nothing is published under these.
    if key.starts_with("nuget/flatcontainer/")
        || key.starts_with("helm/charts/")
        || key.starts_with("apk/pkgs/")
        || key.starts_with("github/releases/")
        || key.starts_with("hashicorp/releases/")
    {
        return true;
    }
    let Ok(record) = storage.get(&npm::origin_key(key)).await else {
        return false;
    };
    let cached = std::str::from_utf8(&record)
        .ok()
        .and_then(|r| r.lines().last());
    cached.is_some() && storage.pin(key).await.as_deref() == cached
}

/// Whether `key` lies in a deb or rpm repository the config declares a pull-through proxy:
/// uploads to such a repository are refused, so it holds nothing but proxy fills (review R71).
fn in_proxied_repo(config: &crate::config::Config, key: &str) -> bool {
    let repo = |prefix: &str| {
        key.strip_prefix(prefix)?
            .split_once('/')
            .map(|(repo, _)| repo)
    };
    repo("deb/").is_some_and(|r| config.deb.proxies.contains_key(r))
        || repo("rpm/").is_some_and(|r| config.rpm.proxies.contains_key(r))
}

/// Delete a cached copy at `key` that failed its pin, so the refetch that follows
/// can cache the upstream bytes again — the immutable write never overwrites a key
/// (C54). Only a provable proxy copy ([`is_proxied_copy`], [`in_proxied_repo`]): anything else may be the
/// only copy of a published or uploaded artifact, so it is kept (and answered with a
/// 500) for an operator to restore. Check and delete run under the key's publish
/// lock, which every writer that can replace the object (npm publish, PyPI upload,
/// an immutable cache fill) holds, so a replacement landing in between is never the
/// one deleted. Returns whether it was dropped.
async fn drop_proxied_copy(state: &AppState, registry: &str, key: &str) -> bool {
    let storage = &state.storage;
    let lock = state.publish_lock(key);
    let _guard = lock.lock().await;
    if !is_proxied_copy(storage, key).await && !in_proxied_repo(&state.config, key) {
        tracing::error!(
            registry,
            key,
            "hosted artifact failed integrity verification: kept, not refetched; restore it from a backup"
        );
        return false;
    }
    if let Err(e) = storage.delete(key).await {
        tracing::warn!(registry, key, error = %e, "could not drop a cached copy failing integrity");
    }
    true
}

/// Cache read of a proxied artifact with bounded memory: [`cache_read`] over
/// `Storage::get_verified_bounded`. A copy failing its integrity pin is dropped
/// and refetched only when it is a provable proxy copy of a non-internal name
/// ([`drop_proxied_copy`]); otherwise the read fails closed with a 500.
pub(crate) async fn read_cached_artifact(
    state: &AppState,
    registry: &str,
    key: &str,
    internal: bool,
) -> Result<Option<CachedArtifact>, Response> {
    Ok(read_cached_artifact_pinned(state, registry, key, internal)
        .await?
        .map(|(artifact, _)| artifact))
}

/// [`read_cached_artifact`], saying whether the copy carries a storage pin: a buffered one was
/// checked against it by the read, a streamed one is as it goes out. An unpinned copy (stored
/// before pins) was checked against nothing.
pub(crate) async fn read_cached_artifact_pinned(
    state: &AppState,
    registry: &str,
    key: &str,
    internal: bool,
) -> Result<Option<(CachedArtifact, bool)>, Response> {
    use crate::storage::StorageError;
    let read = read_bounded(state, registry, key).await;
    let fail_closed = internal
        || (matches!(read, Err(StorageError::IntegrityViolation))
            && !drop_proxied_copy(state, registry, key).await);
    cache_read(read, registry, key, fail_closed)
}

/// The cached artifact at `key` read with bounded memory (review R71): whole and checked
/// against its pin up to `server.stream_threshold_mb`, above it an open reader its body checks
/// against the pin as it streams ([`CachedArtifact::into_body`]). A store error is returned as
/// it is, for the caller's own read policy; `true`: the copy carries a pin.
pub(crate) async fn read_bounded(
    state: &AppState,
    registry: &str,
    key: &str,
) -> crate::storage::Result<(CachedArtifact, bool)> {
    use crate::storage::BoundedRead;
    let read = state
        .storage
        .get_verified_bounded(key, state.config.server.stream_threshold())
        .await?;
    Ok(match read {
        BoundedRead::Buffered(outcome) => {
            use nora_registry::verified::GateOutcome;
            match outcome {
                // The digest the read just verified: the gates use it as it is.
                GateOutcome::Verified(blob) => {
                    let (data, sha256) = blob.into_parts();
                    (CachedArtifact::Buffered { data, sha256 }, true)
                }
                // No pin (stored before pins): hashed once here, off the workers,
                // for every gate that needs the digest.
                GateOutcome::Unpinned(blob) => {
                    let data = blob.into_inner();
                    let body = data.clone();
                    let sha256 = tokio::task::spawn_blocking(move || {
                        use sha2::Digest;
                        hex::encode(sha2::Sha256::digest(&body))
                    })
                    .await
                    .map_err(|e| {
                        tracing::error!(registry, key, error = %e, "hashing a cached copy failed");
                        std::io::Error::other(e)
                    })?;
                    (CachedArtifact::Buffered { data, sha256 }, false)
                }
            }
        }
        BoundedRead::Streamed { len, pin, reader } => (
            CachedArtifact::Streamed {
                len,
                sha256: pin,
                reader,
            },
            true,
        ),
    })
}

/// Fetch text content from upstream proxy with timeout and 1 retry.
pub(crate) async fn proxy_fetch_text(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    extra_headers: Option<(&str, &str)>,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<String, ProxyError> {
    proxy_fetch_core(
        client,
        url,
        timeout,
        false,
        auth,
        extra_headers,
        // As `Response::text` for a UTF-8 body (every registry's metadata), capped.
        |r| async {
            let body = read_buffered(r).await?;
            Ok(match String::from_utf8(body) {
                Ok(text) => text,
                Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
            })
        },
        cb,
        scope,
    )
    .await
}

/// One pull-through download for a per-repo proxied rpm/deb repository.
///
/// Shared by `rpm::download` and `deb::download` — the flow is the Maven proxy
/// flow minus name-based curation (a proxied repo is declared in config and
/// disjoint from hosted repos, so dependency-confusion gating does not apply;
/// the digest quarantine still gates immutable packages):
/// fresh-cache serve → upstream fetch → background cache → stale fallback.
#[cfg(any(feature = "rpm", feature = "deb"))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn repo_proxy_download(
    state: &AppState,
    registry: &'static str,
    rt: crate::registry_type::RegistryType,
    display: String,
    key: String,
    url: String,
    auth: Option<UpstreamAuth<'_>>,
    timeout_secs: u64,
    metadata_ttl: i64,
    immutable: bool,
    content_type: &'static str,
) -> Response {
    use crate::activity_log::{ActionType, ActivityEntry};
    use crate::audit::AuditEntry;

    let q_override = match registry {
        "rpm" => &state.config.curation.rpm,
        _ => &state.config.curation.deb,
    };
    let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
        q_override
            .quarantine
            .as_ref()
            .or(state.config.curation.quarantine.as_ref()),
        q_override
            .quarantine_ttl
            .as_deref()
            .or(state.config.curation.quarantine_ttl.as_deref()),
    );

    let serve = |data: Body| {
        let mut builder = axum::http::Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type);
        if !immutable {
            builder = builder.header(header::CACHE_CONTROL, "no-cache");
        }
        builder.body(data).expect("valid response")
    };

    let record_hit = |display| {
        state.metrics.record_download(registry);
        state.metrics.record_cache_hit(registry);
        state.activity.push(ActivityEntry::new(
            ActionType::CacheHit,
            display,
            rt,
            "CACHE",
        ));
        state
            .audit
            .log(AuditEntry::new("cache_hit", "proxy", "", registry, ""));
    };

    // A package is always fresh once cached: read with bounded memory, streamed above
    // `stream_threshold_mb` (review R71). A store that cannot be read is a retryable 503,
    // not a miss answered by the upstream. A copy failing its pin is dropped first, so the
    // refetch can cache the upstream's bytes again (a pull-through repository holds only fills).
    if immutable {
        match read_cached_artifact_pinned(state, registry, &key, false).await {
            Ok(Some((package, _))) => {
                record_hit(display);
                // Quarantine only immutable packages — metadata is rewritten
                // upstream on every sync and its digest would change forever.
                // A digest with no record counts from when its copy was cached (R4-C05).
                if let Some(resp) = crate::digest_quarantine::cache_gate_digest(
                    &state.digest_store,
                    &state.storage,
                    &key,
                    registry,
                    &package.digest(),
                    &q_mode,
                    q_secs,
                    None,
                )
                .await
                {
                    return resp;
                }
                return package.serve(state, registry, &key, false, serve);
            }
            Ok(None) => {}
            Err(response) => return response,
        }
    }

    // Metadata (TTL-bounded, small) is read whole: kept for the stale-on-error fallback.
    let cached = match immutable {
        true => None,
        false => match cache_read(state.storage.get(&key).await, registry, &key, false) {
            Ok(cached) => cached,
            Err(response) => return response,
        },
    };
    if let Some(data) = &cached {
        let modified = state.storage.stat(&key).await.map(|m| m.modified);
        if crate::cache_ttl::mutable_ref_fresh(true, metadata_ttl, modified) {
            record_hit(display);
            return serve(Body::from(data.clone()));
        }
    }

    // A package is spooled above `stream_threshold_mb`, one upstream fetch per key (review
    // R61, as A099's formats); the TTL-bounded metadata stays a buffered read.
    let fetched = if immutable {
        proxy_fetch_artifact(state, &key, registry, &url, timeout_secs, auth, rt)
            .await
            .map(|(data, duty)| (data, Ok(duty)))
    } else {
        let timeout = Duration::from_secs(timeout_secs);
        proxy_fetch(
            &state.http_client,
            &url,
            timeout,
            auth,
            &state.circuit_breaker,
            rt,
        )
        .await
        .map(|data| {
            let data = Bytes::from(data);
            (ProxyBody::Mem(data.clone()), Err(data))
        })
    };
    match fetched {
        Ok((data, duty)) => {
            state.metrics.record_download(registry);
            state.metrics.record_cache_miss(registry);
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                display,
                rt,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", registry, ""));
            match duty {
                Ok(duty) => {
                    // Only the request whose fetch ran caches; a cache hit streams a large copy.
                    if duty.settle() {
                        spawn_cache_body(state, registry, key.clone(), data.clone());
                    }
                    if !matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
                        if let Some(resp) = crate::digest_quarantine::proxy_gate_digest(
                            &state.digest_store,
                            registry,
                            &data.digest(),
                            &q_mode,
                            q_secs,
                            &url,
                            None,
                        )
                        .await
                        {
                            return resp;
                        }
                    }
                }
                Err(metadata) => state.spawn_cache(registry, key.clone(), metadata),
            }
            data.serve(registry, &key, serve).await
        }
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        // NORA refused the body itself (cap, spool busy, local disk): never upstream's fault.
        Err(ProxyError::Spool(e)) => e.response(registry),
        Err(e) => {
            // Upstream failed — serve the stale cached metadata if we have it (a cached
            // package was served above).
            if let Some(data) = cached {
                tracing::warn!(registry, url = %url, error = ?e, "upstream failed, serving stale cached copy");
                let mut response = serve(Body::from(data)).into_response();
                response.headers_mut().insert(
                    header::HeaderName::from_static("x-nora-stale"),
                    header::HeaderValue::from_static("true"),
                );
                return response;
            }
            // Only an upstream 404 is a 404: apt and dnf take one as a definitive miss and do
            // not retry, while they retry the 502/503/504 of an upstream that is down.
            proxy_error_response(registry, &url, &e)
        }
    }
}

/// Forward a POST (request body + an allowlist of headers) to an upstream and
/// return its `(status, body, content-type)` verbatim. Mirrors `proxy_fetch_core`'s
/// circuit-breaker discipline (`check` → send → `record_success`/`record_alive`/
/// `record_failure`, one retry on 5xx/network).
///
/// Used for `npm audit` (#597): a query POST that must return the upstream's answer
/// as-is — including a 4xx (a real audit response, upstream is alive) — with only
/// 5xx / network / circuit-open surfaced as `ProxyError`.
///
/// `auth` is the configured proxy credential (Basic or Bearer); the caller's own
/// `Authorization` is never forwarded — pass only the intended headers in
/// `fwd_headers` (allowlist). The body is not inspected or decompressed here.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_forward_post(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    fwd_headers: &[(&str, &str)],
    body: &[u8],
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<(u16, Vec<u8>, Option<String>), ProxyError> {
    let auth_header = upstream_auth_header(auth)?;
    let scope = scope.into();
    let registry_str = scope.registry().as_str();
    let cb_key = scope.key();
    let probe = cb.check(&cb_key)?;

    for attempt in 0..2 {
        let mut request = client.post(url).timeout(timeout).body(body.to_vec());
        if let Some(value) = &auth_header {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        for (k, v) in fwd_headers {
            request = request.header(*k, *v);
        }

        let upstream_start = Instant::now();
        match request.send().await {
            Ok(response) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                let code = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if response.status().is_success() {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "2xx"])
                        .observe(elapsed);
                    // Read up to `server.proxy_max_buffered_mb`, as every buffered fetch.
                    match read_buffered(response).await {
                        Ok(b) => {
                            cb.record_success(&cb_key, probe);
                            return Ok((code, b, content_type));
                        }
                        // Refused for its size: NORA's limit, the upstream is alive.
                        Err(e @ ProxyError::Spool(_)) => {
                            cb.record_success(&cb_key, probe);
                            return Err(e);
                        }
                        Err(ProxyError::Timeout(e)) => {
                            body_timeout_is_alive(cb, &cb_key, probe, url);
                            return Err(ProxyError::Network(e));
                        }
                        Err(e) => {
                            cb.record_failure(&cb_key, probe);
                            return Err(e);
                        }
                    }
                }
                if (400..500).contains(&code) {
                    UPSTREAM_REQUEST_DURATION
                        .with_label_values(&[registry_str, "4xx"])
                        .observe(elapsed);
                    // Upstream is alive and answered — a 4xx audit response is a real
                    // answer, forward it verbatim (not an availability failure). #606.
                    cb.record_alive(&cb_key, probe);
                    let b = match read_buffered(response).await {
                        Ok(b) => b,
                        Err(e @ ProxyError::Spool(_)) => return Err(e),
                        Err(_) => Vec::new(),
                    };
                    return Ok((code, b, content_type));
                }
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, "5xx"])
                    .observe(elapsed);
                if attempt == 0 {
                    tracing::debug!(url, status = code, "upstream 5xx on POST, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                cb.record_failure(&cb_key, probe);
                return Err(ProxyError::Upstream(code));
            }
            Err(e) => {
                let elapsed = upstream_start.elapsed().as_secs_f64();
                let status_label = if e.is_timeout() { "timeout" } else { "error" };
                UPSTREAM_REQUEST_DURATION
                    .with_label_values(&[registry_str, status_label])
                    .observe(elapsed);
                if attempt == 0 {
                    tracing::debug!(url, error = %e, "upstream error on POST, retrying in 1s");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                cb.record_failure(&cb_key, probe);
                return Err(transport_error(e));
            }
        }
    }
    cb.record_failure(&cb_key, probe);
    Err(ProxyError::Network("max retries exceeded".into()))
}

// ============================================================================
// Streaming upload helpers (shared by docker blob uploads and raw uploads)
// ============================================================================

/// Outcome of streaming a request body to a temp file with a byte budget.
pub(crate) enum StreamOutcome {
    /// Wrote N bytes successfully.
    Ok(u64),
    /// Budget exceeded — aborted before writing the offending frame (413).
    TooLarge,
    /// Request-body stream errored mid-flight (client disconnect).
    ClientGone,
    /// Local write/flush failure (500).
    Io(std::io::Error),
}

/// Stream `body` into `file`, bounded to `budget` bytes, never holding more than
/// one frame in RAM (#817). The running total is checked BEFORE each write, so at
/// most `budget` bytes ever reach disk — a request over budget aborts without
/// writing the offending frame.
///
/// CANCEL-SAFETY: a pure per-frame read→write loop with no lock held and no
/// shared state mutated. If the future is dropped mid-stream, the partially
/// written file is reclaimed by the caller's `TempFileGuard`; nothing is left
/// half-set.
pub(crate) async fn stream_body_to_file(
    body: Body,
    file: &mut tokio::fs::File,
    budget: u64,
) -> StreamOutcome {
    // Without a reservation nothing refuses a frame.
    stream_body_to_spool(body, file, budget, None)
        .await
        .unwrap_or_else(|e| StreamOutcome::Io(std::io::Error::other(format!("{e:?}"))))
}

/// [`stream_body_to_file`], with `spool` (when given) grown to the running total
/// before each frame is written: no byte reaches disk past `server.spool_max_mb` or
/// the spool's free-space floor. `Err` is that refusal ([`SpoolError::response`]).
pub(crate) async fn stream_body_to_spool(
    body: Body,
    file: &mut tokio::fs::File,
    budget: u64,
    mut spool: Option<&mut SpoolReservation>,
) -> Result<StreamOutcome, SpoolError> {
    use tokio::io::AsyncWriteExt;
    let mut stream = body.into_data_stream();
    let mut written: u64 = 0;
    while let Some(frame) = stream.next().await {
        let chunk = match frame {
            Ok(c) => c,
            Err(_) => return Ok(StreamOutcome::ClientGone),
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > budget {
            return Ok(StreamOutcome::TooLarge);
        }
        if let Some(spool) = spool.as_deref_mut() {
            spool.grow(written)?;
        }
        if let Err(e) = file.write_all(&chunk).await {
            return Ok(StreamOutcome::Io(e));
        }
    }
    if let Err(e) = file.flush().await {
        return Ok(StreamOutcome::Io(e));
    }
    // Durability: put_from_path's direct-rename commit relies on the caller
    // having fsync'd the source — without this, a power loss just after the
    // rename can leave the key's directory entry pointing at data that never
    // reached disk (latent for docker since the switch to streaming; #846).
    if let Err(e) = file.sync_all().await {
        return Ok(StreamOutcome::Io(e));
    }
    // Postcondition: a successful stream never exceeds the budget — the loop
    // returns TooLarge before writing any frame that would cross it.
    debug_assert!(
        written <= budget,
        "stream_body_to_file wrote {written} bytes > budget {budget}"
    );
    Ok(StreamOutcome::Ok(written))
}

/// Parse the `Content-Length` header, if present and well-formed.
pub(crate) fn content_length(headers: &axum::http::HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
}

/// RAII: delete a temp file on drop unless disarmed.
///
/// Ensures temp files are cleaned up on ALL error paths (network errors,
/// hash mismatch, panics, early returns via `?` operator) — #580.
pub(crate) struct TempFileGuard {
    path: Option<std::path::PathBuf>,
}

impl TempFileGuard {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self { path: Some(path) }
    }

    /// Disarm the guard — caller takes ownership of cleanup.
    /// Call this after successful `put_from_path` (which moves/deletes the file).
    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// sha256 of a file's contents, read in 256 KiB chunks — used to hash a
/// streamed upload without ever holding the body in memory.
pub(crate) async fn sha256_of_file(path: &std::path::Path) -> std::io::Result<String> {
    use sha2::Digest;
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path).await?;
    let mut reader = tokio::io::BufReader::new(file);
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match reader.read(&mut buf).await? {
            0 => break,
            n => hasher.update(&buf[..n]),
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

// ============================================================================
// Conditional revalidation (#596)
// ============================================================================

/// Upstream cache validators persisted next to a cached object so a later
/// revalidation can send `If-None-Match` / `If-Modified-Since`. Stored as a
/// `<key>.meta` JSON sidecar — filesystem-first, survives restarts (ADR-2).
#[derive(Debug, Default, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Validators {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
}

impl Validators {
    /// True if at least one validator is present to drive a conditional request.
    pub fn is_some(&self) -> bool {
        self.etag.is_some() || self.last_modified.is_some()
    }
}

/// Outcome of a conditional upstream request.
pub(crate) enum Revalidation {
    /// Upstream answered `304 Not Modified` — the cached body is still valid.
    NotModified,
    /// Upstream answered `200` with a (possibly) new body and fresh validators.
    Modified {
        body: Vec<u8>,
        validators: Validators,
    },
}

/// Storage key of the validator sidecar for a cached object.
pub(crate) fn validators_key(key: &str) -> String {
    format!("{key}.meta")
}

/// Read the stored upstream validators for `key`, if any. Fail-open: any
/// read/parse error yields `None` (caller does a full fetch).
pub(crate) async fn read_validators(storage: &crate::Storage, key: &str) -> Option<Validators> {
    let data = storage.get(&validators_key(key)).await.ok()?;
    serde_json::from_slice::<Validators>(&data).ok()
}

/// Persist upstream validators next to `key`. Written AFTER the body so a
/// sidecar never advertises freshness for a body that is not there. A no-op
/// when there is nothing to store.
pub(crate) async fn write_validators(storage: &crate::Storage, key: &str, v: &Validators) {
    if !v.is_some() {
        return;
    }
    if let Ok(data) = serde_json::to_vec(v) {
        if let Err(e) = storage.put(&validators_key(key), &data).await {
            tracing::warn!(key = %key, error = ?e, "failed to write validator sidecar");
        }
    }
}

/// Record that the cached `key` was just revalidated (upstream answered 304) by
/// stamping `validated_at` (Unix seconds) into its `.meta` sidecar, next to the
/// validators it keeps. Only that small sidecar is written: re-uploading the whole
/// body to bump its mtime cost one full object PUT per key per TTL window (C56).
pub(crate) async fn mark_revalidated(storage: &crate::Storage, registry: &str, key: &str) {
    let sidecar = validators_key(key);
    let mut doc = match storage
        .get(&sidecar)
        .await
        .ok()
        .map(|d| serde_json::from_slice(&d))
    {
        Some(Ok(serde_json::Value::Object(map))) => map,
        _ => serde_json::Map::new(),
    };
    doc.insert("validated_at".into(), crate::cache_ttl::now_unix().into());
    let data = serde_json::Value::Object(doc).to_string();
    if let Err(e) = storage.put(&sidecar, data.as_bytes()).await {
        crate::record_cache_write_error(registry, &sidecar, &e);
    }
}

/// Whether the cached `key`, last written at `modified`, is still fresh under
/// `ttl_secs`: written within the TTL, or revalidated (a 304, see
/// [`mark_revalidated`]) within it. The sidecar is read only when the write time
/// alone says stale.
pub(crate) async fn fresh_within_ttl(
    storage: &crate::Storage,
    key: &str,
    modified: u64,
    ttl_secs: i64,
) -> bool {
    if crate::cache_ttl::is_within_ttl(modified, ttl_secs) {
        return true;
    }
    validated_within_ttl(storage, key, ttl_secs).await
}

/// Whether the stored `key` exists and is fresh within `ttl_secs`: [`fresh_within_ttl`]
/// with its stat and validators read in one store round trip instead of two (the
/// validators read is wasted when the stat alone is fresh). On a slow store each
/// serial round trip is a p99 of seconds (NoraHighLatency 03.11.2026).
pub(crate) async fn stored_fresh(storage: &crate::Storage, key: &str, ttl_secs: i64) -> bool {
    let (meta, validated) = tokio::join!(
        storage.stat(key),
        validated_within_ttl(storage, key, ttl_secs)
    );
    meta.is_some_and(|m| crate::cache_ttl::is_within_ttl(m.modified, ttl_secs) || validated)
}

/// When the stored `key` was last known to match its upstream: written, or revalidated
/// (a 304, see [`mark_revalidated`]), whichever is later. `None` when it is not stored.
/// One store round trip, as [`stored_fresh`]; a caller with two windows (a TTL and a
/// stale-while-revalidate bound) checks both against it.
pub(crate) async fn stored_validated_at(storage: &crate::Storage, key: &str) -> Option<u64> {
    let (meta, validated) = tokio::join!(storage.stat(key), validated_at(storage, key));
    meta.map(|m| m.modified.max(validated.unwrap_or(0)))
}

/// Whether `key`'s validators record a revalidation within `ttl_secs`.
async fn validated_within_ttl(storage: &crate::Storage, key: &str, ttl_secs: i64) -> bool {
    if ttl_secs <= 0 {
        return false;
    }
    validated_at(storage, key)
        .await
        .is_some_and(|t| crate::cache_ttl::is_within_ttl(t, ttl_secs))
}

/// When `key`'s validators last recorded a revalidation.
async fn validated_at(storage: &crate::Storage, key: &str) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct Freshness {
        validated_at: Option<u64>,
    }
    let data = storage.get(&validators_key(key)).await.ok()?;
    serde_json::from_slice::<Freshness>(&data)
        .ok()
        .and_then(|f| f.validated_at)
}

fn header_string(resp: &reqwest::Response, name: reqwest::header::HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Conditional upstream fetch (#596). Sends `If-None-Match`/`If-Modified-Since`
/// from `validators`; returns `NotModified` on 304 (no body downloaded) or
/// `Modified { body, validators }` on 200. With empty `validators` it sends no
/// conditional headers, so it always yields `Modified` — that is how the full
/// fetch path captures validators for the first time.
///
/// Circuit breaker: 304/200 record success; transport/5xx and a 200 whose body
/// cannot be read record failure; 4xx returns `NotFound` (matching
/// `proxy_fetch_core`). A 5xx or transport error is retried once after 1 s, as in
/// `proxy_fetch_core`: this is also the first (validator-less) fetch of a NuGet
/// registration or version list, where one blip would otherwise be a 5xx.
pub(crate) async fn proxy_fetch_conditional(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    validators: &Validators,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Revalidation, ProxyError> {
    conditional_fetch(
        client,
        url,
        (timeout, auth, validators),
        (cb, scope.into()),
        false,
    )
    .await
}

/// [`proxy_fetch_conditional`] keeping what a 4xx other than "not found" says in upstream's
/// terms: a 401 or 403 is the upstream refusing NORA's credential, or asking for one
/// (`CredentialsRefused`, #1196); a 429 is a rate limit (`RateLimited`, #1191), recorded so the
/// upstream is not asked again before its `Retry-After`, and an upstream still inside such a
/// window is not asked at all. For a format whose callers tell those apart from a missing
/// document (Composer).
pub(crate) async fn proxy_fetch_conditional_refusals(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    auth: Option<UpstreamAuth<'_>>,
    validators: &Validators,
    cb: &CircuitBreakerRegistry,
    scope: impl Into<BreakerScope<'_>>,
) -> Result<Revalidation, ProxyError> {
    conditional_fetch(
        client,
        url,
        (timeout, auth, validators),
        (cb, scope.into()),
        true,
    )
    .await
}

async fn conditional_fetch(
    client: &reqwest::Client,
    url: &str,
    (timeout, auth, validators): (Duration, Option<UpstreamAuth<'_>>, &Validators),
    (cb, scope): (&CircuitBreakerRegistry, BreakerScope<'_>),
    refusals: bool,
) -> Result<Revalidation, ProxyError> {
    let auth_header = upstream_auth_header(auth)?;
    let registry_str = scope.registry().as_str();
    let cb_key = scope.key();
    if refusals {
        cb.rate_limits().check(&cb_key)?;
    }
    let probe = cb.check(&cb_key)?;
    // Observed like proxy_fetch_core. Without it every NuGet metadata upstream call
    // (all of them come through here) was missing from
    // nora_upstream_request_duration_seconds (NoraHighLatency 03.11.2026).
    let observe = |status: &str, started: std::time::Instant| {
        UPSTREAM_REQUEST_DURATION
            .with_label_values(&[registry_str, status])
            .observe(started.elapsed().as_secs_f64());
    };

    for attempt in 0..2 {
        let started = std::time::Instant::now();
        let mut request = client.get(url).timeout(timeout);
        if let Some(value) = &auth_header {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        if let Some(ref etag) = validators.etag {
            request = request.header(header::IF_NONE_MATCH, etag);
        }
        if let Some(ref lm) = validators.last_modified {
            request = request.header(header::IF_MODIFIED_SINCE, lm);
        }

        let err = match request.send().await {
            Ok(response) => {
                let status = response.status();
                if status == reqwest::StatusCode::NOT_MODIFIED {
                    observe("304", started);
                    cb.record_success(&cb_key, probe);
                    return Ok(Revalidation::NotModified);
                }
                if status.is_success() {
                    observe("2xx", started);
                    let new_validators = Validators {
                        etag: header_string(&response, header::ETAG),
                        last_modified: header_string(&response, header::LAST_MODIFIED),
                    };
                    return match read_buffered(response).await {
                        Ok(body) => {
                            cb.record_success(&cb_key, probe);
                            Ok(Revalidation::Modified {
                                body,
                                validators: new_validators,
                            })
                        }
                        // Refused for its size: nora's limit, the upstream is alive.
                        Err(e @ ProxyError::Spool(_)) => {
                            cb.record_success(&cb_key, probe);
                            Err(e)
                        }
                        // Only the whole-body deadline ran out: alive, as in
                        // proxy_fetch_prepared (A026).
                        Err(e @ ProxyError::Timeout(_)) => {
                            body_timeout_is_alive(cb, &cb_key, probe, url);
                            Err(e)
                        }
                        Err(e) => {
                            // 2xx but the body could not be read (e.g. a mid-stream
                            // drop) — a fetch failure for the breaker, as in
                            // proxy_fetch_core; unreported, a half-open probe would
                            // hold its slot until the #585 stall recovery.
                            cb.record_failure(&cb_key, probe);
                            Err(e)
                        }
                    };
                }
                let code = status.as_u16();
                if (400..500).contains(&code) {
                    observe("4xx", started);
                    // 4xx — upstream alive; recover the breaker without clearing a
                    // real failure tally, consistent with proxy_fetch_core (#606).
                    if refusals {
                        match code {
                            401 | 403 => {
                                cb.record_alive(&cb_key, probe);
                                return Err(ProxyError::CredentialsRefused);
                            }
                            429 => {
                                cb.record_alive(&cb_key, probe);
                                let retry_after = response.headers().get(header::RETRY_AFTER);
                                return Err(cb
                                    .rate_limits()
                                    .limited(&cb_key, retry_after.map(|v| v.as_bytes())));
                            }
                            404 => {}
                            // Any other 4xx is no "not found" either: Composer accepts only a
                            // 404 as one and stops at a repository answering anything else.
                            _ => {
                                cb.record_alive(&cb_key, probe);
                                return Err(ProxyError::Network(format!(
                                    "upstream answered {code}"
                                )));
                            }
                        }
                    }
                    let mut err = upstream_4xx(code, response.headers());
                    if matches!(err, ProxyError::Throttled(_)) {
                        cb.record_failure(&cb_key, probe);
                    } else {
                        cb.record_alive(&cb_key, probe);
                    }
                    if let ProxyError::Denied(_, reason) = &mut err {
                        *reason = denied_reason(response).await;
                    }
                    return Err(err);
                }
                if status.is_redirection() {
                    // A redirect the client did not follow (off the upstream's origin): the
                    // upstream answered, as in proxy_fetch_core.
                    observe("3xx", started);
                    cb.record_alive(&cb_key, probe);
                    return Err(ProxyError::Upstream(code));
                }
                observe("5xx", started);
                ProxyError::Upstream(code)
            }
            Err(e) => {
                let e = transport_error(e);
                let label = if matches!(e, ProxyError::Timeout(_)) {
                    "timeout"
                } else {
                    "error"
                };
                observe(label, started);
                e
            }
        };
        if attempt == 0 {
            tracing::debug!(url, error = ?err, "conditional upstream fetch failed, retrying in 1s");
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        cb.record_failure(&cb_key, probe);
        return Err(err);
    }
    cb.record_failure(&cb_key, probe);
    Err(ProxyError::Network("max retries exceeded".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry_type::RegistryType;

    /// review R35: the file URL client under an outbound proxy refuses the proxy's own host
    /// and private addresses, on the first request and on a redirect hop.
    #[tokio::test]
    async fn the_proxied_file_url_client_keeps_the_guard() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let proxies = vec!["egress-proxy".to_string()];
        assert!(refused_content_host(
            "http://EGRESS-PROXY:3128/a.whl",
            &proxies
        ));
        assert!(refused_content_host("http://10.0.0.1/a.whl", &proxies));
        assert!(!refused_content_host(
            "https://files.example/a.whl",
            &proxies
        ));
        assert!(!refused_content_host("https://files.example/a.whl", &[]));

        let server = MockServer::start().await;
        Mock::given(path("/ok"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let port = server.address().port();
        for (hop, to) in [
            ("/private", "http://10.0.0.1/ok".to_string()),
            ("/loopback", format!("http://localhost:{port}/ok")),
        ] {
            Mock::given(path(hop))
                .respond_with(ResponseTemplate::new(302).insert_header("location", to.as_str()))
                .mount(&server)
                .await;
        }
        let tls = crate::config::TlsConfig::default();
        let client = guarded_content_client(&tls, Duration::from_secs(5), proxies).unwrap();
        let ok = client.get(format!("{}/ok", server.uri())).send().await;
        assert_eq!(ok.unwrap().status(), 200);
        for hop in ["/private", "/loopback"] {
            let refused = client.get(format!("{}{hop}", server.uri())).send().await;
            assert!(refused.is_err(), "{hop}: {refused:?}");
        }
    }

    /// A 403 that says it is a rate limit backs off (503 + Retry-After, a breaker
    /// failure); any other 403 stays a refusal (audit A065).
    #[test]
    fn a_rate_limit_403_is_rate_limited() {
        let headers = |pairs: &[(&'static str, String)]| {
            let mut h = reqwest::header::HeaderMap::new();
            for (k, v) in pairs {
                h.insert(*k, v.parse().unwrap());
            }
            h
        };
        let reset = (crate::datetime::now_unix() + 120).to_string();
        let exhausted = headers(&[
            ("x-ratelimit-remaining", "0".into()),
            ("x-ratelimit-reset", reset),
        ]);
        match upstream_4xx(403, &exhausted) {
            ProxyError::Throttled(Some(v)) => {
                let secs: i64 = v.parse().unwrap();
                assert!((100..=120).contains(&secs), "{secs}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            upstream_4xx(403, &headers(&[("x-ratelimit-remaining", "0".into())])),
            ProxyError::Throttled(None)
        ));
        assert!(matches!(
            upstream_4xx(403, &headers(&[("retry-after", "60".into())])),
            ProxyError::Throttled(Some(ref v)) if v == "60"
        ));
        for plain in [
            headers(&[]),
            headers(&[("x-ratelimit-remaining", "41".into())]),
        ] {
            assert!(matches!(
                upstream_4xx(403, &plain),
                ProxyError::Denied(403, None)
            ));
        }
        assert!(matches!(
            upstream_4xx(401, &headers(&[("retry-after", "60".into())])),
            ProxyError::Denied(401, None)
        ));
    }

    /// Every publish handler that buffers its body answers 413 once the body passes
    /// `server.publish_body_limit_mb`, well below the global `body_limit_mb` (C66).
    #[tokio::test]
    async fn buffered_publish_bodies_are_capped_at_the_publish_limit() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::Method;
        let ctx = create_test_context_with_config(|c| {
            c.server.publish_body_limit_mb = 1;
            c.deb.enabled = true;
            c.rpm.enabled = true;
            c.composer.enabled = true;
        });
        let over = vec![b'x'; 1024 * 1024 + 1];
        #[allow(unused_mut)]
        let mut uris = vec![
            "/npm/pkg",
            "/maven2/com/acme/lib/1.0/lib-1.0.jar",
            "/cargo/api/v1/crates/new",
            // Fork: Composer uploads too.
            "/composer/packages/upload/acme/lib/1.0.0",
        ];
        // Not mounted on a --no-default-features (release) build.
        #[cfg(feature = "deb")]
        uris.push("/deb/repo/pool/x.deb");
        #[cfg(feature = "rpm")]
        uris.push("/rpm/repo/x.rpm");
        for uri in uris {
            let resp = send(&ctx.app, Method::PUT, uri, over.clone()).await;
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
        }
        // Under the cap the body reaches the handler (here: invalid JSON).
        let resp = send(&ctx.app, Method::PUT, "/npm/pkg", vec![b'x'; 1024]).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// A body of `chunk` bytes that then stays open until `open` is dropped; counts the
    /// bytes the server pulled.
    fn held_open_body(
        chunk: usize,
        pulled: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        open: tokio::sync::oneshot::Receiver<()>,
    ) -> Body {
        let first = futures::stream::once(async move {
            pulled.fetch_add(chunk, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, std::io::Error>(Bytes::from(vec![0u8; chunk]))
        });
        let rest = futures::stream::once(async move {
            let _ = open.await;
            Ok::<_, std::io::Error>(Bytes::new())
        });
        Body::from_stream(first.chain(rest))
    }

    /// A072: all buffered publish bodies together hold at most `publish_inflight_mb`; one
    /// that would pass it is a 503 with `Retry-After`, and the budget comes back once the
    /// publish holding it is done.
    #[tokio::test]
    async fn buffered_publish_bodies_share_one_inflight_budget() {
        use crate::test_helpers::{create_test_context_with_config, send};
        use axum::http::Method;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ctx = create_test_context_with_config(|c| {
            c.server.publish_inflight_mb = 2;
            c.composer.enabled = true;
        });
        let pulled = std::sync::Arc::new(AtomicUsize::new(0));
        let (close, open) = tokio::sync::oneshot::channel();
        let app = ctx.app.clone();
        let body = held_open_body(2 * MIB as usize, pulled.clone(), open);
        let first = tokio::spawn(async move {
            send(
                &app,
                Method::PUT,
                "/maven2/com/acme/lib/1.0/lib-1.0.jar",
                body,
            )
            .await
            .status()
        });
        while pulled.load(Ordering::SeqCst) < 2 * MIB as usize {
            tokio::task::yield_now().await;
        }
        for uri in ["/npm/pkg", "/composer/packages/upload/acme/lib/1.0.0"] {
            let resp = send(&ctx.app, Method::PUT, uri, vec![b'x'; 16]).await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            assert_eq!(resp.headers()[header::RETRY_AFTER], "10");
        }

        drop(close);
        assert_eq!(first.await.unwrap(), StatusCode::CREATED);
        // The budget is back, all of it: a body that grows to it chunk by chunk reaches the
        // handler (here: invalid JSON).
        let chunks = (0..2).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; MIB as usize])));
        let body = Body::from_stream(futures::stream::iter(chunks));
        let resp = send(&ctx.app, Method::PUT, "/npm/pkg", body).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // A body bigger than the whole budget could never pass: 413, not 503.
        let resp = send(
            &ctx.app,
            Method::PUT,
            "/npm/pkg",
            vec![b'x'; 2 * MIB as usize + 1],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // A body cut short is refused as before, and leaves the budget whole.
        let cut = futures::stream::once(async { Err::<Bytes, _>(std::io::Error::other("reset")) });
        let resp = send(&ctx.app, Method::PUT, "/npm/pkg", Body::from_stream(cut)).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            ctx.state
                .publish_budget
                .as_ref()
                .unwrap()
                .available_permits(),
            2
        );
    }

    /// A072: the permits cover the buffer's allocation, not only the bytes in it: a body
    /// whose growth would double past a budget that is not a power of two takes exactly what
    /// it needs (the capacity check is the `debug_assert` in `read`), and gives it back.
    #[tokio::test]
    async fn the_publish_budget_covers_the_buffer_capacity() {
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.publish_inflight_mb = 3
        });
        let chunks = [MIB as usize, MIB as usize, 1]
            .map(|n| Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; n])));
        let body = Body::from_stream(futures::stream::iter(chunks));
        let read = PublishBody::read(&ctx.state, "npm", body).await;
        let body = read.unwrap_or_else(|_| panic!("fits the budget"));
        assert_eq!(body.0.len(), 2 * MIB as usize + 1);
        let budget = ctx.state.publish_budget.as_ref().unwrap();
        assert_eq!(budget.available_permits(), 0);
        drop(body);
        assert_eq!(budget.available_permits(), 3);
    }

    /// A072: a publish body that stops arriving is refused after the idle deadline instead
    /// of holding its buffer.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_publish_body_is_refused() {
        use crate::test_helpers::{create_test_context, send};
        use axum::http::Method;
        let ctx = create_test_context();
        let pulled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_close, open) = tokio::sync::oneshot::channel::<()>();
        let body = held_open_body(1024, pulled, open);
        let resp = tokio::time::timeout(
            PUBLISH_BODY_IDLE * 2,
            send(&ctx.app, Method::PUT, "/npm/pkg", body),
        )
        .await
        .expect("a stalled body is answered");
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    }

    /// A072: Maven, npm and deb publishes decide the namespace scope on the URL before they
    /// read any of the body: an out-of-scope caller is answered with nothing pulled.
    #[tokio::test]
    async fn out_of_scope_publishes_are_refused_before_the_body_is_read() {
        use crate::auth::NamespaceAuthority;
        use crate::config::ScopeEnforcement;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.deb.enabled = true;
            c.rpm.enabled = true;
        });
        let authority = NamespaceAuthority::from_oidc_scope(
            "ci",
            &["vscode/**".to_string()],
            ScopeEnforcement::Enforce,
        );
        #[allow(unused_mut)]
        let mut cases = vec![
            (maven_routes(), "/maven2/com/other/lib/1.0/lib-1.0.jar"),
            (npm_routes(), "/npm/other-package"),
            (
                npm_routes(),
                "/npm/-/package/other-package/dist-tags/latest",
            ),
            (npm_routes(), "/npm/other-package/-rev/1-abc"),
        ];
        #[cfg(feature = "deb")]
        cases.push((deb_routes(), "/deb/other/pool/x.deb"));
        #[cfg(feature = "rpm")]
        cases.push((rpm_routes(), "/rpm/other/x.rpm"));
        for (routes, uri) in cases {
            let app = routes
                .layer(axum::Extension(authority.clone()))
                .with_state(ctx.state.clone());
            let pulled = std::sync::Arc::new(AtomicUsize::new(0));
            let (_close, open) = tokio::sync::oneshot::channel::<()>();
            let req = axum::http::Request::put(uri)
                .body(held_open_body(MIB as usize, pulled.clone(), open))
                .unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(5), app.oneshot(req))
                .await
                .unwrap_or_else(|_| panic!("{uri}: answered without the body"))
                .unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(pulled.load(Ordering::SeqCst), 0, "{uri}");
        }
    }

    /// C54: only NuGet's flat container, or a provenance record whose digest is still
    /// the object's pin, proves a cached copy came from an upstream.
    #[tokio::test]
    async fn only_a_recorded_proxy_fill_is_a_proxied_copy() {
        use sha2::Digest;
        let ctx = crate::test_helpers::create_test_context();
        let storage = &ctx.state.storage;
        let digest = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));
        assert!(is_proxied_copy(storage, "nuget/flatcontainer/a/1.0.0/a.1.0.0.nupkg").await);
        assert!(is_proxied_copy(storage, "helm/charts/demo/repo/demo-1.0.0.tgz").await);

        let tgz = "npm/a/tarballs/a-1.0.0.tgz";
        storage.put(tgz, b"published").await.unwrap();
        assert!(!is_proxied_copy(storage, tgz).await, "no provenance");
        let record = format!("npm:https://r.example\n{}", digest(b"upstream"));
        storage
            .put(&npm::origin_key(tgz), record.as_bytes())
            .await
            .unwrap();
        assert!(
            !is_proxied_copy(storage, tgz).await,
            "provenance of other bytes"
        );
        storage.put(tgz, b"upstream").await.unwrap();
        assert!(is_proxied_copy(storage, tgz).await);

        let whl = "pypi/a/a-1.0-py3-none-any.whl";
        storage.put(whl, b"wheel").await.unwrap();
        assert!(
            !is_proxied_copy(storage, whl).await,
            "an upload has no marker"
        );
        storage
            .put(&pypi::proxied_marker_key(whl), digest(b"wheel").as_bytes())
            .await
            .unwrap();
        assert!(is_proxied_copy(storage, whl).await);
    }

    /// C53: an immutable cache write of a spooled body serialises with an upload of the
    /// same file on its publish lock, so an upload that got there first wins: the fill
    /// neither overwrites it nor reports a write (after which provenance would follow).
    #[tokio::test(start_paused = true)]
    async fn spooled_immutable_cache_write_never_overwrites_an_upload() {
        use sha2::Digest;
        let ctx = crate::test_helpers::create_test_context();
        let state = ctx.state.clone();
        let key = "pypi/race/race-1.0.tar.gz";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool");
        std::fs::write(&path, b"upstream").unwrap();
        let body = ProxyBody::File(std::sync::Arc::new(SpoolFile {
            path,
            sha256: hex::encode(sha2::Sha256::digest(b"upstream")),
            len: 8,
            _reservation: state.spool.reserve(8).unwrap(),
        }));

        // An upload holds the lock from its existence check through its write.
        let lock = state.publish_lock(key);
        let upload = lock.lock().await;
        let fill = tokio::spawn({
            let state = state.clone();
            async move { body.cache(&state, key, true).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!fill.is_finished(), "the fill waits for the upload");
        state.storage.put(key, b"uploaded").await.unwrap();
        drop(upload);
        assert!(!fill.await.unwrap().unwrap(), "the fill does not write");
        assert_eq!(&state.storage.get(key).await.unwrap()[..], b"uploaded");
    }

    /// R55: the same against a commit in another process (`nora import`), which no lock of this
    /// one orders: a file stored after the fill found the key free and before its upload ended
    /// stays, and the fill reports no write. Before, it checked, then wrote unconditionally.
    #[tokio::test]
    async fn spooled_immutable_cache_write_never_overwrites_another_process() {
        use crate::registry::nuget::two_process_tests::{bucket, gated_process_with};
        use sha2::Digest;
        let bucket = bucket();
        let key = "pypi/race/race-2.0.tar.gz";
        let (a, gate) = gated_process_with(&bucket, "put_from_path", key, |_| {});
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool");
        std::fs::write(&path, b"upstream").unwrap();
        let body = ProxyBody::File(std::sync::Arc::new(SpoolFile {
            path,
            sha256: hex::encode(sha2::Sha256::digest(b"upstream")),
            len: 8,
            _reservation: a.state.spool.reserve(8).unwrap(),
        }));
        let fill = tokio::spawn({
            let state = a.state.clone();
            async move { body.cache(&state, key, true).await }
        });
        gate.wait_reached().await;
        let import = crate::Storage::from_backend(std::sync::Arc::clone(&bucket));
        import.put(key, b"imported").await.unwrap();
        gate.open();
        assert!(!fill.await.unwrap().unwrap(), "the fill does not write");
        assert_eq!(&import.get(key).await.unwrap()[..], b"imported");
    }

    /// 404 only when an upstream said "not found"; 502 when upstreams were asked and every
    /// one failed; 404 with no upstream at all.
    /// #1335: a 429 or 503 a client gets never names the upstream; its address is the operator's.
    #[tokio::test(start_paused = true)]
    async fn the_answer_to_a_client_names_no_upstream() {
        let key = "maven:https://mirror.internal.example/maven2";
        let body = |r: Response| async move {
            String::from_utf8(
                axum::body::to_bytes(r.into_body(), 1 << 16)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap()
        };
        let mut limited = UpstreamMiss::default();
        limited.record(&ProxyError::RateLimited {
            key: key.into(),
            retry_after: 7,
            until: tokio::time::Instant::now() + std::time::Duration::from_secs(7),
        });
        let r = limited.response("maven", "com/example/x.jar");
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let text = body(r).await;
        assert_eq!(
            text,
            "upstream is rate-limiting NORA, retry after 7 seconds"
        );
        let mut open = UpstreamMiss::default();
        open.record(&ProxyError::CircuitOpen(key.into()));
        let r = open.response("maven", "com/example/x.jar");
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let text = body(r).await;
        assert!(!text.contains("mirror.internal"), "{text}");
        assert_eq!(body(circuit_open_response(key)).await, CIRCUIT_OPEN_BODY);
    }

    #[test]
    fn a_miss_is_not_found_only_when_an_upstream_said_so() {
        use axum::http::StatusCode;
        let miss = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m.status()
        };
        let down = || ProxyError::Upstream(503);
        let unreachable = || ProxyError::Network("refused".into());
        let open = || ProxyError::CircuitOpen("maven".into());
        assert_eq!(miss(&[]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::NotFound]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::Upstream(401)]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::Upstream(499)]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::Upstream(500)]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[ProxyError::Upstream(399)]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[down()]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[unreachable()]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[open()]), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(miss(&[down(), unreachable()]), StatusCode::BAD_GATEWAY);
        assert_eq!(miss(&[down(), ProxyError::NotFound]), StatusCode::NOT_FOUND);
        assert_eq!(miss(&[ProxyError::NotFound, down()]), StatusCode::NOT_FOUND);

        // One upstream asked under two names: not found under one and failed under the
        // other is a failed upstream; another upstream's "not found" still decides 404.
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let folded = |upstreams: &[UpstreamMiss]| {
            let mut m = UpstreamMiss::default();
            for u in upstreams {
                m.record_upstream(u);
            }
            m.status()
        };
        let hub = asked(&[ProxyError::NotFound, down()]);
        let gone = asked(&[ProxyError::NotFound, ProxyError::NotFound]);
        assert_eq!(folded(&[]), StatusCode::NOT_FOUND);
        assert_eq!(folded(&[asked(&[])]), StatusCode::NOT_FOUND);
        assert_eq!(
            folded(&[asked(&[ProxyError::NotFound, down()])]),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(folded(&[gone]), StatusCode::NOT_FOUND);
        assert_eq!(
            folded(&[hub, asked(&[ProxyError::NotFound])]),
            StatusCode::NOT_FOUND
        );
    }

    /// A miss is unanswered only when every upstream asked failed or was skipped for its open
    /// breaker: one "not found", one refused credential or one rate limit is an answer, and a miss
    /// that asked nobody is not an outage.
    #[test]
    fn a_miss_is_unanswered_only_when_every_upstream_failed_or_was_skipped() {
        let miss = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let down = || ProxyError::Upstream(503);
        let unreachable = || ProxyError::Network("refused".into());
        let open = || ProxyError::CircuitOpen("docker".into());
        let limited = || ProxyError::RateLimited {
            key: "docker".into(),
            retry_after: 7,
            until: tokio::time::Instant::now() + std::time::Duration::from_secs(7),
        };
        for answers in [
            vec![down()],
            vec![unreachable()],
            vec![open()],
            vec![down(), open()],
            vec![unreachable(), down()],
        ] {
            assert!(miss(&answers).unanswered(), "{answers:?}");
        }
        for answers in [
            vec![],
            vec![ProxyError::NotFound],
            vec![ProxyError::Upstream(404)],
            vec![down(), ProxyError::NotFound],
            vec![ProxyError::CredentialsRefused],
            vec![down(), ProxyError::CredentialsRefused],
            vec![open(), ProxyError::CredentialsRefused],
            vec![limited()],
            vec![unreachable(), limited()],
        ] {
            assert!(!miss(&answers).unanswered(), "{answers:?}");
        }
        // Folded over the names one upstream was asked under: a failure under one name and
        // "not found" under the other is a failed upstream, so still no answer.
        let mut folded = UpstreamMiss::default();
        folded.record_upstream(&miss(&[ProxyError::NotFound, down()]));
        assert!(folded.unanswered());
    }

    /// #1196: an upstream that refused NORA's credentials did not say "not found": alone it is
    /// a 502 that says so; another upstream's "not found" still decides 404, as for an outage.
    #[test]
    fn a_refused_credential_fails_the_miss_and_is_named() {
        use axum::http::StatusCode;
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let folded = |upstreams: &[UpstreamMiss]| {
            let mut m = UpstreamMiss::default();
            for u in upstreams {
                m.record_upstream(u);
            }
            m
        };
        let refused = || ProxyError::CredentialsRefused;
        let down = || ProxyError::Upstream(503);
        #[rustfmt::skip]
        let rows: &[(&[&[ProxyError]], StatusCode, bool)] = &[
            // per upstream, the answers under each name it was asked; status; named refused
            (&[&[refused()]],                                StatusCode::BAD_GATEWAY, true),
            (&[&[refused(), refused()]],                     StatusCode::BAD_GATEWAY, true),
            // one upstream, two names (library/): refused under one is not "not found"
            (&[&[ProxyError::NotFound, refused()]],          StatusCode::BAD_GATEWAY, true),
            (&[&[refused(), ProxyError::NotFound]],          StatusCode::BAD_GATEWAY, true),
            // the chain: another upstream's "not found" decides
            (&[&[refused()], &[ProxyError::NotFound]],       StatusCode::NOT_FOUND,   false),
            (&[&[ProxyError::Upstream(404)], &[refused()]],  StatusCode::NOT_FOUND,   false),
            // refused and down: a 502 that names the refusal
            (&[&[refused()], &[down()]],                     StatusCode::BAD_GATEWAY, true),
            (&[&[down()], &[refused()]],                     StatusCode::BAD_GATEWAY, true),
            // no refusal: as before
            (&[&[down()]],                                   StatusCode::BAD_GATEWAY, false),
            (&[],                                            StatusCode::NOT_FOUND,   false),
        ];
        for (upstreams, status, named) in rows {
            let each: Vec<UpstreamMiss> = upstreams.iter().map(|a| asked(a)).collect();
            let miss = folded(&each);
            assert_eq!(miss.status(), *status, "{upstreams:?}");
            assert_eq!(miss.credentials_refused(), *named, "{upstreams:?}");
        }
    }

    /// #1198: an upstream skipped for its open breaker was not asked. An answer from another
    /// upstream still decides 404; otherwise the miss is the 503 an open breaker always was,
    /// naming the first skipped upstream, even beside upstreams that failed.
    #[tokio::test]
    async fn an_open_breaker_is_503_unless_an_upstream_answered() {
        use axum::http::StatusCode;
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let open = |key: &str| ProxyError::CircuitOpen(key.into());
        let down = || ProxyError::Upstream(503);
        let refused = || ProxyError::CredentialsRefused;
        let a = "docker:https://a.example";
        let b = "docker:https://b.example";
        #[rustfmt::skip]
        let rows: &[(&[&[ProxyError]], StatusCode, Option<&str>)] = &[
            // per upstream, the answers under each name it was asked; status; key in the body
            (&[&[open(a)]],                                StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a), open(a)]],                       StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a)], &[open(b)]],                    StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a)], &[down()]],                     StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[down()], &[open(b)]],                     StatusCode::SERVICE_UNAVAILABLE, Some(b)),
            (&[&[open(a)], &[refused()]],                  StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            (&[&[open(a)], &[ProxyError::NotFound]],       StatusCode::NOT_FOUND,           None),
            (&[&[ProxyError::Upstream(400)], &[open(b)]],  StatusCode::NOT_FOUND,           None),
            // one upstream, two names (library/): open under one is not "not found"
            (&[&[ProxyError::NotFound, open(a)]],          StatusCode::SERVICE_UNAVAILABLE, Some(a)),
            // no open breaker: as before
            (&[&[down()], &[down()]],                      StatusCode::BAD_GATEWAY,         None),
        ];
        for (upstreams, status, key) in rows {
            let mut miss = UpstreamMiss::default();
            for u in upstreams.iter().map(|a| asked(a)) {
                miss.record_upstream(&u);
            }
            assert_eq!(miss.status(), *status, "{upstreams:?}");
            assert!(!miss.credentials_refused(), "{upstreams:?}");
            assert_eq!(miss.open_key(), *key, "{upstreams:?}");
            let response = miss.response("docker", "x");
            assert_eq!(response.status(), *status, "{upstreams:?}");
            if let Some(key) = key {
                assert_eq!(
                    response.headers().get("retry-after").map(|v| v.as_bytes()),
                    Some(b"30".as_slice()),
                    "{upstreams:?}"
                );
                let body = axum::body::to_bytes(response.into_body(), 1 << 16)
                    .await
                    .unwrap();
                // The body names no upstream (#1335); the key is only in the log.
                assert_eq!(
                    body.as_ref(),
                    CIRCUIT_OPEN_BODY.as_bytes(),
                    "{upstreams:?} {key}"
                );
            }
        }
    }

    /// Every caller hands `circuit_open_response` what `CircuitBreakerRegistry::check` put in
    /// `CircuitOpen`: for a per-upstream breaker, the upstream's URL. The 503 names no upstream at
    /// all (#1335, which replaced the fork's registry-only wording), so an internal mirror's host,
    /// path or a token in its query never reaches a client.
    #[tokio::test]
    async fn the_circuit_open_503_names_no_upstream() {
        for key in [
            "npm",
            "maven:https://mirror.internal:8443/repo?token=s3cr3t",
        ] {
            let response = circuit_open_response(key);
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = axum::body::to_bytes(response.into_body(), 1 << 16)
                .await
                .unwrap();
            assert_eq!(body.as_ref(), CIRCUIT_OPEN_BODY.as_bytes(), "{key}");
            let body = String::from_utf8_lossy(&body);
            for secret in ["mirror.internal", "8443", "token", "s3cr3t", "maven"] {
                assert!(!body.contains(secret), "{key}: {body}");
            }
        }
    }

    #[tokio::test]
    async fn test_proxy_fetch_invalid_url() {
        let client = reqwest::Client::new();
        let cb = crate::circuit_breaker::CircuitBreakerRegistry::new(
            crate::config::CircuitBreakerConfig::default(),
        );
        let result = proxy_fetch(
            &client,
            "http://127.0.0.1:1/nonexistent",
            Duration::from_secs(2),
            None,
            &cb,
            RegistryType::Docker, // arbitrary variant, testing proxy logic not registry type
        )
        .await;
        assert!(matches!(result, Err(ProxyError::Network(_))));
    }

    // --- Policy/geo upstream block observability (#881) ---

    #[test]
    fn policy_block_reason_detects_waf_geo() {
        use reqwest::header::HeaderMap;
        let mut geo = HeaderMap::new();
        geo.insert("x-amzn-waf-reason", "geo".parse().unwrap());
        assert_eq!(policy_block_reason(&geo), Some("geo"));

        let mut other = HeaderMap::new();
        other.insert("x-amzn-waf-reason", "rate-based".parse().unwrap());
        assert_eq!(policy_block_reason(&other), Some("waf"));

        // A genuine 4xx (no WAF signature) is not a policy block.
        assert_eq!(policy_block_reason(&HeaderMap::new()), None);
    }

    /// A geo-blocked upstream 4xx (WAF `x-amzn-waf-reason: geo`) bumps the policy-block
    /// metric and is still relayed as `NotFound`; a plain 4xx does neither (#881).
    #[tokio::test]
    async fn upstream_waf_geo_block_surfaced_but_plain_4xx_silent() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Geo-blocked upstream: 404 + x-amzn-waf-reason: geo.
        let blocked = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404).insert_header("x-amzn-waf-reason", "geo"))
            .mount(&blocked)
            .await;
        let reg = RegistryType::Terraform;
        let before = UPSTREAM_POLICY_BLOCKED_TOTAL
            .with_label_values(&[reg.as_str(), "geo"])
            .get();
        let r = proxy_fetch_text(
            &reqwest::Client::new(),
            &blocked.uri(),
            Duration::from_secs(5),
            None,
            None,
            &noop_cb(),
            reg,
        )
        .await;
        assert!(matches!(r, Err(ProxyError::NotFound)));
        assert_eq!(
            UPSTREAM_POLICY_BLOCKED_TOTAL
                .with_label_values(&[reg.as_str(), "geo"])
                .get(),
            before + 1,
            "a WAF geo 4xx must bump the policy-block metric"
        );

        // Control: a plain 404 (no WAF signature) must NOT bump the metric.
        let plain = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&plain)
            .await;
        let reg2 = RegistryType::Cargo;
        let before2 = UPSTREAM_POLICY_BLOCKED_TOTAL
            .with_label_values(&[reg2.as_str(), "geo"])
            .get();
        let r2 = proxy_fetch_text(
            &reqwest::Client::new(),
            &plain.uri(),
            Duration::from_secs(5),
            None,
            None,
            &noop_cb(),
            reg2,
        )
        .await;
        assert!(matches!(r2, Err(ProxyError::NotFound)));
        assert_eq!(
            UPSTREAM_POLICY_BLOCKED_TOTAL
                .with_label_values(&[reg2.as_str(), "geo"])
                .get(),
            before2,
            "a plain 4xx must NOT bump the policy-block metric"
        );
    }

    // --- Conditional revalidation (#596) ---

    fn noop_cb() -> CircuitBreakerRegistry {
        CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig::default())
    }

    /// Concurrent cold misses on one key share one upstream fetch and one body;
    /// exactly one caller is told it fetched (and so owns the cache write).
    #[tokio::test]
    async fn proxy_fetch_shared_coalesces_concurrent_misses() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"artifact".to_vec())
                    .set_delay(Duration::from_millis(300)),
            )
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context_with_config(|_| {});
        let state = &ctx.state;
        let url = upstream.uri();

        let calls = (0..8).map(|_| {
            let fetch = proxy_fetch_bytes(
                &state.http_client,
                &url,
                Duration::from_secs(5),
                None,
                &state.circuit_breaker,
                RegistryType::Npm,
            );
            proxy_fetch_shared(state, "npm/x/-/x-1.0.0.tgz", "npm", 5, fetch)
        });
        let results = futures::future::join_all(calls).await;

        assert_eq!(upstream.received_requests().await.unwrap().len(), 1);
        let mut fetchers = 0;
        for r in results {
            let (body, fetched) = r.unwrap();
            assert_eq!(&body[..], b"artifact");
            fetchers += usize::from(fetched);
        }
        assert_eq!(fetchers, 1, "only the leader owns the cache write");
    }

    /// An upstream on a raw socket that answers 200 with a chunked body: `chunks`
    /// chunks of `chunk_len` bytes, `gap` apart. No `Content-Length`, so the reader
    /// learns the size only by counting.
    async fn chunked_upstream(chunks: usize, chunk_len: usize, gap: Duration) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    for _ in 0..chunks {
                        tokio::time::sleep(gap).await;
                        let mut chunk = format!("{chunk_len:x}\r\n").into_bytes();
                        chunk.extend(std::iter::repeat_n(b'x', chunk_len));
                        chunk.extend_from_slice(b"\r\n");
                        if sock.write_all(&chunk).await.is_err() {
                            return;
                        }
                    }
                    let _ = sock.write_all(b"0\r\n\r\n").await;
                });
            }
        });
        format!("http://{addr}/a")
    }

    /// An upstream on a raw socket that answers 200 with a chunked body in two halves:
    /// the first at once, the second when `release` is notified. Counts its connections.
    async fn gated_upstream(
        release: std::sync::Arc<tokio::sync::Notify>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let (release, seen) = (
                    std::sync::Arc::clone(&release),
                    std::sync::Arc::clone(&seen),
                );
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let head =
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    release.notified().await;
                    let _ = sock.write_all(b"5\r\nworld\r\n0\r\n\r\n").await;
                });
            }
        });
        (format!("http://{addr}/a"), hits)
    }

    fn mem(body: &ProxyBody) -> &[u8] {
        match body {
            ProxyBody::Mem(b) => b,
            ProxyBody::File(_) => panic!("expected an in-memory body"),
        }
    }

    /// R4-P05: a cached artifact carries the SHA-256 its read established (the pin the
    /// storage gate verified, or for a copy stored before pins one hash taken at the
    /// read), and `digest()` answers from it for every gate instead of hashing the
    /// body again per gate.
    #[tokio::test]
    async fn cached_artifact_carries_the_digest_of_its_read() {
        use sha2::Digest;
        let ctx = crate::test_helpers::create_test_context();
        let state = &ctx.state;
        let hex_of = |b: &[u8]| hex::encode(sha2::Sha256::digest(b));

        state
            .storage
            .put("npm/p/tarballs/p-1.0.0.tgz", b"pinned")
            .await
            .unwrap();
        let (artifact, pinned) =
            read_cached_artifact_pinned(state, "npm", "npm/p/tarballs/p-1.0.0.tgz", false)
                .await
                .unwrap()
                .unwrap();
        assert!(pinned);
        assert!(
            matches!(&artifact, CachedArtifact::Buffered { sha256, .. } if *sha256 == hex_of(b"pinned"))
        );
        assert_eq!(artifact.digest(), format!("sha256:{}", hex_of(b"pinned")));

        let legacy = ctx._tempdir.path().join("npm/p/tarballs/p-0.9.0.tgz");
        std::fs::write(&legacy, b"no pin").unwrap();
        let (artifact, pinned) =
            read_cached_artifact_pinned(state, "npm", "npm/p/tarballs/p-0.9.0.tgz", false)
                .await
                .unwrap()
                .unwrap();
        assert!(!pinned);
        assert_eq!(artifact.digest(), format!("sha256:{}", hex_of(b"no pin")));
    }

    /// An artifact held whole in memory (spooling off) is capped as a buffered body; one
    /// that spools keeps the artifact cap alone.
    #[test]
    fn artifact_in_memory_is_under_the_buffered_cap() {
        assert_eq!(
            artifact_cap(0, Some(2048 * MIB), 512 * MIB),
            Some(512 * MIB)
        );
        assert_eq!(artifact_cap(0, Some(64 * MIB), 512 * MIB), Some(64 * MIB));
        assert_eq!(artifact_cap(0, None, 512 * MIB), Some(512 * MIB));
        assert_eq!(
            artifact_cap(16 * MIB, Some(2048 * MIB), 512 * MIB),
            Some(2048 * MIB)
        );
        assert_eq!(artifact_cap(16 * MIB, None, 512 * MIB), None);
    }

    /// In-memory bodies kept for a retry share one budget: a fill that does not fit is
    /// not kept, and room comes back when a kept one is dropped.
    #[test]
    fn kept_orphan_bodies_share_a_budget() {
        assert!(OrphanMem::reserve_len(ORPHAN_MEM_MAX + 1).is_none());
        let before = ORPHAN_MEM_HELD.load(std::sync::atomic::Ordering::Acquire);
        let room = OrphanMem::reserve_len(MIB).expect("a small body fits");
        drop(room);
        // Other tests may hold room at the same time: only this one's share is checked.
        assert!(ORPHAN_MEM_HELD.load(std::sync::atomic::Ordering::Acquire) <= before + MIB);
    }

    /// A fill goes on for as long as a request waits on its flight, however long. With
    /// nobody waiting it is given up after `UNATTENDED_FILL_LIMIT`, and a retry that
    /// joins meanwhile starts that time over.
    #[tokio::test(start_paused = true)]
    async fn unattended_fill_is_given_up_after_its_limit() {
        let never = || std::future::pending::<Result<(), ProxyError>>();
        let request = Seat::waiting("fetch:test/attendance");
        let task = request.of_task();
        let attended = tokio::time::timeout(
            UNATTENDED_FILL_LIMIT * 10,
            while_attended(never(), &task.waiters),
        )
        .await;
        assert!(
            attended.is_err(),
            "an attended fill has no deadline of its own"
        );

        // The request leaves; a retry joins before the limit and leaves again.
        drop(request);
        let fill = tokio::spawn({
            let waiters = std::sync::Arc::clone(&task.waiters);
            async move {
                let started = tokio::time::Instant::now();
                let out = while_attended(never(), &waiters).await;
                (out, started.elapsed())
            }
        });
        tokio::time::sleep(UNATTENDED_FILL_LIMIT - Duration::from_secs(1)).await;
        let retry = Seat::waiting("fetch:test/attendance");
        assert!(
            std::sync::Arc::ptr_eq(&retry.waiters, &task.waiters),
            "a retry joins the running flight's waiters"
        );
        tokio::time::sleep(UNATTENDED_FILL_LIMIT).await;
        assert!(!fill.is_finished(), "attended again: not given up");
        drop(retry);
        let (abandoned, elapsed) = fill.await.unwrap();
        assert!(
            matches!(abandoned, Err(ProxyError::Timeout(_))),
            "{abandoned:?}"
        );
        assert_eq!(
            elapsed,
            UNATTENDED_FILL_LIMIT * 3 - Duration::from_secs(1),
            "the limit runs from the moment the last waiter left"
        );

        drop(task);
        assert!(
            !FLIGHT_WAITERS.lock().contains_key("fetch:test/attendance"),
            "the entry leaves with the last seat"
        );
    }

    /// Fills that run with nobody waiting are few: past `UNATTENDED_FILLS_MAX` one is
    /// given up at once instead of holding its buffer for a client that left.
    #[tokio::test(start_paused = true)]
    async fn unattended_fills_are_bounded_in_number() {
        let places: Vec<_> = std::iter::from_fn(UnattendedFill::take).collect();
        assert!(places.len() <= UNATTENDED_FILLS_MAX);
        let seat = Seat::waiting("fetch:test/bounded");
        let task = seat.of_task();
        drop(seat);
        let started = tokio::time::Instant::now();
        let out = while_attended(
            std::future::pending::<Result<(), ProxyError>>(),
            &task.waiters,
        )
        .await;
        assert!(matches!(out, Err(ProxyError::Timeout(_))), "{out:?}");
        assert_eq!(started.elapsed(), Duration::ZERO, "given up at once");
    }

    /// A miss whose upstream answered with a body NORA could not take is the spool's answer
    /// (507 over the size cap, 503 busy), as the single-upstream formats answer it: that
    /// upstream has the artifact, so "not found" from another upstream, in either order, never
    /// makes it a 404 (a 641 MB Maven jar was).
    #[test]
    fn a_body_nora_refused_is_never_a_404() {
        for (refused, want) in [
            (SpoolError::TooLarge(MIB), StatusCode::INSUFFICIENT_STORAGE),
            (SpoolError::Busy, StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let refused = ProxyError::Spool(refused);
            assert_eq!(UpstreamMiss::of(&refused).status(), want);
            let mut miss = UpstreamMiss::of(&refused);
            miss.record(&ProxyError::NotFound);
            assert_eq!(miss.status(), want);
            let mut miss = UpstreamMiss::of(&ProxyError::NotFound);
            miss.record(&refused);
            assert_eq!(miss.status(), want);
            assert_eq!(miss.response("test", "p").status(), want);
            assert_eq!(miss.open_key(), None);
        }
    }

    /// R4-P03: a client that disconnects while its cold miss is being downloaded does
    /// not cancel the download. Its retry joins the same fill (one upstream request in
    /// all), gets the body, and is the one that caches it. Before, the dropped request
    /// dropped the fetch, and the retry started from zero.
    #[tokio::test]
    async fn client_disconnect_mid_fill_keeps_the_fill_and_a_retry_joins_it() {
        use std::sync::atomic::Ordering;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (url, hits) = gated_upstream(std::sync::Arc::clone(&release)).await;
        let ctx = crate::test_helpers::create_test_context();
        let state = ctx.state.clone();

        let first = tokio::spawn({
            let (state, url) = (state.clone(), url.clone());
            async move { fetch_artifact(&state, "npm/x", &url, 5).await }
        });
        while hits.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        // The client gives up mid-download.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        // Its retry arrives while the fill is still running, then upstream finishes.
        let retry = tokio::spawn({
            let (state, url) = (state.clone(), url.clone());
            async move { fetch_artifact(&state, "npm/x", &url, 5).await }
        });
        tokio::task::yield_now().await;
        release.notify_waiters();
        let (body, cache) = retry.await.unwrap().unwrap();
        assert_eq!(mem(&body), b"helloworld");
        assert!(
            cache.settle(),
            "the retry caches the fill its first attempt started"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "one upstream download in all"
        );

        // The fill is still held for late retries, but its caching duty is taken.
        let (again, cache) = fetch_artifact(&state, "npm/x", &url, 5).await.unwrap();
        assert_eq!(mem(&again), b"helloworld");
        assert!(!cache.settle(), "only one request caches an orphaned fill");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// R4-P03: a fill whose client went away and that ended with nobody waiting is
    /// kept for the retry that comes after it ended.
    #[tokio::test]
    async fn orphaned_fill_is_kept_for_a_retry_after_it_ended() {
        use std::sync::atomic::Ordering;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (url, hits) = gated_upstream(std::sync::Arc::clone(&release)).await;
        let ctx = crate::test_helpers::create_test_context();
        let state = ctx.state.clone();
        let first = tokio::spawn({
            let (state, url) = (state.clone(), url.clone());
            async move { fetch_artifact(&state, "npm/y", &url, 5).await }
        });
        while hits.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        release.notify_waiters();
        // Whether the retry lands before or after the fill ends, it is served by it.
        let (body, cache) = fetch_artifact(&state, "npm/y", &url, 5).await.unwrap();
        assert_eq!(mem(&body), b"helloworld");
        assert!(cache.settle());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    /// A request that got its own fill and went away before deciding to cache it (the
    /// client left while its gates ran) hands the fill to the next request for the key,
    /// as a fill whose client left mid-download is: one upstream request in all.
    #[tokio::test]
    async fn fill_dropped_before_its_cache_decision_goes_to_the_next_request() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"artifact".to_vec()))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context();
        let state = ctx.state.clone();
        let url = upstream.uri();

        let (got_tx, got_rx) = tokio::sync::oneshot::channel();
        let first = tokio::spawn({
            let (state, url) = (state.clone(), url.clone());
            async move {
                let fill = fetch_artifact(&state, "npm/handoff", &url, 5).await;
                let _ = got_tx.send(());
                // Its gates: the client leaves before they end.
                std::future::pending::<()>().await;
                drop(fill);
            }
        });
        got_rx.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let (body, duty) = fetch_artifact(&state, "npm/handoff", &url, 5)
            .await
            .unwrap();
        assert_eq!(mem(&body), b"artifact");
        assert!(duty.settle(), "the next request caches the fill");
        assert_eq!(upstream.received_requests().await.unwrap().len(), 1);
    }

    /// An upstream that answered 429 with `retry_after` seconds.
    fn limited_for(retry_after: u64) -> ProxyError {
        ProxyError::RateLimited {
            key: format!("docker:http://limited-{retry_after}"),
            retry_after,
            until: tokio::time::Instant::now() + std::time::Duration::from_secs(retry_after),
        }
    }

    /// #1339: the `Retry-After` of a rate-limited miss is what is left of the window when NORA
    /// answers, not what the upstream said when it was asked: asking the other upstreams takes
    /// time. Several upstreams: the one whose window ends first decides, by deadline, not by the
    /// seconds each said. A miss folded in later (Docker's per-upstream misses) keeps its
    /// deadline. A window that ran out before the answer is still a 429, with the 1 s minimum.
    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_miss_answers_what_is_left_of_its_window() {
        use crate::circuit_breaker::RateLimits;
        use std::time::Duration;
        let limits = RateLimits::default();
        let left = |miss: &UpstreamMiss| {
            miss.rate_limited()
                .map(|(key, secs)| (key.to_string(), secs))
        };
        let mut wrong = Vec::new();

        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://a", Some(b"30")));
        tokio::time::advance(Duration::from_secs(12)).await;
        if left(&miss) != Some(("maven:http://a".into(), 18)) {
            wrong.push(format!(
                "12 s after a 30 s window: {:?}, want 18",
                left(&miss)
            ));
        }

        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://b", Some(b"7")));
        tokio::time::advance(Duration::from_secs(4)).await;
        miss.record(&limits.limited("maven:http://c", Some(b"5")));
        if left(&miss) != Some(("maven:http://b".into(), 3)) {
            wrong.push(format!(
                "7 s at t=0 and 5 s at t=4: {:?}, want b with 3",
                left(&miss)
            ));
        }

        // One upstream twice in a miss, its window grown meanwhile: the other one now ends first.
        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://f", Some(b"5")));
        miss.record(&limits.limited("maven:http://g", Some(b"20")));
        miss.record(&limits.limited("maven:http://f", Some(b"60")));
        if left(&miss) != Some(("maven:http://g".into(), 20)) {
            wrong.push(format!(
                "a grown window and another: {:?}, want g with 20",
                left(&miss)
            ));
        }

        let asked = UpstreamMiss::of(&limits.limited("docker:http://d", Some(b"40")));
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut miss = UpstreamMiss::default();
        miss.record_upstream(&asked);
        if left(&miss) != Some(("docker:http://d".into(), 30)) {
            wrong.push(format!("folded in 10 s later: {:?}, want 30", left(&miss)));
        }
        // Maestra: no `for_listing` (the fork's Docker tags listing is its own, R4-R09).

        let mut miss = UpstreamMiss::default();
        miss.record(&limits.limited("maven:http://e", Some(b"1")));
        tokio::time::advance(Duration::from_secs(3)).await;
        if miss.status() != StatusCode::TOO_MANY_REQUESTS || left(&miss).map(|(_, s)| s) != Some(1)
        {
            wrong.push(format!(
                "run out before the answer: {} {:?}",
                miss.status(),
                left(&miss)
            ));
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// #1191: an upstream that rate-limited NORA said nothing about the artifact: alone it is a
    /// 429, never 404, and an upstream asked under two names that answered 404 to one and 429
    /// to the other did not say "not found" either. A real 404 stays 404.
    #[test]
    fn an_upstream_rate_limit_is_not_a_missing_artifact() {
        use axum::http::StatusCode;
        assert_eq!(
            UpstreamMiss::of(&limited_for(7)).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            UpstreamMiss::of(&ProxyError::Upstream(404)).status(),
            StatusCode::NOT_FOUND
        );

        let mut hub = UpstreamMiss::default();
        hub.record(&ProxyError::Upstream(404));
        hub.record(&limited_for(7));
        let mut folded = UpstreamMiss::default();
        folded.record_upstream(&hub);
        assert_eq!(folded.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// #1191: a rate limit decides the miss over every other answer — "not found" (the
    /// artifact may be on the limited upstream), a refused credential, an open breaker, a
    /// failure — as a 429 with the shortest wait among the limited upstreams, folded or not.
    /// Clients retry a 429 and not a 5xx (measured), and the limited upstream is the only one
    /// whose answer can change soon.
    // Paused time: the waits are deadlines from now, a slow runner must not shorten them (#1339).
    #[tokio::test(start_paused = true)]
    async fn a_rate_limit_decides_the_miss() {
        use axum::http::StatusCode;
        let asked = |answers: &[ProxyError]| {
            let mut m = UpstreamMiss::default();
            for a in answers {
                m.record(a);
            }
            m
        };
        let limited = || limited_for(7);
        let down = || ProxyError::Upstream(503);
        let open = || ProxyError::CircuitOpen("docker:http://open".into());
        let refused = || ProxyError::CredentialsRefused;
        let missing = || ProxyError::NotFound;
        let too_many = StatusCode::TOO_MANY_REQUESTS;
        #[rustfmt::skip]
        let rows: &[(&[&[ProxyError]], StatusCode, Option<u64>)] = &[
            // per upstream, the answers under each name; status; Retry-After
            (&[&[limited()]],                        too_many, Some(7)),
            (&[&[missing()], &[limited()]],          too_many, Some(7)),
            (&[&[limited()], &[missing()]],          too_many, Some(7)),
            (&[&[missing(), limited()]],             too_many, Some(7)),
            (&[&[refused()], &[limited()]],          too_many, Some(7)),
            (&[&[open()], &[limited()]],             too_many, Some(7)),
            (&[&[down()], &[limited()]],             too_many, Some(7)),
            (&[&[limited_for(30)], &[limited_for(5)]], too_many, Some(5)),
            (&[&[limited_for(5)], &[limited_for(30)]], too_many, Some(5)),
            // without a rate limit, nothing changes
            (&[&[missing()], &[down()]],             StatusCode::NOT_FOUND, None),
            (&[&[refused()]],                        StatusCode::BAD_GATEWAY, None),
            (&[&[open()]],                           StatusCode::SERVICE_UNAVAILABLE, None),
        ];
        for (upstreams, status, wait) in rows {
            let mut miss = UpstreamMiss::default();
            for names in upstreams.iter() {
                miss.record_upstream(&asked(names));
            }
            assert_eq!(miss.status(), *status, "{upstreams:?}");
            assert_eq!(miss.rate_limited().map(|(_, s)| s), *wait, "{upstreams:?}");
            let response = miss.response("docker", "myorg/app:1");
            assert_eq!(response.status(), *status, "{upstreams:?}");
            if let Some(wait) = wait {
                let header = response.headers().get(header::RETRY_AFTER);
                assert_eq!(
                    header.and_then(|v| v.to_str().ok()),
                    Some(wait.to_string().as_str()),
                    "{upstreams:?}"
                );
            }
        }
    }

    /// A body refused by its request's gates is not handed on: the next cold miss asks
    /// upstream again, so a corrupt download is not served to retries.
    #[tokio::test]
    async fn refused_fill_is_not_handed_on() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"artifact".to_vec()))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context();
        let url = upstream.uri();
        for n in 1..=2 {
            let (_, duty) = fetch_artifact(&ctx.state, "npm/refused", &url, 5)
                .await
                .unwrap();
            duty.settle(); // Refused, so not cached.
            assert_eq!(upstream.received_requests().await.unwrap().len(), n);
        }
    }

    /// A streamed cold miss whose response is dropped while the verdict on the whole
    /// body runs hands the body to the next request: one upstream request in all.
    #[tokio::test]
    async fn stream_dropped_during_its_verdict_hands_the_body_on() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![7u8; 2 * MIB as usize]))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
        });
        let state = &ctx.state;
        let url = upstream.uri();
        let (judging_tx, judging) = tokio::sync::oneshot::channel();
        let served = proxy_stream_artifact(
            state,
            &state.http_client,
            "npm/streamed",
            "npm",
            &url,
            5,
            None,
            RegistryType::Npm,
            move |_| async move {
                let _ = judging_tx.send(());
                std::future::pending::<Result<(), String>>().await
            },
        )
        .await
        .unwrap();
        assert!(matches!(served, Served::Live(_)));
        judging.await.unwrap();
        drop(served); // The client leaves while the verdict runs.
        tokio::task::yield_now().await; // The aborted task drops its duty.

        let (body, duty) = fetch_artifact(state, "npm/streamed", &url, 5)
            .await
            .unwrap();
        assert_eq!(body.len(), 2 * MIB);
        assert!(duty.settle(), "the next request caches the body");
        assert_eq!(upstream.received_requests().await.unwrap().len(), 1);
    }

    /// A request that stays gets its own fetch and caches it, and the flight ends with
    /// the fetch: the next cold miss asks upstream again (no negative or positive memo).
    #[tokio::test]
    async fn attended_fill_is_not_held() {
        use std::sync::atomic::Ordering;
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (url, hits) = gated_upstream(std::sync::Arc::clone(&release)).await;
        let ctx = crate::test_helpers::create_test_context();
        let state = &ctx.state;
        for n in 1..=2 {
            let fetch = fetch_artifact(state, "npm/z", &url, 5);
            tokio::pin!(fetch);
            let (body, cache) = loop {
                tokio::select! {
                    out = &mut fetch => break out.unwrap(),
                    _ = tokio::task::yield_now() => release.notify_waiters(),
                }
            };
            assert_eq!(mem(&body), b"helloworld");
            assert!(cache.settle());
            assert_eq!(hits.load(Ordering::SeqCst), n);
        }
    }

    async fn fetch_artifact(
        state: &AppState,
        key: &str,
        url: &str,
        timeout_secs: u64,
    ) -> Result<(ProxyBody, CacheDuty), ProxyError> {
        proxy_fetch_artifact(
            state,
            key,
            "npm",
            url,
            timeout_secs,
            None,
            RegistryType::Npm,
        )
        .await
    }

    fn spool_files(state: &AppState) -> usize {
        std::fs::read_dir(state.spool.dir(PROXY_SPOOL_SUBDIR))
            .map(|d| d.count())
            .unwrap_or(0)
    }

    /// R2-05: the spool budget is shared, never waited on, and released with the
    /// spool: a second reservation over it is `Busy`, one bigger than all of it is
    /// `TooLarge`, and dropping the first frees the room.
    #[test]
    fn spool_budget_refuses_busy_and_oversized_and_releases_on_drop() {
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.spool_max_mb = 20;
        });
        let budget = &ctx.state.spool;
        let mut first = budget.reserve(MIB).unwrap();
        first.grow(12 * MIB).unwrap();
        assert!(matches!(budget.reserve(9 * MIB), Err(SpoolError::Busy)));
        assert!(matches!(budget.reserve(21 * MIB), Err(SpoolError::TooLarge(n)) if n == 20 * MIB));
        // A step past the remaining room falls back to exactly what is needed.
        let second = budget.reserve(3 * MIB).unwrap();
        drop(second);
        drop(first);
        budget.reserve(20 * MIB).unwrap();

        let unlimited = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.spool_max_mb = 0;
        });
        // No budget, but the free-space floor still holds.
        let err = unlimited.state.spool.reserve(1 << 50).unwrap_err();
        assert!(
            matches!(err, SpoolError::Io(ref e) if e.kind() == std::io::ErrorKind::StorageFull)
        );
        unlimited.state.spool.reserve(64 * MIB).unwrap();
    }

    /// R2-05/R2-60: spool refusals and local failures answer for nora's disk, never
    /// a 502 "upstream" error, and count in `nora_spool_failures_total`.
    #[test]
    fn spool_error_responses_are_local_statuses_with_a_metric() {
        let count = |reason: &str| {
            crate::metrics::SPOOL_FAILURES
                .with_label_values(&["spooltest", reason])
                .get()
        };
        let enospc = || std::io::Error::new(std::io::ErrorKind::StorageFull, "full");
        let cases = [
            (SpoolError::Busy, StatusCode::SERVICE_UNAVAILABLE, "busy"),
            (
                SpoolError::TooLarge(MIB),
                StatusCode::INSUFFICIENT_STORAGE,
                "too_large",
            ),
            (
                SpoolError::Io(enospc()),
                StatusCode::INSUFFICIENT_STORAGE,
                "no_space",
            ),
            (
                SpoolError::Io(std::io::Error::other("eio")),
                StatusCode::INTERNAL_SERVER_ERROR,
                "io",
            ),
        ];
        for (err, status, reason) in cases {
            let before = count(reason);
            let resp = proxy_error_response("spooltest", "u", &ProxyError::Spool(err));
            assert_eq!(resp.status(), status, "{reason}");
            assert_eq!(count(reason), before + 1, "{reason}");
            if reason == "busy" {
                assert_eq!(resp.headers()[header::RETRY_AFTER], "10");
            }
        }
    }

    /// R2-05: a spooled artifact holds its share of `spool_max_mb` until its last
    /// holder drops; meanwhile another big miss is a 503 + Retry-After, not a fill
    /// of the volume, and the breaker does not count it against upstream.
    #[tokio::test]
    async fn proxy_fetch_artifact_holds_the_spool_budget_until_the_body_drops() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![7u8; 2 * MIB as usize]))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
            c.server.spool_max_mb = 3;
        });
        let state = &ctx.state;
        let a = format!("{}/a", upstream.uri());
        let b = format!("{}/b", upstream.uri());
        let (held, duty) = fetch_artifact(state, "npm/a", &a, 5).await.unwrap();
        duty.settle();
        assert!(matches!(held, ProxyBody::File(_)));
        let err = fetch_artifact(state, "npm/b", &b, 5).await.unwrap_err();
        assert!(
            matches!(err, ProxyError::Spool(SpoolError::Busy)),
            "{err:?}"
        );
        assert_eq!(
            proxy_error_response("npm", &b, &err).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            spool_files(state),
            1,
            "the refused body never touched the disk"
        );
        drop(held);
        let (body, _) = fetch_artifact(state, "npm/b", &b, 5).await.unwrap();
        assert_eq!(body.len(), 2 * MIB);
    }

    /// A071: a response built from a spooled body is one of its holders. After the
    /// cache write and every other clone are gone, an unread response still keeps the
    /// spool file and its share of `spool_max_mb`; both go when the response ends.
    #[tokio::test]
    async fn proxy_body_response_holds_the_spool_budget_until_the_response_drops() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![7u8; 2 * MIB as usize]))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
            c.server.spool_max_mb = 3;
        });
        let state = &ctx.state;
        let a = format!("{}/a", upstream.uri());
        let b = format!("{}/b", upstream.uri());
        let holders = state.storage.holders();
        let (held, duty) = fetch_artifact(state, "npm/a", &a, 5).await.unwrap();
        duty.settle();
        let response = held.clone().into_body("npm/a").await.unwrap();
        spawn_cache_body(state, "npm", "npm/a".into(), held);
        crate::test_helpers::background_writes_done(&state.storage, holders).await;
        assert!(state.storage.stat("npm/a").await.is_some());

        let err = fetch_artifact(state, "npm/b", &b, 5).await.unwrap_err();
        assert!(
            matches!(err, ProxyError::Spool(SpoolError::Busy)),
            "an unread response no longer counts against the budget: {err:?}"
        );
        assert_eq!(spool_files(state), 1, "the response's spool file is gone");

        let got = axum::body::to_bytes(response, usize::MAX).await.unwrap();
        assert_eq!(got.len() as u64, 2 * MIB);
        assert_eq!(spool_files(state), 0);
        let (body, _) = fetch_artifact(state, "npm/b", &b, 5).await.unwrap();
        assert_eq!(body.len(), 2 * MIB);
    }

    /// R4-P14: a body read whole into memory (metadata) is refused above its cap, on
    /// the declared length before a byte is read and on the running count of a
    /// chunked one, and a body under the cap comes back whole. Before, a multi-GB
    /// "packument" was buffered until the pod was OOM-killed.
    #[tokio::test]
    async fn buffered_body_is_refused_over_the_cap() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1u8; 3 * MIB as usize]))
            .mount(&upstream)
            .await;
        let client = reqwest::Client::new();
        let declared = format!("{}/doc", upstream.uri());
        let chunked = chunked_upstream(48, 64 * 1024, Duration::ZERO).await;
        for url in [&declared, &chunked] {
            let response = client.get(url).send().await.unwrap();
            let err = read_capped(response, 2 * MIB).await.unwrap_err();
            assert!(
                matches!(err, ProxyError::Spool(SpoolError::TooLarge(n)) if n == 2 * MIB),
                "{url}: {err:?}"
            );
            assert_eq!(
                proxy_error_response("npm", url, &err).status(),
                StatusCode::INSUFFICIENT_STORAGE
            );
            let response = client.get(url).send().await.unwrap();
            let body = read_capped(response, 3 * MIB).await.unwrap();
            assert_eq!(body.len() as u64, 3 * MIB, "{url}: at the cap is allowed");
        }
        // The fetchers every metadata request uses go through the cap (512 MiB by
        // default, `server.proxy_max_buffered_mb`).
        let cb = crate::circuit_breaker::CircuitBreakerRegistry::new(Default::default());
        let rt = crate::registry_type::RegistryType::Npm;
        let body = proxy_fetch(&client, &declared, Duration::from_secs(5), None, &cb, rt)
            .await
            .unwrap();
        assert_eq!(body.len() as u64, 3 * MIB);
    }

    /// R2-05: `proxy_max_artifact_mb` refuses a body on its Content-Length before
    /// reading it, and a chunked one as soon as the running count crosses the cap;
    /// both are a 507 and leave no spool file.
    #[tokio::test]
    async fn proxy_fetch_artifact_refuses_a_body_over_the_cap() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1u8; 3 * MIB as usize]))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
            c.server.proxy_max_artifact_mb = 2;
        });
        let state = &ctx.state;
        let declared = format!("{}/big", upstream.uri());
        let chunked = chunked_upstream(48, 64 * 1024, Duration::ZERO).await;
        for url in [declared, chunked] {
            let err = fetch_artifact(state, "npm/big", &url, 5).await.unwrap_err();
            assert!(
                matches!(err, ProxyError::Spool(SpoolError::TooLarge(n)) if n == 2 * MIB),
                "{url}: {err:?}"
            );
            assert_eq!(
                proxy_error_response("npm", &url, &err).status(),
                StatusCode::INSUFFICIENT_STORAGE
            );
            assert_eq!(spool_files(state), 0, "{url}");
        }
    }

    /// R2-60: a spool directory nora cannot write is its own failure (500 with a
    /// distinct log and metric), not a 502 blamed on upstream.
    #[tokio::test]
    async fn proxy_fetch_artifact_local_spool_failure_is_not_an_upstream_error() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1u8; 2 * MIB as usize]))
            .mount(&upstream)
            .await;
        let blocker = tempfile::NamedTempFile::new().unwrap();
        let spool_dir = blocker.path().to_str().unwrap().to_string();
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
            c.server.spool_dir = Some(spool_dir); // a file: no directory can be made under it
        });
        let url = format!("{}/a", upstream.uri());
        let err = fetch_artifact(&ctx.state, "npm/a", &url, 5)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProxyError::Spool(SpoolError::Io(_))),
            "{err:?}"
        );
        assert_eq!(
            proxy_error_response("npm", &url, &err).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// R2-39: the per-attempt timeout bounds the response headers and each stall of
    /// the body, not the whole download: a body trickling in over twice the timeout
    /// is proxied, a body that stops for longer than the timeout is not.
    #[tokio::test]
    async fn proxy_fetch_artifact_times_out_on_stalls_not_on_total_time() {
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
        });
        let slow = chunked_upstream(6, 512 * 1024, Duration::from_millis(400)).await;
        let (body, _) = fetch_artifact(&ctx.state, "npm/slow", &slow, 1)
            .await
            .unwrap();
        assert_eq!(
            body.len(),
            3 * MIB,
            "2.4 s of steady progress under a 1 s timeout"
        );

        let stalled = chunked_upstream(2, 1024, Duration::from_millis(1500)).await;
        let err = fetch_artifact(&ctx.state, "npm/stall", &stalled, 1)
            .await
            .unwrap_err();
        assert!(matches!(err, ProxyError::Timeout(_)), "{err:?}");
    }

    /// R2-10/R2-34/R2-58, audit A080/A069: the maintenance sweep reaps orphans in
    /// every spool directory (NuGet push, PyPI and raw upload, hf fill included) and
    /// leaves fresh files.
    #[test]
    fn cleanup_spool_dirs_reaps_orphans_in_every_spool_dir() {
        let root = tempfile::tempdir().unwrap();
        let old = std::time::SystemTime::now() - SPOOL_MAX_AGE - Duration::from_secs(60);
        for sub in SPOOL_SUBDIRS {
            let dir = root.path().join(sub);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("fresh"), b"x").unwrap();
            let orphan = dir.join("orphan");
            std::fs::write(&orphan, b"x").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&orphan)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        cleanup_spool_dirs(root.path());
        for sub in SPOOL_SUBDIRS {
            let dir = root.path().join(sub);
            assert!(!dir.join("orphan").exists(), "{sub}");
            assert!(dir.join("fresh").exists(), "{sub}");
        }
    }

    /// C17: the artifact fetch keeps a body up to `server.stream_threshold_mb` in
    /// memory and spools a bigger one to disk with its digest — the large body is
    /// never one in-memory buffer.
    #[tokio::test]
    async fn proxy_fetch_artifact_spools_bodies_above_the_threshold() {
        use sha2::Digest;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let big: Vec<u8> = (0..(2 * 1024 * 1024 + 5))
            .map(|i| (i % 253) as u8)
            .collect();
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/big"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(big.clone()))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/small"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"small".to_vec()))
            .mount(&upstream)
            .await;
        let ctx = crate::test_helpers::create_test_context_with_config(|c| {
            c.server.stream_threshold_mb = 1;
        });
        let state = &ctx.state;

        let url = format!("{}/big", upstream.uri());
        let (body, fetched) = proxy_fetch_artifact(
            state,
            "npm/b/-/b-1.tgz",
            "npm",
            &url,
            5,
            None,
            RegistryType::Npm,
        )
        .await
        .unwrap();
        assert!(fetched.settle());
        let ProxyBody::File(spool) = &body else {
            panic!("a body above the threshold must be spooled, got {body:?}");
        };
        assert_eq!(spool.len, big.len() as u64);
        assert_eq!(spool.sha256, hex::encode(sha2::Sha256::digest(&big)));
        assert_eq!(std::fs::read(&spool.path).unwrap(), big);
        let path_on_disk = spool.path.clone();
        drop(body);
        assert!(
            !path_on_disk.exists(),
            "the spool file goes with its last holder"
        );

        let url = format!("{}/small", upstream.uri());
        let (body, _) = proxy_fetch_artifact(
            state,
            "npm/s/-/s-1.tgz",
            "npm",
            &url,
            5,
            None,
            RegistryType::Npm,
        )
        .await
        .unwrap();
        assert!(matches!(body, ProxyBody::Mem(ref b) if &b[..] == b"small"));
    }

    /// A refused revalidation carries the upstream's reason like a plain fetch, and a
    /// refusal body is read only up to 4 KiB, however large its chunks.
    #[tokio::test]
    async fn conditional_denied_carries_its_reason() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(path("/forbidden"))
            .respond_with(ResponseTemplate::new(403).set_body_json(
                serde_json::json!({"message": "IP not allowed", "documentation_url": "https://d"}),
            ))
            .mount(&upstream)
            .await;
        let huge = format!("{{\"message\": \"{}\"}}", "x".repeat(1 << 20));
        Mock::given(path("/huge"))
            .respond_with(ResponseTemplate::new(403).set_body_string(huge))
            .mount(&upstream)
            .await;
        let cb = noop_cb();
        let fetch = |p: &'static str| {
            let url = format!("{}{p}", upstream.uri());
            let cb = &cb;
            async move {
                proxy_fetch_conditional(
                    &reqwest::Client::new(),
                    &url,
                    Duration::from_secs(5),
                    None,
                    &Validators::default(),
                    cb,
                    RegistryType::Npm,
                )
                .await
            }
        };
        match fetch("/forbidden").await {
            Err(ProxyError::Denied(403, Some(r))) => assert_eq!(r, "IP not allowed (https://d)"),
            Err(other) => panic!("{other:?}"),
            Ok(_) => panic!("a 403 revalidated"),
        }
        // Cut at 4 KiB the JSON no longer parses: no reason, and no 1 MiB buffer.
        assert!(matches!(
            fetch("/huge").await,
            Err(ProxyError::Denied(403, None))
        ));
    }

    /// With no stored validators, the conditional fetch sends no `If-None-Match`,
    /// always gets a 200, and captures the upstream validators (this is also the
    /// full-fetch path that seeds the sidecar for next time).
    #[tokio::test]
    async fn conditional_200_captures_validators() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"v1\"")
                    .set_body_string("BODY-V1"),
            )
            .mount(&upstream)
            .await;

        let cb = noop_cb();
        let out = proxy_fetch_conditional(
            &reqwest::Client::new(),
            &upstream.uri(),
            Duration::from_secs(5),
            None,
            &Validators::default(),
            &cb,
            RegistryType::Npm,
        )
        .await
        .unwrap();

        match out {
            Revalidation::Modified { body, validators } => {
                assert_eq!(body, b"BODY-V1");
                assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
            }
            Revalidation::NotModified => panic!("expected Modified"),
        }
    }

    /// When validators are present they are sent as `If-None-Match`, and a 304
    /// yields `NotModified` with NO body download. The mock only answers 304 when
    /// the header is present, so a pass proves the header was sent.
    #[tokio::test]
    async fn conditional_304_sends_if_none_match_and_returns_not_modified() {
        use wiremock::matchers::{header_exists, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header_exists("if-none-match"))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;

        let validators = Validators {
            etag: Some("\"v1\"".to_string()),
            last_modified: None,
        };
        let cb = noop_cb();
        let out = proxy_fetch_conditional(
            &reqwest::Client::new(),
            &upstream.uri(),
            Duration::from_secs(5),
            None,
            &validators,
            &cb,
            RegistryType::Npm,
        )
        .await
        .unwrap();

        assert!(matches!(out, Revalidation::NotModified));
    }

    /// A 5xx on the conditional fetch (also the first, validator-less fetch of a
    /// NuGet registration or version list) is retried once, as `proxy_fetch_core`
    /// does, instead of surfacing the first blip as a 502 (C46).
    #[tokio::test]
    async fn conditional_fetch_retries_once_on_5xx() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("BODY"))
            .mount(&upstream)
            .await;

        let out = proxy_fetch_conditional(
            &reqwest::Client::new(),
            &upstream.uri(),
            Duration::from_secs(5),
            None,
            &Validators::default(),
            &noop_cb(),
            RegistryType::Nuget,
        )
        .await;
        assert!(
            matches!(out, Ok(Revalidation::Modified { ref body, .. }) if body == b"BODY"),
            "{:?}",
            out.as_ref().err()
        );
        assert_eq!(upstream.received_requests().await.unwrap().len(), 2);
    }

    /// Run one half-open probe through `proxy_fetch_conditional` against an
    /// upstream that answers with a 200 declaring `declared_len` bytes, writes
    /// `body`, and hangs up — with `declared_len > body.len()` the body breaks off
    /// mid-stream. The breaker (threshold 1, reset 1 h, so the #585 stall
    /// recovery cannot release the slot during the test) is tripped and its open
    /// timer backdated first, so the call IS the probe.
    async fn conditional_half_open_probe(
        cb: &CircuitBreakerRegistry,
        declared_len: usize,
        body: &[u8],
    ) -> Result<Revalidation, ProxyError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = format!("http://{}", listener.local_addr().unwrap());
        let serve_once = async {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {declared_len}\r\nconnection: close\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
            let _ = sock.shutdown().await;
        };

        cb.record_failure("npm", crate::circuit_breaker::ProbeToken::BACKGROUND);
        cb.expire_open_for_test("npm");
        let client = reqwest::Client::new();
        let validators = Validators::default();
        let fetch = proxy_fetch_conditional(
            &client,
            &upstream,
            Duration::from_secs(5),
            None,
            &validators,
            cb,
            RegistryType::Npm,
        );
        let ((), out) = tokio::join!(serve_once, fetch);
        out
    }

    fn half_open_test_cb() -> CircuitBreakerRegistry {
        CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig {
            enabled: true,
            failure_threshold: 1,
            reset_timeout: 3600,
            overrides: std::collections::HashMap::new(),
        })
    }

    /// A half-open probe that gets a 200 whose body breaks off must report back
    /// as a failure, exactly like `proxy_fetch_core` ("2xx but the body could not
    /// be read"). Unreported, the probe slot stays held, and every request is
    /// rejected with CircuitOpen until the #585 stall recovery (reset_timeout)
    /// gives up on it.
    #[tokio::test]
    async fn conditional_truncated_200_returns_the_probe_as_a_failure() {
        let cb = half_open_test_cb();

        match conditional_half_open_probe(&cb, 64, b"only-part-of-the-body").await {
            Err(ProxyError::Network(_)) => {}
            Err(e) => panic!("a broken-off body is a network error, got {e:?}"),
            Ok(_) => panic!("a broken-off body must not be returned as a revalidation"),
        }

        // The breaker counted the failed probe: back to Open, not stuck HalfOpen.
        let health = cb.health_snapshot("npm").expect("breaker recorded");
        assert_eq!(
            health.status, "open",
            "the failed probe must re-open the breaker"
        );

        // The probe slot came back: once the open timer runs out, a new probe is
        // granted. A probe that never reported keeps the slot and this check is
        // CircuitOpen for the whole reset_timeout.
        cb.expire_open_for_test("npm");
        assert!(
            cb.check("npm").is_ok(),
            "the probe slot must be released, not held by the lost probe"
        );
    }

    /// Control for the harness above: the same raw upstream with a complete body
    /// is a successful probe that closes the breaker, so the failure above comes
    /// from the broken-off body and not from the harness.
    #[tokio::test]
    async fn conditional_complete_200_closes_the_half_open_breaker() {
        let body: &[u8] = b"the-whole-body";
        let cb = half_open_test_cb();

        match conditional_half_open_probe(&cb, body.len(), body).await {
            Ok(Revalidation::Modified { body: got, .. }) => assert_eq!(got, body),
            Ok(Revalidation::NotModified) => panic!("expected Modified, got NotModified"),
            Err(e) => panic!("expected Modified, got {e:?}"),
        }
        assert_eq!(cb.health_snapshot("npm").unwrap().status, "closed");
    }

    /// A raw upstream answering every connection, and holding it open well past any
    /// test timeout. `send_headers`: a 200 declaring a 1 MiB body, of which one byte
    /// comes (only the whole-body deadline can end the read). Otherwise it never
    /// answers at all (the headers deadline runs out).
    async fn stalling_upstream(send_headers: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = [0u8; 4096];
                    let _ = sock.read(&mut req).await;
                    if send_headers {
                        let head = "HTTP/1.1 200 OK\r\ncontent-length: 1048576\r\n\r\nx";
                        let _ = sock.write_all(head.as_bytes()).await;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
            }
        });
        url
    }

    const SLOW: Duration = Duration::from_millis(200);

    /// An audit answer (npm, Composer) is read no further than any buffered upstream body:
    /// one declaring more than `server.proxy_max_buffered_mb` is refused on its header, a 2xx
    /// and a 4xx alike, before a byte of it is buffered.
    #[tokio::test]
    async fn a_forwarded_post_answer_over_the_buffered_cap_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for status in ["200 OK", "400 Bad Request"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req = [0u8; 4096];
                let _ = sock.read(&mut req).await;
                let head = format!("HTTP/1.1 {status}\r\ncontent-length: 1099511627776\r\n\r\nx");
                let _ = sock.write_all(head.as_bytes()).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
            let cb = half_open_test_cb();
            let out = proxy_forward_post(
                &reqwest::Client::new(),
                &url,
                Duration::from_secs(5),
                None,
                &[],
                b"{}",
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert!(
                matches!(out, Err(ProxyError::Spool(SpoolError::TooLarge(_)))),
                "{status}: {out:?}"
            );
        }
    }

    /// A026: a 2xx whose body outlives the whole-request deadline is the object's
    /// size and the link, not an unavailable upstream. Six in a row, through every
    /// buffered fetcher, leave a threshold-1 breaker closed with no failure counted.
    #[tokio::test]
    async fn breaker_ignores_a_buffered_body_timeout() {
        let upstream = stalling_upstream(true).await;
        let client = reqwest::Client::new();
        let cb = half_open_test_cb();
        for _ in 0..6 {
            let out = proxy_fetch(&client, &upstream, SLOW, None, &cb, RegistryType::Gems).await;
            assert!(matches!(out, Err(ProxyError::Timeout(_))), "{out:?}");
            let out = proxy_fetch_conditional(
                &client,
                &upstream,
                SLOW,
                None,
                &Validators::default(),
                &cb,
                RegistryType::Gems,
            )
            .await;
            assert!(
                matches!(out, Err(ProxyError::Timeout(_))),
                "{:?}",
                out.err()
            );
            let out = proxy_forward_post(
                &client,
                &upstream,
                SLOW,
                None,
                &[],
                b"{}",
                &cb,
                RegistryType::Gems,
            )
            .await;
            assert!(out.is_err(), "{out:?}");
            assert!(cb.check("gems").is_ok(), "the breaker must stay closed");
        }
        let health = cb.health_snapshot("gems").expect("breaker recorded");
        assert_eq!((health.status, health.failure_count), ("closed", 0));
    }

    /// A026, half-open: a slow body picked as the probe proves the upstream answered,
    /// so it closes the breaker instead of re-opening it, in every buffered fetcher.
    #[tokio::test]
    async fn a_slow_body_probe_closes_the_half_open_breaker() {
        let upstream = stalling_upstream(true).await;
        let client = reqwest::Client::new();
        for fetcher in 0..3 {
            let cb = half_open_test_cb();
            cb.record_failure("gems", crate::circuit_breaker::ProbeToken::BACKGROUND);
            cb.expire_open_for_test("gems");
            let failed = match fetcher {
                0 => proxy_fetch(&client, &upstream, SLOW, None, &cb, RegistryType::Gems)
                    .await
                    .is_err(),
                1 => proxy_fetch_conditional(
                    &client,
                    &upstream,
                    SLOW,
                    None,
                    &Validators::default(),
                    &cb,
                    RegistryType::Gems,
                )
                .await
                .is_err(),
                _ => proxy_forward_post(
                    &client,
                    &upstream,
                    SLOW,
                    None,
                    &[],
                    b"{}",
                    &cb,
                    RegistryType::Gems,
                )
                .await
                .is_err(),
            };
            assert!(
                failed,
                "fetcher {fetcher}: the slow body is still an error to the reader"
            );
            assert_eq!(
                cb.health_snapshot("gems").unwrap().status,
                "closed",
                "fetcher {fetcher}: the answered probe must close the breaker"
            );
        }
    }

    /// Control for A026: an upstream that never sends its headers is unavailable, and
    /// still opens the breaker (the mid-body drop control is
    /// `conditional_truncated_200_returns_the_probe_as_a_failure`).
    #[tokio::test]
    async fn a_headers_timeout_still_opens_the_breaker() {
        let upstream = stalling_upstream(false).await;
        let cb = half_open_test_cb();
        let out = proxy_fetch(
            &reqwest::Client::new(),
            &upstream,
            SLOW,
            None,
            &cb,
            RegistryType::Gems,
        )
        .await;
        assert!(matches!(out, Err(ProxyError::Timeout(_))), "{out:?}");
        assert_eq!(cb.health_snapshot("gems").unwrap().status, "open");
    }

    /// Every shared upstream helper sends the credential with its own scheme (#1055).
    /// The mock answers only when the exact `Authorization` value arrives, so each
    /// `Ok` proves the header went out as `Bearer <token>` / `Basic <b64>` — a helper
    /// that dropped the header or forced Basic would get a 404 instead.
    #[tokio::test]
    async fn every_upstream_helper_sends_the_configured_scheme() {
        use wiremock::matchers::{header, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (auth, expected) in [
            (UpstreamAuth::Bearer("npm_tok-1"), "Bearer npm_tok-1"),
            (UpstreamAuth::Basic("user:pass"), "Basic dXNlcjpwYXNz"),
        ] {
            let upstream = MockServer::start().await;
            Mock::given(method("GET"))
                .and(header("authorization", expected))
                .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
                .mount(&upstream)
                .await;
            Mock::given(method("POST"))
                .and(header("authorization", expected))
                .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
                .mount(&upstream)
                .await;
            let client = reqwest::Client::new();
            let cb = noop_cb();
            let url = upstream.uri();
            let t = Duration::from_secs(5);

            let bytes = proxy_fetch(&client, &url, t, Some(auth), &cb, RegistryType::Npm).await;
            assert_eq!(bytes.unwrap(), b"ok", "proxy_fetch with {expected}");

            let text =
                proxy_fetch_text(&client, &url, t, Some(auth), None, &cb, RegistryType::Npm).await;
            assert_eq!(text.unwrap(), "ok", "proxy_fetch_text with {expected}");

            let cond = proxy_fetch_conditional(
                &client,
                &url,
                t,
                Some(auth),
                &Validators::default(),
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert!(
                matches!(cond, Ok(Revalidation::Modified { .. })),
                "proxy_fetch_conditional with {expected}"
            );

            let post = proxy_forward_post(
                &client,
                &url,
                t,
                Some(auth),
                &[],
                b"{}",
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert_eq!(post.unwrap().0, 200, "proxy_forward_post with {expected}");
        }
    }

    /// A credential that cannot be a header never reaches the wire and is not an
    /// upstream outage: with a breaker that opens on the first failure, repeated
    /// bad-credential calls leave it closed. Control: one real network failure under
    /// the same config does open it, so the config is live and the test not vacuous.
    #[tokio::test]
    async fn invalid_credential_neither_sent_nor_counted_by_breaker() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&upstream)
            .await;
        let client = reqwest::Client::new();
        let t = Duration::from_secs(5);
        let strict = || {
            CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig {
                enabled: true,
                failure_threshold: 1,
                reset_timeout: 300,
                overrides: Default::default(),
            })
        };

        let cb = strict();
        for _ in 0..3 {
            let bad = proxy_fetch(
                &client,
                &upstream.uri(),
                t,
                Some(UpstreamAuth::Bearer("tok\n")),
                &cb,
                RegistryType::Npm,
            )
            .await;
            assert!(matches!(bad, Err(ProxyError::Network(_))));
        }
        let requests = upstream.received_requests().await.unwrap();
        assert!(
            requests.is_empty(),
            "a bad credential must not reach the upstream"
        );
        let good = proxy_fetch(&client, &upstream.uri(), t, None, &cb, RegistryType::Npm).await;
        assert_eq!(good.unwrap(), b"ok", "breaker must still be closed");

        // Control: a genuine transport failure opens the same strict breaker.
        let cb = strict();
        let refused = proxy_fetch(
            &client,
            "http://127.0.0.1:1/x",
            t,
            None,
            &cb,
            RegistryType::Npm,
        )
        .await;
        assert!(matches!(refused, Err(ProxyError::Network(_))));
        let after = proxy_fetch(&client, &upstream.uri(), t, None, &cb, RegistryType::Npm).await;
        assert!(
            matches!(after, Err(ProxyError::CircuitOpen(_))),
            "control: breaker opens"
        );
    }

    /// C56: a 304 is recorded as `validated_at` in the `.meta` sidecar, keeping the
    /// validators, and that is what keeps a body whose write time is past the TTL
    /// fresh — no re-upload of the body needed.
    #[tokio::test]
    async fn revalidation_freshness_lives_in_the_sidecar() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::Storage::new_local(dir.path().to_str().unwrap());
        let key = "nuget/flatcontainer/pkg/index.json";
        storage.put(key, b"{}").await.unwrap();
        let v = Validators {
            etag: Some("\"e1\"".to_string()),
            last_modified: None,
        };
        write_validators(&storage, key, &v).await;
        // The body was written two hours ago.
        let two_hours_ago = std::time::SystemTime::now() - Duration::from_secs(7200);
        std::fs::File::options()
            .write(true)
            .open(dir.path().join(key))
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        let modified = storage.stat(key).await.unwrap().modified;

        assert!(!fresh_within_ttl(&storage, key, modified, 3600).await);
        mark_revalidated(&storage, "nuget", key).await;
        assert!(fresh_within_ttl(&storage, key, modified, 3600).await);
        assert!(
            !fresh_within_ttl(&storage, key, modified, 0).await,
            "ttl 0 is always stale"
        );
        assert_eq!(
            read_validators(&storage, key).await,
            Some(v),
            "validators kept"
        );
        assert_eq!(
            storage.stat(key).await.unwrap().modified,
            modified,
            "the body is not rewritten"
        );
    }

    /// Validators round-trip through storage (the sidecar lives on disk, so they
    /// survive a restart) — acceptance criterion for #596.
    #[tokio::test]
    async fn validators_sidecar_roundtrips_through_storage() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::Storage::new_local(dir.path().to_str().unwrap());

        // No body yet, but the sidecar is just another key — write then read.
        let key = "npm/pkg/metadata.json";
        let v = Validators {
            etag: Some("\"abc\"".to_string()),
            last_modified: Some("Wed, 21 Oct 2026 07:28:00 GMT".to_string()),
        };
        write_validators(&storage, key, &v).await;

        // Fresh Storage over the same dir = "after restart".
        let reloaded = crate::Storage::new_local(dir.path().to_str().unwrap());
        let got = read_validators(&reloaded, key)
            .await
            .expect("sidecar persists");
        assert_eq!(got, v);
        assert_eq!(validators_key(key), "npm/pkg/metadata.json.meta");
    }

    /// An empty validator set writes no sidecar (nothing to persist).
    #[tokio::test]
    async fn empty_validators_write_no_sidecar() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = crate::Storage::new_local(dir.path().to_str().unwrap());
        write_validators(&storage, "npm/x/metadata.json", &Validators::default()).await;
        assert!(read_validators(&storage, "npm/x/metadata.json")
            .await
            .is_none());
    }

    /// Throttling, auth refusals and timeouts are not "no such artifact": each gets
    /// its own error so handlers never answer them with a cacheable 404.
    #[tokio::test]
    async fn test_proxy_fetch_classifies_upstream_failures() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        for (p, resp) in [
            ("/gone", ResponseTemplate::new(404)),
            (
                "/throttled",
                ResponseTemplate::new(429).insert_header("retry-after", "7"),
            ),
            ("/denied", ResponseTemplate::new(401)),
            (
                "/forbidden",
                ResponseTemplate::new(403).set_body_json(serde_json::json!({
                    "message": "Although you appear to have the correct authorization credentials, the `aquasecurity` organization has an IP allow list enabled, and your IP address is not permitted to access this resource.",
                    "documentation_url": "https://docs.github.com/rest/packages/packages",
                    "status": "403"
                })),
            ),
            (
                "/slow",
                ResponseTemplate::new(200).set_delay(Duration::from_secs(3)),
            ),
        ] {
            Mock::given(path(p))
                .respond_with(resp)
                .mount(&upstream)
                .await;
        }
        let client = reqwest::Client::new();
        let cb = crate::circuit_breaker::CircuitBreakerRegistry::new(
            crate::config::CircuitBreakerConfig::default(),
        );
        let fetch = |p: &'static str| {
            let url = format!("{}{p}", upstream.uri());
            let (client, cb) = (&client, &cb);
            async move {
                proxy_fetch(
                    client,
                    &url,
                    Duration::from_secs(1),
                    None,
                    cb,
                    RegistryType::Npm,
                )
                .await
            }
        };

        assert!(matches!(fetch("/gone").await, Err(ProxyError::NotFound)));
        assert!(matches!(
            fetch("/throttled").await,
            Err(ProxyError::Throttled(Some(ref v))) if v == "7"
        ));
        assert!(matches!(
            fetch("/denied").await,
            Err(ProxyError::Denied(401, None))
        ));
        // A JSON refusal carries its reason (GitHub's message and documentation_url).
        match fetch("/forbidden").await {
            Err(ProxyError::Denied(403, Some(reason))) => assert_eq!(
                reason,
                "Although you appear to have the correct authorization credentials, the `aquasecurity` organization has an IP allow list enabled, and your IP address is not permitted to access this resource. (https://docs.github.com/rest/packages/packages)"
            ),
            other => panic!("{other:?}"),
        }
        assert!(matches!(fetch("/slow").await, Err(ProxyError::Timeout(_))));

        let resp = proxy_error_response("npm", "u", &ProxyError::Throttled(Some("7".into())));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers()[header::RETRY_AFTER], "7");
        // #1335's wording, no upstream named; a date Retry-After is not spelled out.
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), rate_limited_body(7).as_bytes());
        let date = "Wed, 21 Oct 2026 07:28:00 GMT";
        let resp = proxy_error_response("npm", "u", &ProxyError::Throttled(Some(date.into())));
        assert_eq!(resp.headers()[header::RETRY_AFTER], date);
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), RATE_LIMITED_BODY.as_bytes());
        for (err, want) in [
            (ProxyError::NotFound, StatusCode::NOT_FOUND),
            (ProxyError::Upstream(500), StatusCode::BAD_GATEWAY),
            (ProxyError::Network("x".into()), StatusCode::BAD_GATEWAY),
            (ProxyError::Denied(403, None), StatusCode::BAD_GATEWAY),
            (ProxyError::Timeout("x".into()), StatusCode::GATEWAY_TIMEOUT),
        ] {
            assert_eq!(proxy_error_response("npm", "u", &err).status(), want);
        }
    }

    /// A storage fault on a cache read is a retryable 503, never a fall-through to a
    /// 404; a pin mismatch refetches a proxied artifact but fails an internal one.
    #[test]
    fn test_cache_read_maps_storage_errors() {
        use crate::storage::StorageError;
        let ok: Result<Option<u8>, _> = cache_read(Ok(1u8), "npm", "k", false);
        assert!(matches!(ok, Ok(Some(1))));
        assert!(matches!(
            cache_read::<u8>(Err(StorageError::NotFound), "npm", "k", true),
            Ok(None)
        ));
        let status = |r: Result<Option<u8>, Response>| r.err().map(|resp| resp.status());
        assert_eq!(
            status(cache_read(
                Err(StorageError::Network("r2".into())),
                "npm",
                "k",
                false
            )),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert!(matches!(
            cache_read::<u8>(Err(StorageError::IntegrityViolation), "npm", "k", false),
            Ok(None)
        ));
        assert_eq!(
            status(cache_read(
                Err(StorageError::IntegrityViolation),
                "npm",
                "k",
                true
            )),
            Some(StatusCode::INTERNAL_SERVER_ERROR)
        );
    }

    /// What the router hands a handler for paths with empty segments (axum 0.8 / matchit 0.8):
    /// a `{param}` followed by a literal `/` matches an EMPTY segment; `Path` percent-decodes,
    /// so `%2F` puts `/` inside a single `{param}`; `{*rest}` keeps `//`, a leading `/` and a
    /// trailing `/`; nothing normalizes. Every handler must refuse such names itself.
    #[tokio::test]
    async fn the_router_hands_empty_segments_to_handlers_as_sent() {
        use crate::test_helpers::{body_bytes, send};
        use axum::extract::Path;
        use axum::http::{Method, StatusCode};
        use axum::routing::get;

        async fn one(Path(p): Path<String>) -> String {
            format!("[{p}]")
        }
        async fn two(Path((a, b)): Path<(String, String)>) -> String {
            format!("[{a}][{b}]")
        }
        let app: axum::Router = axum::Router::new()
            .route("/simple/{name}/", get(one))
            .route("/simple/{name}/{filename}", get(two))
            .route("/gems/info/{name}", get(one))
            .route("/w/{*path}", get(one))
            .route("/r/{repo}/{*path}", get(two));
        let cases = [
            ("/simple//", Some("[]")),
            ("/simple//x", Some("[][x]")),
            ("/simple/foo%2F/", Some("[foo/]")),
            ("/simple/%2Ffoo/x", Some("[/foo][x]")),
            ("/gems/info/", None),
            ("/gems/info/x%2F%2Fy", Some("[x//y]")),
            ("/w/a//b", Some("[a//b]")),
            ("/w//a", Some("[/a]")),
            ("/w/a/b/", Some("[a/b/]")),
            ("/w/a%2F%2Fb", Some("[a//b]")),
            ("/r//x", Some("[][x]")),
            ("/r/a//b", Some("[a][/b]")),
        ];
        for (uri, want) in cases {
            let resp = send(&app, Method::GET, uri, axum::body::Body::empty()).await;
            match want {
                Some(body) => {
                    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
                    assert_eq!(&body_bytes(resp).await[..], body.as_bytes(), "{uri}");
                }
                None => assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}"),
            }
        }
    }
}

/// An allowlist entry that pins an artifact's SHA-256 refuses other bytes on the first download
/// from the upstream, in every format that checks it on a cache hit: the pin is the operator's
/// statement of what the artifact is, and the first client (often CI) is the one it protects.
#[cfg(test)]
mod first_download_integrity {
    #![allow(clippy::unwrap_used)]

    use crate::config::{Config, CurationMode, MavenProxyEntry};
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use sha2::Digest;
    use wiremock::matchers::{any, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SERVED: &[u8] = b"TAMPERED";

    /// An upstream that answers every request with bytes other than the pinned ones.
    async fn upstream() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(SERVED.to_vec()))
            .mount(&server)
            .await;
        server
    }

    /// Requests `uri` twice under an allowlist that pins `name@version` to the SHA-256 of
    /// b"GOOD"; both answers are 403 and neither carries the upstream's bytes.
    async fn refused(
        server: &MockServer,
        registry: &str,
        name: &str,
        version: &str,
        uri: &str,
        configure: fn(&mut Config, String),
    ) {
        let entries = serde_json::json!([
            {"registry": registry, "name": name, "version": version, "integrity": pinned()}
        ]);
        refused_entries(server, registry, entries, uri, configure).await;
    }

    fn pinned() -> String {
        format!("sha256:{}", hex::encode(sha2::Sha256::digest(b"GOOD")))
    }

    /// A context in enforce mode with an allowlist of `entries`, its upstream at `url`.
    fn enforced(
        entries: serde_json::Value,
        url: String,
        configure: fn(&mut Config, String),
    ) -> crate::test_helpers::TestContext {
        let dir = tempfile::tempdir().unwrap();
        let allowlist = dir.path().join("allowlist.json");
        std::fs::write(
            &allowlist,
            serde_json::json!({"version": 1, "entries": entries}).to_string(),
        )
        .unwrap();
        let allowlist = allowlist.to_string_lossy().into_owned();
        // The allowlist is read when the context is built; the directory may go after that.
        let ctx = create_test_context_with_config(move |cfg| {
            configure(cfg, url);
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        drop(dir);
        ctx
    }

    async fn refused_entries(
        server: &MockServer,
        registry: &str,
        entries: serde_json::Value,
        uri: &str,
        configure: fn(&mut Config, String),
    ) {
        let ctx = enforced(entries, server.uri(), configure);
        for attempt in ["first download", "second download"] {
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            let status = resp.status();
            let body = body_bytes(resp).await;
            assert!(
                !body.windows(SERVED.len()).any(|w| w == SERVED),
                "{registry} {attempt}: the upstream's bytes were served"
            );
            assert_eq!(status, StatusCode::FORBIDDEN, "{registry} {attempt}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    #[tokio::test]
    async fn maven() {
        let s = upstream().await;
        let uri = "/maven2/com/corp/lib/1.0.0/lib-1.0.0.jar";
        refused(&s, "maven", "com.corp:lib", "1.0.0", uri, |c, u| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(u)];
        })
        .await;
    }

    #[tokio::test]
    async fn cargo() {
        let s = upstream().await;
        let uri = "/cargo/api/v1/crates/corp-lib/1.0.0/download";
        refused(&s, "cargo", "corp-lib", "1.0.0", uri, |c, u| {
            c.cargo.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn npm() {
        let s = upstream().await;
        crate::registry::npm::mount_listing(
            &s,
            "corp-lib",
            &[("1.0.0", "corp-lib/-/corp-lib-1.0.0.tgz")],
        )
        .await;
        let uri = "/npm/corp-lib/-/corp-lib-1.0.0.tgz";
        refused(&s, "npm", "corp-lib", "1.0.0", uri, |c, u| {
            c.npm.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn pypi() {
        let s = MockServer::start().await;
        let file = format!("{}/files/corp_lib-1.0.0.tar.gz", s.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{file}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&s)
            .await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(SERVED.to_vec()))
            .mount(&s)
            .await;
        let uri = "/simple/corp-lib/corp_lib-1.0.0.tar.gz";
        refused(&s, "pypi", "corp-lib", "1.0.0", uri, |c, u| {
            c.pypi.proxies = serde_json::from_value(serde_json::json!([u])).unwrap();
        })
        .await;
    }

    #[tokio::test]
    async fn gems() {
        let s = upstream().await;
        refused(
            &s,
            "gems",
            "corp",
            "1.0.0",
            "/gems/gems/corp-1.0.0.gem",
            |c, u| {
                c.gems.enabled = true;
                c.gems.proxy = Some(u);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn nuget() {
        let s = upstream().await;
        let uri = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.nupkg";
        refused(&s, "nuget", "corp.lib", "1.0.0", uri, |c, u| {
            c.nuget.enabled = true;
            c.nuget.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn pub_dart() {
        let s = upstream().await;
        let uri = "/pub/packages/corp/versions/1.0.0.tar.gz";
        refused(&s, "pub", "corp", "1.0.0", uri, |c, u| {
            c.pub_dart.enabled = true;
            c.pub_dart.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn ansible() {
        let s = upstream().await;
        let uri = "/ansible/download/corp-lib-1.0.0.tar.gz";
        refused(&s, "ansible", "corp.lib", "1.0.0", uri, |c, u| {
            c.ansible.enabled = true;
            c.ansible.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn cpan() {
        let s = upstream().await;
        let uri = "/cpan/authors/id/C/CO/CORP/Corp-Lib-1.0.tar.gz";
        refused(&s, "cpan", "Corp-Lib", "1.0", uri, |c, u| {
            c.cpan.enabled = true;
            c.cpan.proxy = Some(u);
        })
        .await;
    }

    #[tokio::test]
    async fn docker_manifest() {
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/vnd.docker.distribution.manifest.v2+json",
                    )
                    .set_body_bytes(SERVED.to_vec()),
            )
            .mount(&s)
            .await;
        refused(
            &s,
            "docker",
            "corp/app",
            "1.0",
            "/v2/corp/app/manifests/1.0",
            |c, u| {
                c.docker.upstreams = vec![crate::config::DockerUpstream {
                    trust_upstream_dates: false,
                    date_token_file: None,
                    token_hosts: Vec::new(),
                    metadata_ttl: None,
                    url: u,
                    auth: None,
                    auth_env: None,
                    namespace: None,
                    prefix: None,
                    namespaces: Vec::new(),
                }];
            },
        )
        .await;
    }

    /// A gem file name read two ways: the pin of the second reading holds.
    #[tokio::test]
    async fn gems_every_reading_of_the_file_name() {
        let s = upstream().await;
        let entries = serde_json::json!([
            {"registry": "gems", "name": "evil", "version": "1"},
            {"registry": "gems", "name": "evil-1", "version": "2.0", "integrity": pinned()}
        ]);
        refused_entries(
            &s,
            "gems",
            entries,
            "/gems/gems/evil-1-2.0-java.gem",
            |c, u| {
                c.gems.enabled = true;
                c.gems.proxy = Some(u);
            },
        )
        .await;
    }

    /// The package file in any case of its extension.
    #[tokio::test]
    async fn nuget_upper_case_extension() {
        let s = upstream().await;
        let uri = "/nuget/v3/flatcontainer/corp.lib/1.0.0/corp.lib.1.0.0.NUPKG";
        refused(&s, "nuget", "corp.lib", "1.0.0", uri, |c, u| {
            c.nuget.enabled = true;
            c.nuget.proxy = Some(u);
        })
        .await;
    }

    /// Every file of a pinned Maven version, the pom as well as the jar.
    #[tokio::test]
    async fn maven_pom() {
        let s = upstream().await;
        let uri = "/maven2/com/corp/lib/1.0.0/lib-1.0.0.pom";
        refused(&s, "maven", "com.corp:lib", "1.0.0", uri, |c, u| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(u)];
        })
        .await;
    }

    /// A conan package file, as well as the recipe files.
    #[tokio::test]
    async fn conan_package_file() {
        let s = upstream().await;
        let uri = "/conan/v2/conans/corp/1.0/_/_/revisions/r1/packages/p1/revisions/pr1/files/conan_package.tgz";
        refused(&s, "conan", "corp", "1.0", uri, |c, u| {
            c.conan.enabled = true;
            c.conan.proxy = Some(u);
        })
        .await;
    }

    /// An official image asked of the upstream under its `library/` name: the pin is on the name
    /// the client asked for.
    #[tokio::test]
    async fn docker_official_image() {
        let s = MockServer::start().await;
        Mock::given(path("/v2/library/app/manifests/1.0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "content-type",
                        "application/vnd.docker.distribution.manifest.v2+json",
                    )
                    .set_body_bytes(SERVED.to_vec()),
            )
            .mount(&s)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&s)
            .await;
        refused(
            &s,
            "docker",
            "app",
            "1.0",
            "/v2/app/manifests/1.0",
            |c, u| {
                c.docker.upstreams = vec![crate::config::DockerUpstream {
                    trust_upstream_dates: false,
                    date_token_file: None,
                    token_hosts: Vec::new(),
                    metadata_ttl: None,
                    url: u,
                    auth: None,
                    auth_env: None,
                    namespace: None,
                    prefix: None,
                    namespaces: Vec::new(),
                }];
            },
        )
        .await;
    }

    /// A copy stored before the pin (an older release cached it on its first download): a range of
    /// it is refused like the whole file, while a range of an unpinned file is still served.
    async fn range_refused(
        registry: &str,
        name: &str,
        version: &str,
        uri: &str,
        key: &str,
        configure: fn(&mut Config, String),
    ) {
        for pin in [true, false] {
            let mut entry =
                serde_json::json!({"registry": registry, "name": name, "version": version});
            if pin {
                entry["integrity"] = serde_json::Value::String(pinned());
            }
            let ctx = enforced(
                serde_json::json!([entry]),
                "http://127.0.0.1:9".to_string(),
                configure,
            );
            ctx.state.storage.put(key, SERVED).await.unwrap();
            let resp = crate::test_helpers::send_with_headers(
                &ctx.app,
                Method::GET,
                uri,
                vec![("range", "bytes=0-")],
                "",
            )
            .await;
            let status = resp.status();
            let body = body_bytes(resp).await;
            if pin {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "{registry} range of a pinned file"
                );
                assert!(
                    !body.windows(SERVED.len()).any(|w| w == SERVED),
                    "{registry}: a range served the stored bytes"
                );
            } else {
                assert_eq!(
                    status,
                    StatusCode::PARTIAL_CONTENT,
                    "{registry} range of an unpinned file"
                );
            }
        }
    }

    /// In audit mode a pin refuses nothing, so a range of a pinned file is still a range: the range
    /// serve stands down only where a byte check could refuse.
    #[tokio::test]
    async fn range_of_a_pinned_file_in_audit_mode_is_still_served() {
        let dir = tempfile::tempdir().unwrap();
        let allowlist = dir.path().join("allowlist.json");
        std::fs::write(
            &allowlist,
            serde_json::json!({"version": 1, "entries": [
                {"registry": "gems", "name": "corp", "version": "1.0.0", "integrity": pinned()}
            ]})
            .to_string(),
        )
        .unwrap();
        let allowlist = allowlist.to_string_lossy().into_owned();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.gems.enabled = true;
            cfg.gems.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.mode = CurationMode::Audit;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        ctx.state
            .storage
            .put("gems/gems/corp-1.0.0.gem", SERVED)
            .await
            .unwrap();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/gems/gems/corp-1.0.0.gem",
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    }

    /// A gem file name read two ways, a stored copy and a range: the pin of the second reading
    /// holds the range too.
    #[tokio::test]
    async fn range_of_a_gem_with_two_readings() {
        let entries = serde_json::json!([
            {"registry": "gems", "name": "evil", "version": "1"},
            {"registry": "gems", "name": "evil-1", "version": "2.0", "integrity": pinned()}
        ]);
        let ctx = enforced(entries, "http://127.0.0.1:9".to_string(), |c, u| {
            c.gems.enabled = true;
            c.gems.proxy = Some(u);
        });
        ctx.state
            .storage
            .put("gems/gems/evil-1-2.0-java.gem", SERVED)
            .await
            .unwrap();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/gems/gems/evil-1-2.0-java.gem",
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// A blocklist ahead of the allowlist in the chain (it skips this artifact): the pin still
    /// holds the range, as it holds a full download.
    #[tokio::test]
    async fn range_with_a_blocklist_ahead_of_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            serde_json::json!({"version": 1, "rules": [
                {"registry": "pypi", "name": "other-lib", "version": "*", "reason": "test"}
            ]})
            .to_string(),
        )
        .unwrap();
        let allowlist = dir.path().join("allowlist.json");
        std::fs::write(
            &allowlist,
            serde_json::json!({"version": 1, "entries": [
                {"registry": "pypi", "name": "corp-lib", "version": "1.0.0", "integrity": pinned()}
            ]})
            .to_string(),
        )
        .unwrap();
        let (blocklist, allowlist) = (
            blocklist.to_string_lossy().into_owned(),
            allowlist.to_string_lossy().into_owned(),
        );
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies =
                serde_json::from_value(serde_json::json!(["http://127.0.0.1:9"])).unwrap();
            cfg.curation.mode = CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
            cfg.curation.allowlist_path = Some(allowlist);
        });
        ctx.state
            .storage
            .put("pypi/corp-lib/corp_lib-1.0.0.tar.gz", SERVED)
            .await
            .unwrap();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            vec![("range", "bytes=0-")],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// A stale copy of a pinned SNAPSHOT, served because every upstream failed: the pin holds it.
    #[tokio::test]
    async fn maven_stale_snapshot_holds_the_pin() {
        let entries = serde_json::json!([
            {"registry": "maven", "name": "com.corp:lib", "version": "1.0-SNAPSHOT", "integrity": pinned()}
        ]);
        let ctx = enforced(entries, "http://127.0.0.1:9".to_string(), |c, u| {
            c.maven.proxies = vec![MavenProxyEntry::Simple(u)];
            c.maven.metadata_ttl = 0;
        });
        ctx.state
            .storage
            .put(
                "maven/com/corp/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
                SERVED,
            )
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/corp/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar",
            "",
        )
        .await;
        let status = resp.status();
        let body = body_bytes(resp).await;
        assert!(
            !body.windows(SERVED.len()).any(|w| w == SERVED),
            "stale bytes served"
        );
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn range_gems() {
        range_refused(
            "gems",
            "corp",
            "1.0.0",
            "/gems/gems/corp-1.0.0.gem",
            "gems/gems/corp-1.0.0.gem",
            |c, u| {
                c.gems.enabled = true;
                c.gems.proxy = Some(u);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn range_maven() {
        range_refused(
            "maven",
            "com.corp:lib",
            "1.0.0",
            "/maven2/com/corp/lib/1.0.0/lib-1.0.0.jar",
            "maven/com/corp/lib/1.0.0/lib-1.0.0.jar",
            |c, u| c.maven.proxies = vec![MavenProxyEntry::Simple(u)],
        )
        .await;
    }

    #[tokio::test]
    async fn range_pypi() {
        range_refused(
            "pypi",
            "corp-lib",
            "1.0.0",
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "pypi/corp-lib/corp_lib-1.0.0.tar.gz",
            |c, u| c.pypi.proxies = serde_json::from_value(serde_json::json!([u])).unwrap(),
        )
        .await;
    }

    #[tokio::test]
    async fn range_npm() {
        range_refused(
            "npm",
            "corp-lib",
            "1.0.0",
            "/npm/corp-lib/-/corp-lib-1.0.0.tgz",
            "npm/corp-lib/tarballs/corp-lib-1.0.0.tgz",
            |c, u| c.npm.proxy = Some(u),
        )
        .await;
    }

    #[tokio::test]
    async fn conan() {
        let s = upstream().await;
        let uri = "/conan/v2/conans/corp/1.0/_/_/revisions/r1/files/conan_sources.tgz";
        refused(&s, "conan", "corp", "1.0", uri, |c, u| {
            c.conan.enabled = true;
            c.conan.proxy = Some(u);
        })
        .await;
    }
}

/// An empty `NORA_<FORMAT>_PROXY` switches the format's upstream off: the config then reads the
/// format as having no upstream, and a request for something not stored is answered 404 without
/// asking anyone. Each case names an artifact the public default upstream does serve, so a
/// fallback to that default answers 200 (or 502 offline) instead of 404.
#[cfg(test)]
mod proxy_off_means_off {
    #![allow(clippy::unwrap_used)]

    use crate::config::Config;
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    async fn not_found(uri: &str, configure: fn(&mut Config)) {
        let ctx = create_test_context_with_config(configure);
        let resp = send(&ctx.app, Method::GET, uri, "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
    }

    #[tokio::test]
    async fn gems() {
        not_found("/gems/gems/rake-13.0.6.gem", |c| {
            c.gems.enabled = true;
            c.gems.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn nuget() {
        let uri = "/nuget/v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg";
        not_found(uri, |c| {
            c.nuget.enabled = true;
            c.nuget.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn conan() {
        not_found("/conan/v2/conans/zlib/1.3.1/_/_/latest", |c| {
            c.conan.enabled = true;
            c.conan.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn terraform() {
        not_found("/terraform/v1/providers/hashicorp/null/versions", |c| {
            c.terraform.enabled = true;
            c.terraform.proxy = None;
        })
        .await;
    }

    #[tokio::test]
    async fn ansible() {
        let uri =
            "/ansible/api/v3/plugin/ansible/content/published/collections/index/community/general/";
        not_found(uri, |c| {
            c.ansible.enabled = true;
            c.ansible.proxy = None;
        })
        .await;
    }

    /// What is stored keeps being served, whatever its age: with the upstream off it is all
    /// there is, and nothing reaches an upstream to refresh it.
    async fn stored(uri: &str, key: &str, body: &[u8], configure: fn(&mut Config)) {
        let ctx = create_test_context_with_config(configure);
        ctx.state.storage.put(key, body).await.unwrap();
        let resp = send(&ctx.app, Method::GET, uri, "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let served = crate::test_helpers::body_bytes(resp).await;
        assert_eq!(served.as_ref(), body, "{uri}");
    }

    #[tokio::test]
    async fn gems_stored_index() {
        stored("/gems/specs.4.8.gz", "gems/specs.4.8.gz", b"SPECS", |c| {
            c.gems.enabled = true;
            c.gems.proxy = None;
            c.gems.metadata_ttl = 0;
        })
        .await;
    }

    #[tokio::test]
    async fn cpan_stored_index() {
        let key = "cpan/modules/02packages.details.txt.gz";
        stored(
            "/cpan/modules/02packages.details.txt.gz",
            key,
            b"PKGS",
            |c| {
                c.cpan.enabled = true;
                c.cpan.proxy = None;
                c.cpan.metadata_ttl = 0;
            },
        )
        .await;
    }

    #[tokio::test]
    async fn terraform_stored_versions() {
        let key = "terraform/providers/corp/thing/versions.json";
        let body = br#"{"versions":[{"version":"1.0.0"}]}"#;
        stored(
            "/terraform/v1/providers/corp/thing/versions",
            key,
            body,
            |c| {
                c.terraform.enabled = true;
                c.terraform.proxy = None;
                c.terraform.metadata_ttl = 0;
            },
        )
        .await;
    }

    #[tokio::test]
    async fn nuget_stored_version_list() {
        let key = "nuget/flatcontainer/corp.lib/index.json";
        let body = br#"{"versions":["1.0.0"]}"#;
        stored(
            "/nuget/v3/flatcontainer/corp.lib/index.json",
            key,
            body,
            |c| {
                c.nuget.enabled = true;
                c.nuget.proxy = None;
                c.nuget.metadata_ttl = 0;
            },
        )
        .await;
    }

    #[tokio::test]
    async fn cpan() {
        not_found("/cpan/authors/id/H/HA/HAARG/Moo-2.005005.tar.gz", |c| {
            c.cpan.enabled = true;
            c.cpan.proxy = None;
        })
        .await;
    }

    // ---- Every route, measured: nothing leaves NORA ----

    const TF_PROVIDER_META: &[u8] = br#"{"_nora_upstream_url":"https://releases.example/p.zip","_nora_upstream_shasums_url":"https://releases.example/SHA256SUMS","_nora_upstream_shasums_sig_url":"https://releases.example/SHA256SUMS.sig"}"#;

    /// How the upstream setting is written: absent, blank (whatever wrote it: a file, the
    /// environment or code — handlers must read it as off too), or the public default.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Mode {
        Off,
        Blank,
        On,
    }

    fn set_upstream(proxy: &mut Option<String>, mode: Mode) {
        match mode {
            Mode::Off => *proxy = None,
            Mode::Blank => *proxy = Some("  ".to_string()),
            Mode::On => {}
        }
    }

    /// Where an address goes when the upstream is on: nowhere (answered locally), to the upstream
    /// over an empty store, or to an address an earlier configuration stored (needs the seeds).
    #[derive(Clone, Copy)]
    enum Reach {
        Local,
        Cold,
        Seeded,
    }

    /// Every option that has a format ask an upstream for more than the request itself: trusted
    /// dates, and a release-age rule and the quarantine that read them — both only observing, so
    /// the answer stays the stored copy or 404.
    fn read_dates(c: &mut Config) {
        c.server.trust_upstream_dates = true;
        c.curation.mode = crate::config::CurationMode::Audit;
        c.curation.min_release_age = Some("1h".to_string());
        c.curation.quarantine = Some(crate::digest_quarantine::QuarantineMode::Observe);
    }

    /// Every route of a format with its upstream switched off, over an empty store and over one
    /// holding stale copies and the upstream addresses an earlier configuration stored: no request
    /// leaves NORA, whatever host a handler meant to ask (the client goes through a recording proxy
    /// without idle connections, so each request is seen) — a date for a release included — and
    /// the answer is the stored copy (200) or 404. The control, per address: with the public
    /// default upstream on and nothing stored, every address not marked local reaches the upstream.
    async fn no_egress(
        format: &str,
        uris: &[(&str, Reach)],
        seeds: &[(&str, &[u8])],
        configure: fn(&mut Config, Mode),
    ) {
        use crate::test_helpers::{create_test_context_with_egress_proxy, EgressRecorder};
        for mode in [Mode::Off, Mode::Blank, Mode::On] {
            let upstream_on = mode == Mode::On;
            let recorder = EgressRecorder::start().await;
            let ctx = create_test_context_with_egress_proxy(&recorder.url, move |c| {
                configure(c, mode);
                read_dates(c);
            });
            for seeded in [false, true] {
                if seeded {
                    for (key, body) in seeds {
                        ctx.state.storage.put(key, body).await.unwrap();
                    }
                }
                for (uri, reach) in uris {
                    let before = recorder.seen().await.len();
                    let status = send(&ctx.app, Method::GET, uri, "").await.status();
                    // Revalidations and cache fills that run off the request path.
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                    let seen = recorder.seen().await;
                    let asked = &seen[before..];
                    if upstream_on {
                        let expected = match reach {
                            Reach::Cold => !seeded,
                            Reach::Seeded => seeded,
                            Reach::Local => false,
                        };
                        if expected {
                            assert!(
                                !asked.is_empty(),
                                "{format} control: {uri} never reached the default upstream (seeded: {seeded})"
                            );
                        }
                    } else {
                        assert!(
                            asked.is_empty(),
                            "{format} {uri} asked with the upstream {mode:?}: {asked:?}"
                        );
                        // 200: a stored copy; 204: Terraform's module answer pointing at NORA's own
                        // source route; 404: nothing stored.
                        assert!(
                            [StatusCode::OK, StatusCode::NO_CONTENT, StatusCode::NOT_FOUND]
                                .contains(&status),
                            "{format} {uri} with the upstream {mode:?} answered {status} (seeded: {seeded})"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn gems_every_route() {
        no_egress(
            "gems",
            &[
                ("/gems/specs.4.8.gz", Reach::Cold),
                ("/gems/latest_specs.4.8.gz", Reach::Cold),
                ("/gems/prerelease_specs.4.8.gz", Reach::Cold),
                ("/gems/info/rake", Reach::Cold),
                ("/gems/gems/rake-13.0.6.gem", Reach::Cold),
                (
                    "/gems/quick/Marshal.4.8/rake-13.0.6.gemspec.rz",
                    Reach::Cold,
                ),
            ],
            &[
                ("gems/specs.4.8.gz", b"SPECS"),
                ("gems/latest_specs.4.8.gz", b"SPECS"),
                ("gems/info/rake", b"---\n13.0.6 |checksum:00"),
            ],
            |c, mode| {
                c.gems.enabled = true;
                c.gems.metadata_ttl = 0;
                set_upstream(&mut c.gems.proxy, mode);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn nuget_every_route() {
        let mut uris = Vec::new();
        for prefix in ["nuget", "chocolatey", "pwsh"] {
            for (path, reach) in [
                ("v3/index.json", Reach::Local),
                ("v3/query?q=newtonsoft", Reach::Cold),
                ("v3/autocomplete?q=newt", Reach::Cold),
                ("v3/registration/newtonsoft.json/index.json", Reach::Cold),
                (
                    "v3/registration/awssdk.core/page/3.7.0/3.7.400.json",
                    Reach::Cold,
                ),
                ("v3/flatcontainer/newtonsoft.json/index.json", Reach::Cold),
                (
                    "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                    Reach::Cold,
                ),
                (
                    "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.nuspec",
                    Reach::Cold,
                ),
                ("v3/other/resource.json", Reach::Local),
            ] {
                uris.push((format!("/{prefix}/{path}"), reach));
            }
        }
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress(
            "nuget",
            &uris,
            &[(
                "nuget/flatcontainer/newtonsoft.json/index.json",
                br#"{"versions":["13.0.1"]}"#,
            )],
            |c, mode| {
                c.nuget.enabled = true;
                c.nuget.metadata_ttl = 0;
                set_upstream(&mut c.nuget.proxy, mode);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn conan_every_route() {
        let r = "/conan/v2/conans/zlib/1.3.1/_/_";
        let uris = [
            ("/conan/v1/ping".to_string(), Reach::Local),
            ("/conan/v2/ping".to_string(), Reach::Local),
            ("/conan/v2/conans/search?q=zlib".to_string(), Reach::Cold),
            (format!("{r}/latest"), Reach::Cold),
            (format!("{r}/revisions"), Reach::Cold),
            (format!("{r}/revisions/r1/files"), Reach::Cold),
            (format!("{r}/revisions/r1/files/conanfile.py"), Reach::Cold),
            (format!("{r}/revisions/r1/packages/p1/latest"), Reach::Cold),
            (
                format!("{r}/revisions/r1/packages/p1/revisions"),
                Reach::Cold,
            ),
            (
                format!("{r}/revisions/r1/packages/p1/revisions/pr1/files"),
                Reach::Cold,
            ),
            (
                format!("{r}/revisions/r1/packages/p1/revisions/pr1/files/conan_package.tgz"),
                Reach::Cold,
            ),
        ];
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress("conan", &uris, &[], |c, mode| {
            c.conan.enabled = true;
            c.conan.metadata_ttl = 0;
            set_upstream(&mut c.conan.proxy, mode);
        })
        .await;
    }

    #[tokio::test]
    async fn terraform_every_route() {
        let d = "/terraform/v1/providers/download/hashicorp/null/3.2.2";
        let uris = [
            (
                "/terraform/.well-known/terraform.json".to_string(),
                Reach::Local,
            ),
            (
                "/terraform/v1/providers/hashicorp/null/versions".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/v1/providers/hashicorp/null/3.2.2/download/linux/amd64".to_string(),
                Reach::Cold,
            ),
            (
                format!("{d}/terraform-provider-null_3.2.2_linux_amd64.zip"),
                Reach::Cold,
            ),
            (
                format!("{d}/terraform-provider-null_3.2.2_SHA256SUMS"),
                Reach::Cold,
            ),
            (
                format!("{d}/terraform-provider-null_3.2.2_SHA256SUMS.sig"),
                Reach::Cold,
            ),
            (
                "/terraform/v1/modules/corp/net/aws/versions".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/v1/modules/corp/net/aws/1.0.0/download".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/v1/modules/download/corp/net/aws/1.0.0/source".to_string(),
                Reach::Seeded,
            ),
            (
                "/terraform/registry.terraform.io/hashicorp/null/index.json".to_string(),
                Reach::Cold,
            ),
            (
                "/terraform/registry.terraform.io/hashicorp/null/3.2.2.json".to_string(),
                Reach::Cold,
            ),
            // A version whose platforms are listed but whose archives are not stored: the mirror
            // asks for each archive (`mirror_fetch_archive`).
            (
                "/terraform/registry.terraform.io/hashicorp/random/1.0.0.json".to_string(),
                Reach::Cold,
            ),
        ];
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress(
            "terraform",
            &uris,
            &[
                (
                    "terraform/modules/corp/net/aws/1.0.0/_source_url",
                    b"https://source.example/net.tar.gz",
                ),
                (
                    "terraform/providers/hashicorp/null/3.2.2/linux_amd64.json",
                    TF_PROVIDER_META,
                ),
                (
                    "terraform/providers/hashicorp/null/versions.json",
                    br#"{"versions":[{"version":"3.2.2","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
                ),
                (
                    "terraform/providers/hashicorp/random/versions.json",
                    br#"{"versions":[{"version":"1.0.0","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
                ),
            ],
            |c, mode| {
                c.terraform.enabled = true;
                c.terraform.metadata_ttl = 0;
                set_upstream(&mut c.terraform.proxy, mode);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn ansible_every_route() {
        let v3 = "/ansible/v3/collections/community/general";
        let idx = "/ansible/api/v3/plugin/ansible/content/published/collections/index";
        let uris = [
            ("/ansible/".to_string(), Reach::Local),
            ("/ansible/api/".to_string(), Reach::Local),
            ("/ansible/v3/collections/".to_string(), Reach::Cold),
            (format!("{v3}/"), Reach::Cold),
            (format!("{v3}/versions/"), Reach::Cold),
            (format!("{v3}/versions/8.0.0/"), Reach::Cold),
            (format!("{idx}/"), Reach::Cold),
            (format!("{idx}/community/general/"), Reach::Cold),
            (format!("{idx}/community/general/versions/"), Reach::Cold),
            (format!("{idx}/community/general/versions/8.0.0/"), Reach::Cold),
            ("/ansible/download/community-general-8.0.0.tar.gz".to_string(), Reach::Cold),
            (
                "/ansible/api/v3/plugin/ansible/content/published/collections/artifacts/community-general-8.0.0.tar.gz"
                    .to_string(),
                Reach::Cold,
            ),
        ];
        let uris: Vec<(&str, Reach)> = uris.iter().map(|(u, r)| (u.as_str(), *r)).collect();
        no_egress("ansible", &uris, &[], |c, mode| {
            c.ansible.enabled = true;
            c.ansible.metadata_ttl = 0;
            set_upstream(&mut c.ansible.proxy, mode);
        })
        .await;
    }

    #[tokio::test]
    async fn cpan_every_route() {
        no_egress(
            "cpan",
            &[
                ("/cpan/modules/02packages.details.txt.gz", Reach::Cold),
                ("/cpan/modules/03modlist.data.gz", Reach::Cold),
                ("/cpan/authors/01mailrc.txt.gz", Reach::Cold),
                (
                    "/cpan/authors/id/H/HA/HAARG/Moo-2.005005.tar.gz",
                    Reach::Cold,
                ),
            ],
            &[("cpan/modules/02packages.details.txt.gz", b"PKGS")],
            |c, mode| {
                c.cpan.enabled = true;
                c.cpan.metadata_ttl = 0;
                set_upstream(&mut c.cpan.proxy, mode);
            },
        )
        .await;
    }

    /// Only `upstream_url` reads a format's upstream setting in its handler: every decision about
    /// asking an upstream goes through the one rule that reads a blank setting as switched off.
    #[test]
    fn only_upstream_url_reads_the_upstream_setting() {
        for (format, field, source) in [
            ("gems", "gems", include_str!("gems.rs")),
            ("nuget", "nuget", include_str!("nuget.rs")),
            ("conan", "conan", include_str!("conan.rs")),
            ("terraform", "terraform", include_str!("terraform.rs")),
            ("ansible", "ansible", include_str!("ansible.rs")),
            ("cpan", "cpan", include_str!("cpan.rs")),
        ] {
            let code = source.split("#[cfg(test)]").next().unwrap();
            let read = format!("state.config.{field}.proxy");
            // The field itself, not `proxy_timeout` or `proxy_auth`.
            let at: Vec<usize> = code
                .match_indices(&read)
                .map(|(i, _)| i)
                .filter(|i| {
                    !code[i + read.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
                .collect();
            assert_eq!(at.len(), 1, "{format}: {read} read {} times", at.len());
            let before = &code[..at[0]];
            let function = before.rfind("\nfn ").unwrap_or(0);
            assert!(
                before[function..].starts_with("\nfn upstream_url(state: &AppState)"),
                "{format}: {read} read outside upstream_url"
            );
        }
    }
}

/// An upstream's credential goes only to that upstream: a PyPI index may name its files on
/// another host, and that host must not receive the index's Basic credential.
#[cfg(test)]
mod pypi_credential_host {
    #![allow(clippy::unwrap_used)]

    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::Method;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn a_file_on_another_host_is_fetched_without_the_index_credential() {
        let files = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"SDIST".to_vec()))
            .mount(&files)
            .await;
        let index = MockServer::start().await;
        let href = format!("{}/files/corp_lib-1.0.0.tar.gz", files.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{href}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&index)
            .await;
        let url = index.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies = serde_json::from_value(serde_json::json!([
                {"url": url, "auth": "corp:s3cret"}
            ]))
            .unwrap();
        });
        let _ = send(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "",
        )
        .await;
        let leaked: Vec<_> = files
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.headers.get("authorization").is_some())
            .collect();
        assert!(
            leaked.is_empty(),
            "the index credential reached another host"
        );
    }

    /// Several upstreams: the credential of the upstream whose index named the file goes only to
    /// that upstream's origin — never to another configured upstream's host.
    #[tokio::test]
    async fn a_credential_never_reaches_another_configured_upstream() {
        let first = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"SDIST".to_vec()))
            .mount(&first)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&first)
            .await;
        let second = MockServer::start().await;
        let href = format!("{}/files/corp_lib-1.0.0.tar.gz", first.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{href}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&second)
            .await;
        let (a, b) = (first.uri(), second.uri());
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies = serde_json::from_value(serde_json::json!([
                {"url": a},
                {"url": b, "auth": "corp:s3cret"}
            ]))
            .unwrap();
        });
        let _ = send(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "",
        )
        .await;
        let requests = first.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .any(|r| r.url.path() == "/files/corp_lib-1.0.0.tar.gz"),
            "control: the file was asked of the first upstream's host"
        );
        assert!(
            requests
                .iter()
                .all(|r| r.headers.get("authorization").is_none()),
            "the second upstream's credential reached the first"
        );
    }

    #[tokio::test]
    async fn a_file_on_the_index_host_is_fetched_with_the_credential() {
        let index = MockServer::start().await;
        let href = format!("{}/files/corp_lib-1.0.0.tar.gz", index.uri());
        Mock::given(method("GET"))
            .and(path("/corp-lib/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"<html><body><a href="{href}">corp_lib-1.0.0.tar.gz</a></body></html>"#
            )))
            .mount(&index)
            .await;
        Mock::given(method("GET"))
            .and(path("/files/corp_lib-1.0.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"SDIST".to_vec()))
            .mount(&index)
            .await;
        let url = index.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.pypi.proxies = serde_json::from_value(serde_json::json!([
                {"url": url, "auth": "corp:s3cret"}
            ]))
            .unwrap();
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/corp_lib-1.0.0.tar.gz",
            "",
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
        let file_requests: Vec<_> = index
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.url.path().starts_with("/files/"))
            .collect();
        assert!(!file_requests.is_empty());
        assert!(
            file_requests
                .iter()
                .all(|r| r.headers.get("authorization").is_some()),
            "the index host must receive its credential for its own files"
        );
    }
}

/// The upstream-failure class as one table: every proxied cold-miss path of Maven, Docker,
/// Cargo, PyPI and Terraform, against every shape an upstream can answer in, alone and mixed
/// with another upstream. The expected status is the invariant itself: 404 when an upstream
/// answered 4xx ("not found"), 502 when every upstream failed — 5xx, refused, timed out.
#[cfg(test)]
mod upstream_failure_matrix {
    #![allow(clippy::unwrap_used)]

    use crate::circuit_breaker::upstream_key;
    use crate::config::{Config, DockerUpstream, MavenProxyEntry};
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::body::Body;
    use axum::http::{Method, StatusCode};
    use sha2::Digest;
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// How one upstream answers every request.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Shape {
        Status(u16),
        Refused,
        /// Answers after the 1 s proxy timeout every case configures.
        Timeout,
        /// Its breaker is open, so it is skipped; it would serve the artifact if it were asked.
        Open,
    }

    /// The status a cold miss must get from upstreams answering in `shapes`: an answer decides
    /// 404, else a skipped upstream 503 (#1198), else 502.
    fn expected(shapes: &[Shape], format: &Format) -> StatusCode {
        let open = shapes.iter().any(|s| matches!(s, Shape::Open));
        if shapes
            .iter()
            .any(|s| matches!(s, Shape::Status(code) if (400..500).contains(code)))
        {
            if open {
                format.open_beside_an_answer
            } else {
                StatusCode::NOT_FOUND
            }
        } else if open {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_GATEWAY
        }
    }

    /// A format as the matrix drives it.
    struct Format {
        /// Points the format at the upstream URLs, in order, with a 1 s proxy timeout.
        configure: fn(&mut Config, Vec<String>),
        /// The breaker the upstream at a URL reports to; `None` for a path that asks its upstream
        /// without one (the open cases do not run).
        key: Option<fn(&str) -> String>,
        /// Whether it takes several upstreams (the mixed cases run).
        several: bool,
        /// A miss with an open breaker beside an upstream that answered 4xx. PyPI keeps the
        /// 503 it gave before the group rule (pypi.rs, #663).
        open_beside_an_answer: StatusCode,
    }

    /// An upstream answering in `shape`; the server is returned so it lives as long as the case.
    async fn upstream(shape: Shape) -> (String, Option<MockServer>) {
        let template = match shape {
            Shape::Refused => return ("http://127.0.0.1:9".to_string(), None),
            Shape::Status(code) => ResponseTemplate::new(code),
            Shape::Timeout => ResponseTemplate::new(200).set_delay(Duration::from_secs(5)),
            Shape::Open => ResponseTemplate::new(200),
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(template)
            // A skipped upstream is never asked; the server checks it when the case drops it.
            .expect(if matches!(shape, Shape::Open) {
                0..1
            } else {
                0..u64::MAX
            })
            .mount(&server)
            .await;
        (server.uri(), Some(server))
    }

    const ALONE: &[&[Shape]] = &[
        &[Shape::Status(503)],
        &[Shape::Refused],
        &[Shape::Timeout],
        &[Shape::Status(400)],
        &[Shape::Status(404)],
        &[Shape::Open],
    ];

    const MIXED: &[&[Shape]] = &[
        &[Shape::Status(503), Shape::Status(404)],
        &[Shape::Status(404), Shape::Status(503)],
        &[Shape::Timeout, Shape::Status(404)],
        &[Shape::Status(400), Shape::Refused],
        &[Shape::Status(503), Shape::Refused],
        &[Shape::Refused, Shape::Timeout],
        &[Shape::Open, Shape::Status(404)],
        &[Shape::Status(404), Shape::Open],
        &[Shape::Open, Shape::Status(400)],
        &[Shape::Open, Shape::Status(503)],
        &[Shape::Refused, Shape::Open],
        &[Shape::Timeout, Shape::Open],
        &[Shape::Open, Shape::Open],
    ];

    /// Runs every case for one path. One test per path, so the timed-out cases run side by side.
    async fn run(path: &str, format: &Format) {
        let mut cases: Vec<&[Shape]> = ALONE.to_vec();
        if format.several {
            cases.extend_from_slice(MIXED);
        }
        let key = format.key;
        cases.retain(|shapes| key.is_some() || !shapes.iter().any(|s| matches!(s, Shape::Open)));
        for shapes in cases {
            let mut urls = Vec::new();
            let mut servers = Vec::new();
            for shape in shapes {
                let (url, server) = upstream(*shape).await;
                urls.push(url);
                servers.push(server);
            }
            let open: Vec<String> = shapes
                .iter()
                .zip(&urls)
                .filter(|(s, _)| matches!(s, Shape::Open))
                .filter_map(|(_, url)| key.map(|key| key(url)))
                .collect();
            let (configure, on) = (format.configure, !open.is_empty());
            let ctx = create_test_context_with_config(move |cfg| {
                configure(cfg, urls);
                // On only where a breaker is open, with a threshold no failure here can reach.
                cfg.circuit_breaker.enabled = on;
                cfg.circuit_breaker.failure_threshold = 1000;
                cfg.circuit_breaker.reset_timeout = 3600;
            });
            for key in &open {
                ctx.state.circuit_breaker.open_for_test(key);
            }
            let resp = send(&ctx.app, Method::GET, path, Body::empty()).await;
            let want = expected(shapes, format);
            // Maestra: formats answering through proxy_error_response report a timed-out
            // upstream as 504; the matrix only requires a failed upstream to be no 404.
            let timed_out = want == StatusCode::BAD_GATEWAY
                && resp.status() == StatusCode::GATEWAY_TIMEOUT
                && shapes.contains(&Shape::Timeout);
            if !timed_out {
                assert_eq!(resp.status(), want, "{path} {shapes:?}");
            }
            drop(servers);
        }
    }

    fn maven(cfg: &mut Config, urls: Vec<String>) {
        cfg.maven.proxies = urls.into_iter().map(MavenProxyEntry::Simple).collect();
        cfg.maven.proxy_timeout = 1;
    }

    fn docker(cfg: &mut Config, urls: Vec<String>) {
        cfg.docker.upstreams = urls
            .into_iter()
            .map(|url| DockerUpstream {
                trust_upstream_dates: false,
                date_token_file: None,
                token_hosts: Vec::new(),
                metadata_ttl: None,
                url,
                auth: None,
                auth_env: None,
                namespace: None,
                prefix: None,
                namespaces: Vec::new(),
            })
            .collect();
        cfg.docker.proxy_timeout = 1;
    }

    fn cargo(cfg: &mut Config, urls: Vec<String>) {
        cfg.cargo.proxy = urls.into_iter().next();
        cfg.cargo.proxy_timeout = 1;
    }

    fn pypi(cfg: &mut Config, urls: Vec<String>) {
        // Plain URL entries, as `proxies = ["https://..."]` reads from the config file.
        cfg.pypi.proxies = serde_json::from_value(serde_json::json!(urls)).unwrap();
        cfg.pypi.proxy_timeout = 1;
    }

    fn terraform(cfg: &mut Config, urls: Vec<String>) {
        cfg.terraform.enabled = true;
        cfg.terraform.proxy = urls.into_iter().next();
        cfg.terraform.proxy_timeout = 1;
    }

    fn maven_key(url: &str) -> String {
        upstream_key("maven", url)
    }

    fn docker_key(url: &str) -> String {
        upstream_key("docker", url)
    }

    fn pypi_key(url: &str) -> String {
        upstream_key("pypi", url)
    }

    const MAVEN: Format = Format {
        configure: maven,
        key: Some(maven_key),
        several: true,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const DOCKER: Format = Format {
        configure: docker,
        key: Some(docker_key),
        several: true,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const CARGO: Format = Format {
        configure: cargo,
        key: Some(|_| "cargo".to_string()),
        several: false,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    const PYPI: Format = Format {
        configure: pypi,
        key: Some(pypi_key),
        several: true,
        open_beside_an_answer: StatusCode::SERVICE_UNAVAILABLE,
    };

    const TERRAFORM: Format = Format {
        configure: terraform,
        key: Some(|_| "terraform".to_string()),
        several: false,
        open_beside_an_answer: StatusCode::NOT_FOUND,
    };

    #[tokio::test]
    async fn maven_artifact() {
        run("/maven2/com/example/lib/1.0.0/lib-1.0.0.jar", &MAVEN).await;
    }

    #[tokio::test]
    async fn maven_metadata() {
        run("/maven2/com/example/lib/maven-metadata.xml", &MAVEN).await;
    }

    #[tokio::test]
    async fn maven_metadata_checksum() {
        run("/maven2/com/example/lib/maven-metadata.xml.sha1", &MAVEN).await;
    }

    #[tokio::test]
    async fn docker_manifest() {
        run("/v2/myorg/app/manifests/1.0", &DOCKER).await;
    }

    #[tokio::test]
    async fn docker_blob() {
        let blob = format!("sha256:{}", hex::encode(sha2::Sha256::digest(b"layer")));
        run(&format!("/v2/myorg/app/blobs/{blob}"), &DOCKER).await;
    }

    #[tokio::test]
    async fn cargo_sparse_index() {
        run("/cargo/index/se/rd/serde", &CARGO).await;
    }

    #[tokio::test]
    async fn cargo_crate_metadata() {
        run("/cargo/api/v1/crates/serde", &CARGO).await;
    }

    #[tokio::test]
    async fn cargo_crate_download() {
        run("/cargo/api/v1/crates/serde/1.0.0/download", &CARGO).await;
    }

    #[tokio::test]
    async fn pypi_simple_index() {
        run("/simple/flask/", &PYPI).await;
    }

    #[tokio::test]
    async fn pypi_file() {
        run("/simple/flask/flask-2.0.tar.gz", &PYPI).await;
    }

    #[tokio::test]
    async fn terraform_module_download() {
        run(
            "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download",
            &TERRAFORM,
        )
        .await;
    }
}

/// Every handler names its own registry to curation: per-registry thresholds, quarantine
/// and rules are looked up by that label, so a handler passing another registry's would
/// apply another registry's settings (#1098). In the code of `registry/<format>.rs`
/// (before its test module) the only `RegistryType::` variant is its own.
#[cfg(test)]
mod release_date_read {
    use crate::config::{Config, CurationMode};
    use crate::digest_quarantine::QuarantineMode;
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{create_test_context_with_config, reload_curation, reload_file};

    /// Apply `set` to every registry.
    fn each_section(c: &mut Config, set: fn(&mut Config, RegistryType)) {
        for &rt in RegistryType::all() {
            set(c, rt);
        }
    }

    /// A release-age rule of `rt`'s own, when it has a section.
    fn rule(c: &mut Config, rt: RegistryType) {
        if let Some(own) = c.curation.registry_override_mut(rt) {
            own.min_release_age = Some("1h".to_string());
        }
    }

    /// A quarantine of `rt`'s own, when it has a section.
    fn quarantine(c: &mut Config, rt: RegistryType) {
        if let Some(own) = c.curation.registry_override_mut(rt) {
            own.quarantine = Some(QuarantineMode::Enforce);
        }
    }

    /// The quarantine a reloaded release-age rule needs on a proxy, else the reload is refused.
    /// A reload does not install it, and without trusted dates it reads no date.
    fn observe(c: &mut Config) {
        c.curation.quarantine = Some(QuarantineMode::Observe);
    }

    /// Whether a download's release date is read, for every registry: by a release-age rule
    /// while curation is on, or, with trusted dates only, by the quarantine the registry is held
    /// to.
    #[tokio::test]
    async fn a_date_is_read_by_a_running_release_age_rule_or_a_trusting_quarantine() {
        type Setup = fn(&mut Config);
        // (row, trusted dates, the configuration NORA starts with) -> read for a registry with a
        // section of its own / for one without (Raw, Hugging Face)
        let rows: [(&str, bool, Setup, bool, bool); 9] = [
            ("nothing", true, |_| {}, false, false),
            (
                "global rule",
                false,
                |c| c.curation.min_release_age = Some("1h".into()),
                true,
                true,
            ),
            ("own rule", false, |c| each_section(c, rule), true, false),
            (
                "own rule, curation off",
                false,
                |c| {
                    c.curation.mode = CurationMode::Off;
                    each_section(c, rule);
                },
                false,
                false,
            ),
            (
                "trusted, global quarantine",
                true,
                |c| c.curation.quarantine = Some(QuarantineMode::Observe),
                true,
                false,
            ),
            (
                "trusted, own quarantine",
                true,
                |c| each_section(c, quarantine),
                true,
                false,
            ),
            (
                "trusted, own quarantine off",
                true,
                |c| {
                    c.curation.quarantine = Some(QuarantineMode::Enforce);
                    each_section(c, |c, rt| {
                        if let Some(own) = c.curation.registry_override_mut(rt) {
                            own.quarantine = Some(QuarantineMode::Off);
                        }
                    });
                },
                false,
                false,
            ),
            (
                "untrusted, global quarantine",
                false,
                |c| c.curation.quarantine = Some(QuarantineMode::Enforce),
                false,
                false,
            ),
            (
                "untrusted, own quarantine",
                false,
                |c| each_section(c, quarantine),
                false,
                false,
            ),
        ];
        for (row, trust, start) in rows.iter().map(|r| (r.0, r.1, r.2)) {
            let ctx = create_test_context_with_config(move |c| {
                c.server.trust_upstream_dates = trust;
                c.curation.mode = CurationMode::Enforce;
                start(c);
            });
            let (_, _, _, with_section, without_section) =
                *rows.iter().find(|r| r.0 == row).unwrap();
            for &rt in RegistryType::all() {
                let want = match ctx.state.config.curation.registry_override(rt) {
                    Some(_) => with_section,
                    None => without_section,
                };
                assert_eq!(
                    super::release_date_read(&ctx.state, rt),
                    want,
                    "{rt}: {row}"
                );
            }
        }
    }

    /// A release-age rule a reload brings in is read from then on: a global one by every
    /// registry, a registry's own by that registry alone. The server refuses a reload whose
    /// own rule cannot apply — rpm downloads are not checked by name or date, cpan's carry
    /// none — and the running engine stays.
    #[tokio::test]
    async fn a_release_age_rule_a_reload_brings_in_is_read() {
        let start = || {
            create_test_context_with_config(|c| {
                // Untrusted: the quarantine reads no date, the rules alone do.
                c.server.trust_upstream_dates = false;
                c.curation.mode = CurationMode::Enforce;
                observe(c);
            })
        };
        let ctx = start();
        reload_curation(&ctx, |c| c.curation.min_release_age = Some("1h".into()));
        for &rt in RegistryType::all() {
            assert!(
                super::release_date_read(&ctx.state, rt),
                "{rt}: global rule"
            );
        }
        let refused = [RegistryType::Rpm, RegistryType::Cpan];
        for &target in RegistryType::all() {
            let ctx = start();
            if ctx
                .state
                .config
                .curation
                .registry_override(target)
                .is_none()
            {
                continue;
            }
            let (_dir, file) = reload_file(&ctx, move |c| rule(c, target));
            let reloaded = {
                let _lock = crate::test_env::env_lock();
                let held = crate::HeldQuarantine::of(&ctx.state.config.curation);
                crate::reload_curation(&ctx.state.reloadable, &held, &[], Some(file))
            };
            assert_eq!(
                reloaded.is_err(),
                refused.contains(&target),
                "{target}: {reloaded:?}"
            );
            for &rt in RegistryType::all() {
                assert_eq!(
                    super::release_date_read(&ctx.state, rt),
                    rt == target && reloaded.is_ok(),
                    "{rt}: {target}'s own rule"
                );
            }
        }
    }

    /// Another registry's rule or quarantine reads no date of the registries that ask for one.
    #[tokio::test]
    async fn another_registry_s_policy_reads_no_date() {
        for target in [RegistryType::Nuget, RegistryType::PyPI] {
            let ctx = create_test_context_with_config(move |c| {
                c.server.trust_upstream_dates = true;
                c.curation.mode = CurationMode::Enforce;
                each_section(c, rule);
                each_section(c, quarantine);
                let own = c.curation.registry_override_mut(target).unwrap();
                own.min_release_age = None;
                own.quarantine = None;
            });
            assert!(!super::release_date_read(&ctx.state, target), "{target}");
        }
    }
}

#[cfg(test)]
mod curation_label_whitelist {
    use crate::registry_type::RegistryType;
    use std::collections::BTreeSet;

    const HANDLERS: &[(&str, RegistryType, &str)] = &[
        (
            "ansible.rs",
            RegistryType::Ansible,
            include_str!("ansible.rs"),
        ),
        (
            "cargo_registry.rs",
            RegistryType::Cargo,
            include_str!("cargo_registry.rs"),
        ),
        (
            "composer.rs",
            RegistryType::Composer,
            include_str!("composer.rs"),
        ),
        ("conan.rs", RegistryType::Conan, include_str!("conan.rs")),
        ("cpan.rs", RegistryType::Cpan, include_str!("cpan.rs")),
        ("deb.rs", RegistryType::Deb, include_str!("deb.rs")),
        ("docker.rs", RegistryType::Docker, include_str!("docker.rs")),
        ("gems.rs", RegistryType::Gems, include_str!("gems.rs")),
        ("github.rs", RegistryType::Github, include_str!("github.rs")),
        ("go.rs", RegistryType::Go, include_str!("go.rs")),
        ("apk.rs", RegistryType::Apk, include_str!("apk.rs")),
        (
            "hashicorp.rs",
            RegistryType::Hashicorp,
            include_str!("hashicorp.rs"),
        ),
        ("helm.rs", RegistryType::Helm, include_str!("helm.rs")),
        ("hf.rs", RegistryType::HuggingFace, include_str!("hf.rs")),
        ("maven.rs", RegistryType::Maven, include_str!("maven.rs")),
        ("npm.rs", RegistryType::Npm, include_str!("npm.rs")),
        ("nuget.rs", RegistryType::Nuget, include_str!("nuget.rs")),
        (
            "pub_dart.rs",
            RegistryType::PubDart,
            include_str!("pub_dart.rs"),
        ),
        ("pypi.rs", RegistryType::PyPI, include_str!("pypi.rs")),
        ("raw.rs", RegistryType::Raw, include_str!("raw.rs")),
        ("rpm.rs", RegistryType::Rpm, include_str!("rpm.rs")),
        (
            "terraform.rs",
            RegistryType::Terraform,
            include_str!("terraform.rs"),
        ),
    ];

    /// The file up to its first test module: a module-level `#[cfg(test)]` whose item,
    /// after any further attributes, is a `mod`. A `#[cfg(test)]` helper function between
    /// production items (go.rs has one) does not end the production code.
    fn code(src: &str) -> &str {
        let mut at = 0;
        while let Some(i) = src[at..].find("\n#[cfg(test)]") {
            let start = at + i + 1;
            let item = src[start..]
                .lines()
                .skip(1)
                .find(|l| !l.trim_start().starts_with("#["))
                .unwrap_or("");
            if item.starts_with("mod ") || item.starts_with("pub mod ") {
                return &src[..start];
            }
            at = start;
        }
        src
    }

    /// The variants named as `RegistryType::<Variant>` in `code`.
    fn variants(code: &str) -> BTreeSet<String> {
        code.split("RegistryType::")
            .skip(1)
            .map(|rest| {
                rest.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect()
            })
            .collect()
    }

    #[test]
    fn the_production_code_ends_at_the_first_test_module() {
        let src = "fn a() {}\n#[cfg(test)]\nfn helper() {}\nfn b() { RegistryType::Go }\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n    fn t() { RegistryType::Npm }\n}\n";
        let code = code(src);
        assert!(code.contains("fn b()"), "{code}");
        assert!(!code.contains("mod tests"), "{code}");
        assert_eq!(variants(code), BTreeSet::from(["Go".to_string()]));
    }

    #[test]
    fn every_handler_names_only_its_own_registry() {
        let owns: BTreeSet<String> = HANDLERS
            .iter()
            .map(|(_, rt, _)| format!("{rt:?}"))
            .collect();
        assert_eq!(
            owns.len(),
            RegistryType::all().len(),
            "every registry has its handler here"
        );
        for (file, own, src) in HANDLERS {
            let code = code(src);
            for alias in ["RegistryType as", "RegistryType::{", "RegistryType::*"] {
                assert!(!code.contains(alias), "{file}: `{alias}` hides the label");
            }
            assert_eq!(
                variants(code),
                BTreeSet::from([format!("{own:?}")]),
                "{file} names another registry to curation"
            );
        }
    }
}

/// The retry an upstream request gets is the caller's choice (#1230): asked once more after a
/// failure by default — every format but Terraform's stale-capable metadata paths still is — and
/// once only for a caller that falls back to a stored copy.
#[cfg(test)]
mod retry_choice {
    #![allow(clippy::unwrap_used)]

    use super::{proxy_fetch_text, proxy_fetch_text_with_retry, ProxyError, Retry};
    use crate::circuit_breaker::CircuitBreakerRegistry;
    use crate::registry_type::RegistryType;
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use std::time::Duration;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn failing() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        server
    }

    async fn asked(server: &MockServer, ending: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.url.path().ends_with(ending))
            .count()
    }

    #[tokio::test]
    async fn a_failed_request_is_asked_again_unless_the_caller_has_a_copy() {
        let cb = CircuitBreakerRegistry::new(crate::config::CircuitBreakerConfig::default());
        let client = reqwest::Client::new();
        for (retry, times) in [(None, 2), (Some(Retry::Once), 2), (Some(Retry::Never), 1)] {
            let server = failing().await;
            let url = format!("{}/thing", server.uri());
            let timeout = Duration::from_secs(5);
            let got = match retry {
                None => {
                    proxy_fetch_text(&client, &url, timeout, None, None, &cb, RegistryType::Maven)
                        .await
                }
                Some(retry) => {
                    proxy_fetch_text_with_retry(
                        &client,
                        &url,
                        (timeout, retry),
                        None,
                        None,
                        &cb,
                        RegistryType::Maven,
                    )
                    .await
                }
            };
            assert!(
                matches!(got, Err(ProxyError::Upstream(503))),
                "{retry:?}: {got:?}"
            );
            assert_eq!(asked(&server, "/thing").await, times, "{retry:?}");
        }
        assert_eq!(Retry::unless_fallback(true), Retry::Never);
        assert_eq!(Retry::unless_fallback(false), Retry::Once);
    }

    /// Another format's cold miss is still asked of its upstream twice before the 502.
    #[tokio::test]
    async fn another_format_still_asks_twice() {
        let server = failing().await;
        let url = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(url)];
            cfg.maven.proxy_timeout = 5;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/maven2/com/example/lib/1.0/lib-1.0.jar",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(asked(&server, "lib-1.0.jar").await, 2);
    }
}
