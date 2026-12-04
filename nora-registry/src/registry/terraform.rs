// Copyright (c) 2026 The Nora Authors
// SPDX-License-Identifier: MIT

//! Terraform provider/module registry proxy.
//!
//! Serves TWO distinct Terraform protocols against the same upstream.
//!
//! Provider Registry Protocol (origin-registry, service-discovery based):
//!   GET /terraform/.well-known/terraform.json     — service discovery
//!   GET /terraform/v1/providers/{ns}/{type}/versions — list provider versions
//!   GET /terraform/v1/providers/{ns}/{type}/{ver}/download/{os}/{arch} — download metadata
//!   GET /terraform/v1/providers/download/{ns}/{type}/{ver}/{filename}  — binary download
//!   GET /terraform/v1/modules/{ns}/{name}/{provider}/versions — list module versions
//!   GET /terraform/v1/modules/{ns}/{name}/{provider}/{ver}/download — module download
//!
//! Provider Network Mirror Protocol (#801 — what `network_mirror` speaks; no service
//! discovery, coordinates carry the origin {hostname}, providers only):
//!   GET /terraform/{hostname}/{ns}/{type}/index.json   — list available versions
//!   GET /terraform/{hostname}/{ns}/{type}/{version}.json — list installation packages
//!
//! Client config (network mirror; note: Terraform requires an `https:` URL):
//!   In ~/.terraformrc:
//!     provider_installation {
//!       network_mirror {
//!         url     = "https://nora.example.com/terraform/"
//!         include = ["registry.terraform.io/*/*"]  # one upstream: other hosts go direct
//!       }
//!       direct { exclude = ["registry.terraform.io/*/*"] }
//!     }
//!   With auth on: TF_TOKEN_nora_example_com=<token> (metadata only; package files are
//!   served by signed URL, see DOWNLOAD_PREFIX).

use crate::activity_log::{ActionType, ActivityEntry};
use crate::audit::AuditEntry;
use crate::config::UpstreamAuth;
use crate::registry::{
    circuit_open_response, content_url_client, nora_base_url, proxy_fetch_artifact_with,
    proxy_fetch_text, proxy_fetch_text_with_retry, same_origin, spawn_cache_body, ProxyError,
    Retry, UpstreamMiss,
};
use crate::registry_type::RegistryType;
use crate::secrets::expose_opt;
use crate::AppState;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::time::{Duration, Instant};

/// Storage prefix and file suffix for repo index scanning.
pub const INDEX_PATTERN: (&str, &str) = ("terraform/", ".zip");

// ── Signed package download URLs (Maestra) ────────────────────────────
//
// Terraform sends no credentials when it downloads a provider package: neither the
// network mirror's archive `url` nor the registry protocol's `download_url` /
// `shasums_url` get the host's token, so a NORA with auth answers them 401 (measured
// with Terraform 1.13 and latest). Metadata served to an authenticated client
// therefore names these files by short-lived HMAC-signed URLs, and the auth layer
// admits a GET on DOWNLOAD_PREFIX that carries a valid signature. The key is random
// per process: a restart only invalidates URLs handed out in the last 15 minutes.

/// The path prefix of provider package files (archives, SHA256SUMS, .sig).
pub(crate) const DOWNLOAD_PREFIX: &str = "/terraform/v1/providers/download/";
/// How long a signed download URL stays valid. Terraform fetches the file seconds after it
/// reads the metadata, and expiry is checked when the download starts (audit B25).
const SIGNED_URL_TTL_SECS: u64 = 900;

static SIGNING_KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(rand::random);

/// HMAC-SHA256 under `key` over `path`, a newline and `exp` (audit B21).
fn mac_with(key: &[u8], path: &str, exp: u64) -> hmac::Hmac<sha2::Sha256> {
    use hmac::{KeyInit, Mac};
    let mut mac =
        hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(path.as_bytes());
    mac.update(b"\n");
    mac.update(exp.to_string().as_bytes());
    mac
}

/// Hex HMAC-SHA256 over `path` and `exp` with the process key.
fn download_signature(path: &str, exp: u64) -> String {
    use hmac::Mac;
    hex::encode(mac_with(&*SIGNING_KEY, path, exp).finalize().into_bytes())
}

/// `url` with a signature query when it names a provider package file, else unchanged.
fn sign_download_url(url: &str) -> String {
    let Some(start) = url.find(DOWNLOAD_PREFIX) else {
        return url.to_string();
    };
    let exp = crate::cache_ttl::now_unix() + SIGNED_URL_TTL_SECS;
    let sig = download_signature(&url[start..], exp);
    format!("{url}?nora_exp={exp}&nora_sig={sig}")
}

/// Whether a request for `path` with `query` carries a valid, unexpired download signature.
pub(crate) fn download_signature_valid(path: &str, query: Option<&str>) -> bool {
    use hmac::Mac;
    if !path.starts_with(DOWNLOAD_PREFIX) {
        return false;
    }
    let (mut exp, mut sig) = (None, None);
    for pair in query.unwrap_or_default().split('&') {
        match pair.split_once('=') {
            Some(("nora_exp", v)) => exp = v.parse::<u64>().ok(),
            Some(("nora_sig", v)) => sig = Some(v),
            _ => {}
        }
    }
    let (Some(exp), Some(Ok(sig))) = (exp, sig.map(hex::decode)) else {
        return false;
    };
    exp >= crate::cache_ttl::now_unix()
        && mac_with(&*SIGNING_KEY, path, exp)
            .verify_slice(&sig)
            .is_ok()
}

pub fn routes() -> Router<AppState> {
    Router::new()
        // Service discovery
        .route(
            "/terraform/.well-known/terraform.json",
            get(service_discovery),
        )
        // Provider versions
        .route(
            "/terraform/v1/providers/{ns}/{ptype}/versions",
            get(provider_versions),
        )
        // Provider download metadata (returns JSON with download_url)
        .route(
            "/terraform/v1/providers/{ns}/{ptype}/{ver}/download/{os}/{arch}",
            get(provider_download_meta),
        )
        // Provider binary download (cached, immutable)
        .route(
            "/terraform/v1/providers/download/{*path}",
            get(provider_download_binary),
        )
        // Module versions
        .route(
            "/terraform/v1/modules/{ns}/{name}/{provider}/versions",
            get(module_versions),
        )
        // Module download (returns X-Terraform-Get header)
        .route(
            "/terraform/v1/modules/{ns}/{name}/{provider}/{ver}/download",
            get(module_download),
        )
        // Module source download (cached, proxied)
        .route(
            "/terraform/v1/modules/download/{ns}/{name}/{provider}/{ver}/source",
            get(module_source_download),
        )
        // ── Provider Network Mirror Protocol (#801) ──
        // Distinct from the Registry Protocol above. A Terraform client configured
        // with `provider_installation { network_mirror { url = ".../terraform/" } }`
        // does NOT use service discovery; it requests these two endpoints directly.
        // The `index.json` static segment takes matchit priority over the dynamic
        // `{version_file}` sibling, and `{hostname}` (param) coexists with the static
        // `v1`/`.well-known` seg-2 branches (static wins) — verified on axum 0.8/matchit 0.8.
        .route(
            "/terraform/{hostname}/{ns}/{ptype}/index.json",
            get(mirror_provider_index),
        )
        .route(
            "/terraform/{hostname}/{ns}/{ptype}/{version_file}",
            get(mirror_provider_version),
        )
}

// ── One decision for every request ─────────────────────────────────────

/// The name curation and namespace isolation decide on for a provider: `ns/type`.
fn provider_identity(ns: &str, ptype: &str) -> String {
    format!("{}/{}", ns, ptype)
}

/// The name curation and namespace isolation decide on for a module: `ns/name/system`.
fn module_identity(ns: &str, name: &str, system: &str) -> String {
    format!("{}/{}/{}", ns, name, system)
}

/// What curation and namespace isolation decide for a request, taken by every handler before it
/// serves or fetches anything: `Ok(true)` for an internal name (#68/#733), which is answered from
/// its local copy only and never fetched; `Ok(false)` for a name to serve from a fresh local copy
/// or fetch; `Err` with curation's refusal. A version list (`version` none) is not refused.
fn tf_decide(
    state: &AppState,
    headers: &HeaderMap,
    identity: &str,
    version: Option<&str>,
    publish_date: Option<i64>,
) -> Result<bool, Box<Response>> {
    let engine = &state.curation().curation_engine;
    if crate::curation::is_internal_namespace(
        engine,
        crate::curation::RegistryType::Terraform,
        identity,
    ) {
        return Ok(true);
    }
    match version.and_then(|version| {
        crate::curation::check_download(
            engine,
            state.bypass_token().as_deref(),
            headers,
            crate::curation::RegistryType::Terraform,
            identity,
            crate::curation::RequestVersion::Known(version.to_string()),
            publish_date,
        )
    }) {
        Some(refusal) => Err(Box::new(refusal)),
        None => Ok(false),
    }
}

/// The answer to an internal name with no local copy: an isolation refusal, counted.
fn tf_isolation_refusal(state: &AppState, identity: &str) -> Response {
    crate::curation::check_namespace_isolation(
        &state.curation().curation_engine,
        crate::curation::RegistryType::Terraform,
        identity,
    )
    .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response())
}

// ── Service discovery ──────────────────────────────────────────────────
/// What an internal-namespace request gets once no fresh copy answered it (#68, #733):
/// never the upstream. The stored JSON (`cached`, the metadata endpoints), else a
/// refusal; a copy the store could not read is unavailable, not absent.
fn internal_answer(
    state: &AppState,
    cached: Option<&[u8]>,
    read_failure: Option<&crate::storage::StorageError>,
    key: &str,
    identity: &str,
) -> Response {
    if let Some(data) = cached {
        state.metrics.record_download("terraform");
        state.metrics.record_cache_hit("terraform");
        return with_json(data.to_vec());
    }
    if let Some(e) = read_failure {
        return crate::registry::local_copy_unreadable("terraform", key, e);
    }
    tf_isolation_refusal(state, identity)
}

async fn service_discovery(State(state): State<AppState>) -> Response {
    let base = nora_base_url(&state);
    let json = serde_json::json!({
        "providers.v1": format!("{}/terraform/v1/providers/", base),
        "modules.v1": format!("{}/terraform/v1/modules/", base)
    });
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
        ],
        serde_json::to_vec(&json).unwrap_or_default(),
    )
        .into_response()
}

// ── Provider versions (mutable, TTL cached) ────────────────────────────

async fn provider_versions(
    State(state): State<AppState>,
    Path((ns, ptype)): Path<(String, String)>,
) -> Response {
    if !is_valid_name(&ns) || !is_valid_name(&ptype) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let budget = Budget::start(&state);
    let provider = provider_identity(&ns, &ptype);
    let internal = match tf_decide(&state, &HeaderMap::new(), &provider, None, None) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    let storage_key = format!("terraform/providers/{}/{}/versions.json", ns, ptype);

    // Read cache eagerly — preserve for serve-stale fallback (#532)
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);

    // TTL cache — serve fresh if within TTL
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.terraform.metadata_ttl) {
                state.metrics.record_download("terraform");
                state.metrics.record_cache_hit("terraform");
                return with_json(serve_versions(&state, &ns, &ptype, internal, data).await);
            }
        }
    }

    // #68 namespace isolation: an internal-namespace provider's version list must
    // never be fetched upstream (dependency confusion). Serve any local copy (fresh
    // path returned above), else block — never proxy.
    if internal {
        return internal_answer(
            &state,
            cached_data.as_deref(),
            read_failure.as_ref(),
            &storage_key,
            &provider,
        );
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    let Some(proxy_url) = upstream_url(&state) else {
        return match cached_data {
            Some(data) => with_json(data.to_vec()),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    };
    let url = format!(
        "{}/v1/providers/{}/{}/versions",
        proxy_url.trim_end_matches('/'),
        ns,
        ptype
    );

    let fallback = usable(cached_data.clone());
    match fetch_metadata(&state, &url, fallback.is_some(), budget).await {
        Ok(text) => {
            state.metrics.record_download("terraform");
            state.metrics.record_cache_miss("terraform");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/{}", ns, ptype),
                crate::registry_type::RegistryType::Terraform,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "terraform", ""));

            let served = serve_versions(&state, &ns, &ptype, internal, text.as_bytes()).await;
            state.spawn_cache("terraform", storage_key, Bytes::from(text));
            with_json(served)
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::debug!(provider = format!("{}/{}", ns, ptype), error = ?e, "Terraform upstream error");
            serve_stale_or_fail(&state, fallback, "provider_versions", &e)
        }
    }
}

// ── Provider download metadata ─────────────────────────────────────────

async fn provider_download_meta(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((ns, ptype, ver, os, arch)): Path<(String, String, String, String, String)>,
) -> Response {
    if !is_valid_name(&ns)
        || !is_valid_name(&ptype)
        || !is_valid_version(&ver)
        || !is_valid_name(&os)
        || !is_valid_name(&arch)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    let base_url = nora_base_url(&state);
    let artifact = format!("{}/{} v{} {}/{}", ns, ptype, ver, os, arch);
    let budget = Budget::start(&state);
    let storage_key = format!(
        "terraform/providers/{}/{}/{}/{}_{}.json",
        ns, ptype, ver, os, arch
    );

    // Extract publish date from cached metadata. The download-metadata endpoint is
    // not the artifact serve path (no quarantine here), so the /v2 lookup is not
    // gated on cache state (no cached copy named).
    let publish_date = extract_terraform_publish_date(&state, &ns, &ptype, &ver, None).await;

    // Curation check. #733 serve-local: an internal-namespace provider is operator-owned — skip
    // curation and serve any local copy below; block the upstream branch separately.
    let provider = provider_identity(&ns, &ptype);
    let internal = match tf_decide(&state, &headers, &provider, Some(&ver), publish_date) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    // Read cache eagerly — preserve for serve-stale fallback (#532).
    // Strip internal fields now so stale response is client-safe.
    let (cached_raw, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    let cached_data = cached_raw.map(|d| Bytes::from(strip_nora_internal_fields(&d)));

    // TTL cache — serve fresh if within TTL
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.terraform.metadata_ttl) {
                state.metrics.record_download("terraform");
                state.metrics.record_cache_hit("terraform");
                return with_json(data.to_vec());
            }
        }
    }

    // #733: an internal-namespace provider — serve any (stale) local copy, else block; never proxy.
    if internal {
        return internal_answer(
            &state,
            cached_data.as_deref(),
            read_failure.as_ref(),
            &storage_key,
            &provider,
        );
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    let Some(proxy_url) = upstream_url(&state) else {
        return match cached_data {
            Some(data) => with_json(data.to_vec()),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    };
    let url = format!(
        "{}/v1/providers/{}/{}/{}/download/{}/{}",
        proxy_url.trim_end_matches('/'),
        ns,
        ptype,
        ver,
        os,
        arch
    );

    let fallback = usable(cached_data.clone());
    match fetch_metadata(&state, &url, fallback.is_some(), budget).await {
        Ok(text) => {
            // Rewrite download_url to point through NORA
            let rewritten = rewrite_download_url(&text, &base_url, &ns, &ptype, &ver);

            state.metrics.record_download("terraform");
            state.metrics.record_cache_miss("terraform");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                artifact,
                crate::registry_type::RegistryType::Terraform,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "terraform", ""));

            if let Err(response) = cache_platform_meta(&state, &ns, &storage_key, &rewritten).await
            {
                return response;
            }
            with_json(strip_nora_internal_fields(rewritten.as_bytes()))
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::debug!(error = ?e, "Terraform download metadata error");
            serve_stale_or_fail(&state, fallback, "provider_download_meta", &e)
        }
    }
}

// ── Provider binary download (immutable) ───────────────────────────────

async fn provider_download_binary(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(path): Path<String>,
) -> Response {
    if !is_safe_path(&path) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    // Path format: {ns}/{type}/{ver}/{filename}, as `rewrite_download_url` writes it.
    let parts: Vec<&str> = path.splitn(4, '/').collect();
    if parts.len() < 4 {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (ns, ptype, ver, filename) = (parts[0], parts[1], parts[2], parts[3]);
    // Every part is checked before curation reads it and before it goes into a storage key or the
    // upstream's URL: what curation decides on is then the name the upstream is asked for. A part
    // the URL parser would rewrite (a tab or a newline it drops, a `?` or `#` it splits on) could
    // otherwise pass curation and namespace isolation under one name and reach the upstream under
    // another.
    if !is_valid_name(ns)
        || !is_valid_name(ptype)
        || !is_valid_version(ver)
        || !is_valid_file_name(filename)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let provider = provider_identity(ns, ptype);

    let storage_key = format!("terraform/download/{}", path);

    // Release date for the quarantine first-seen clock (#748/#750): the cached provider
    // metadata's date (gated internally on trust_upstream_dates; None → NORA's clock).
    // #754: a cache hit asks /v2 only when a release age reads the date (A067).
    let already_cached = state.storage.stat(&storage_key).await.is_some();
    let publish_date = extract_terraform_publish_date(
        &state,
        ns,
        ptype,
        ver,
        already_cached.then_some(storage_key.as_str()),
    )
    .await;

    // A provider's files pass the curation its download metadata passes: a client can ask for
    // them directly. An internal provider is operator-owned — served from the cache below and
    // never fetched upstream.
    let internal = match tf_decide(&state, &headers, &provider, Some(ver), publish_date) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    // Immutable: if cached, serve directly, pin-checked and with bounded memory: a copy above
    // `stream_threshold_mb` is streamed with its pin checked as it goes (review R71).
    let (cached, read_failure) = crate::registry::cached_read(
        crate::registry::read_bounded(&state, "terraform", &storage_key).await,
    );
    if let Some((data, _)) = cached {
        state.metrics.record_download("terraform");
        state.metrics.record_cache_hit("terraform");
        state.activity.push(ActivityEntry::new(
            ActionType::CacheHit,
            path.clone(),
            crate::registry_type::RegistryType::Terraform,
            "CACHE",
        ));
        let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
            state.config.curation.terraform.quarantine.as_ref().or(state
                .config
                .curation
                .quarantine
                .as_ref()),
            state
                .config
                .curation
                .terraform
                .quarantine_ttl
                .as_deref()
                .or(state.config.curation.quarantine_ttl.as_deref()),
        );
        // A digest with no record counts from when its copy was cached (R4-C05).
        if let Some(resp) = crate::digest_quarantine::cache_gate_digest(
            &state.digest_store,
            &state.storage,
            &storage_key,
            "terraform",
            &data.digest(),
            &q_mode,
            q_secs,
            publish_date,
        )
        .await
        {
            return resp;
        }

        // Resume support: 206 for a `Range` request, 416 when the client asks past the
        // end — a provider zip is large and worth resuming. It sits after the gates
        // above because the quarantine digest check needs the whole object. A partial
        // body cannot be rehashed, so the serve relies on the SHA256SUMS terraform
        // verifies itself (docker did the same in #657). An absent/malformed range
        // falls through to the full 200.
        if let Some(response) = range_binary(&state, &storage_key, &headers, &data).await {
            return response;
        }
        return data.serve(&state, "terraform", &storage_key, internal, with_binary);
    }

    // #733: an internal provider's file that is not cached is refused, whatever URL metadata
    // cached before the namespace became internal names.
    if internal {
        return internal_answer(&state, None, read_failure.as_ref(), &storage_key, &provider);
    }

    // No upstream when the operator switched it off: a provider file not stored is not fetched
    // from anywhere, the release host its metadata names included.
    let Some(base) = upstream_url(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    // Where the upstream's download metadata says the file is: from the stored metadata, or,
    // when it is not stored yet, from the upstream (#1150).
    let url = match resolve_upstream_download_url(&state, ns, ptype, ver, filename).await {
        Ok(url) => url,
        Err(ProxyError::NotFound) => return StatusCode::NOT_FOUND.into_response(),
        Err(ProxyError::CircuitOpen(reg)) => return circuit_open_response(&reg),
        Err(e) => {
            tracing::debug!(error = ?e, "Terraform download metadata error");
            return StatusCode::BAD_GATEWAY.into_response();
        }
    };
    let client = match content_url_client(
        &state,
        "terraform",
        &url,
        state.config.terraform.allow_private_hosts,
        state.config.terraform.proxy_timeout_dl,
    ) {
        Ok(client) => client,
        Err(status) => return status.into_response(),
    };

    // Spooled above `stream_threshold_mb`, one upstream fetch per key and URL (A099): a
    // request that resolved another URL for the file does not join this one's body.
    match proxy_fetch_artifact_with(
        &state,
        &client,
        &format!("{storage_key}#{url}"),
        "terraform",
        &url,
        state.config.terraform.proxy_timeout_dl,
        own_origin_auth(&state, &url, &base),
        RegistryType::Terraform,
    )
    .await
    {
        Ok((data, duty)) => {
            let fetched = duty.settle();
            state.metrics.record_download("terraform");
            state.metrics.record_cache_miss("terraform");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                path,
                crate::registry_type::RegistryType::Terraform,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "terraform", ""));

            // Immutable cache, by the request whose fetch ran.
            if fetched {
                spawn_cache_body(&state, "terraform", storage_key.clone(), data.clone());
            }
            let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                state.config.curation.terraform.quarantine.as_ref().or(state
                    .config
                    .curation
                    .quarantine
                    .as_ref()),
                state
                    .config
                    .curation
                    .terraform
                    .quarantine_ttl
                    .as_deref()
                    .or(state.config.curation.quarantine_ttl.as_deref()),
            );
            if !matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
                if let Some(resp) = crate::digest_quarantine::proxy_gate_digest(
                    &state.digest_store,
                    "terraform",
                    &data.digest(),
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
            data.serve("terraform", &storage_key, with_binary).await
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        // NORA refused the body itself (cap, spool busy, local disk): never upstream's fault.
        Err(ProxyError::Spool(e)) => e.response("terraform"),
        Err(e) => {
            tracing::debug!(error = ?e, "Terraform binary download error");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

// ── Module versions ────────────────────────────────────────────────────

async fn module_versions(
    State(state): State<AppState>,
    Path((ns, name, provider)): Path<(String, String, String)>,
) -> Response {
    if !is_valid_name(&ns) || !is_valid_name(&name) || !is_valid_name(&provider) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let budget = Budget::start(&state);
    let module = module_identity(&ns, &name, &provider);
    let internal = match tf_decide(&state, &HeaderMap::new(), &module, None, None) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    let storage_key = format!(
        "terraform/modules/{}/{}/{}/versions.json",
        ns, name, provider
    );

    // Read cache eagerly — preserve for serve-stale fallback (#532)
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);

    // TTL cache — serve fresh if within TTL
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.terraform.metadata_ttl) {
                state.metrics.record_download("terraform");
                state.metrics.record_cache_hit("terraform");
                let module = (ns.as_str(), name.as_str(), provider.as_str());
                return with_json(
                    serve_module_versions(&state, module, internal, data.to_vec()).await,
                );
            }
        }
    }

    // #68 namespace isolation: an internal-namespace module's version list must never
    // be fetched upstream (dependency confusion). Serve any local copy (fresh path
    // returned above), else block — never proxy.
    if internal {
        return internal_answer(
            &state,
            cached_data.as_deref(),
            read_failure.as_ref(),
            &storage_key,
            &module,
        );
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    let Some(proxy_url) = upstream_url(&state) else {
        return match cached_data {
            Some(data) => with_json(data.to_vec()),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    };
    let url = format!(
        "{}/v1/modules/{}/{}/{}/versions",
        proxy_url.trim_end_matches('/'),
        ns,
        name,
        provider
    );

    let fallback = usable(cached_data.clone());
    match fetch_metadata(&state, &url, fallback.is_some(), budget).await {
        Ok(text) => {
            state.metrics.record_download("terraform");
            state.metrics.record_cache_miss("terraform");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/{}/{}", ns, name, provider),
                crate::registry_type::RegistryType::Terraform,
                "PROXY",
            ));
            state
                .audit
                .log(AuditEntry::new("proxy_fetch", "proxy", "", "terraform", ""));

            state.spawn_cache("terraform", storage_key, Bytes::from(text.clone()));
            let module = (ns.as_str(), name.as_str(), provider.as_str());
            with_json(serve_module_versions(&state, module, internal, text.into_bytes()).await)
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::debug!(error = ?e, "Terraform module versions error");
            serve_stale_or_fail(&state, fallback, "module_versions", &e)
        }
    }
}

// ── Module download ────────────────────────────────────────────────────

async fn module_download(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((ns, name, provider, ver)): Path<(String, String, String, String)>,
) -> Response {
    if !is_valid_name(&ns)
        || !is_valid_name(&name)
        || !is_valid_name(&provider)
        || !is_valid_version(&ver)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // The download names the module itself: curation decides on it, and an internal-namespace
    // module (#68/#733) is answered from a cached source URL only, never asked upstream.
    let module = module_identity(&ns, &name, &provider);
    let source_url_key = format!(
        "terraform/modules/{}/{}/{}/{}/_source_url",
        ns, name, provider, ver
    );
    let publish_date =
        module_publish_date(&state, &ns, &name, &provider, &ver, Some(&source_url_key)).await;
    let internal = match tf_decide(&state, &headers, &module, Some(&ver), publish_date) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    let base_url = nora_base_url(&state);

    // If we have a cached source URL, return the rewritten header immediately
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get(&source_url_key).await);
    // Only an archive source is stored. One an older release stored for a git source (the
    // repository address, prefix stripped) names no archive: the upstream is asked again (#1209).
    if let Some(data) = cached {
        let stored = String::from_utf8_lossy(&data);
        let rewritten = rewrite_module_source_url(&stored, &base_url, &ns, &name, &provider, &ver);
        if rewritten != stored {
            state.metrics.record_download("terraform");
            state.metrics.record_cache_hit("terraform");
            return (
                StatusCode::NO_CONTENT,
                [("x-terraform-get", rewritten.as_str())],
            )
                .into_response();
        }
    }

    if internal {
        return internal_answer(
            &state,
            None,
            read_failure.as_ref(),
            &source_url_key,
            &module,
        );
    }

    // No upstream when the operator switched it off.
    let Some(proxy_url) = upstream_url(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let fetched = upstream_module_source(&state, &proxy_url, &ns, &name, &provider, &ver).await;

    match fetched {
        Ok(Some(original_url)) => {
            state.metrics.record_download("terraform");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/{}/{} v{}", ns, name, provider, ver),
                crate::registry_type::RegistryType::Terraform,
                "PROXY",
            ));

            // An archive source goes through NORA (air-gap safe); anything else is the
            // client's to fetch, and nothing is stored for it (#1209).
            let rewritten =
                rewrite_module_source_url(&original_url, &base_url, &ns, &name, &provider, &ver);
            if rewritten != original_url {
                state.spawn_cache("terraform", source_url_key, Bytes::from(original_url));
            }

            (
                StatusCode::NO_CONTENT,
                [("x-terraform-get", rewritten.as_str())],
            )
                .into_response()
        }
        // A 2xx without the source header breaks the protocol: a failed upstream.
        Ok(None) => UpstreamMiss::of(&ProxyError::Upstream(502))
            .response("terraform", &format!("{ns}/{name}/{provider}/{ver}")),
        // A 4xx says the module is not there; a 5xx, network error or timeout is a failed
        // upstream; an open breaker is the 503 it is everywhere.
        Err(e) => {
            tracing::debug!(error = ?e, "Terraform module download error");
            UpstreamMiss::of(&e).response("terraform", &format!("{ns}/{name}/{provider}/{ver}"))
        }
    }
}

/// Where the upstream's module download points (`X-Terraform-Get`), or `None` when it answers
/// without one. Asked through the `terraform` breaker like every other path (#1202): an open
/// breaker is 503, a failure counts toward opening it.
async fn upstream_module_source(
    state: &AppState,
    proxy_url: &str,
    ns: &str,
    name: &str,
    provider: &str,
    ver: &str,
) -> Result<Option<String>, ProxyError> {
    let url = format!(
        "{}/v1/modules/{}/{}/{}/{}/download",
        proxy_url.trim_end_matches('/'),
        ns,
        name,
        provider,
        ver
    );

    // Module download returns 204 with X-Terraform-Get header pointing to source.
    super::proxy_fetch_core(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.terraform.proxy_timeout),
        false,
        expose_opt(&state.config.terraform.proxy_auth).map(UpstreamAuth::Basic),
        None,
        |response| async move {
            Ok(response
                .headers()
                .get("x-terraform-get")
                .map(|v| v.to_str().unwrap_or("").to_string()))
        },
        &state.circuit_breaker,
        RegistryType::Terraform,
    )
    .await
}

// ── Module source download (cached, proxied) ─────────────────────────

async fn module_source_download(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path((ns, name, provider, ver)): Path<(String, String, String, String)>,
) -> Response {
    if !is_valid_name(&ns)
        || !is_valid_name(&name)
        || !is_valid_name(&provider)
        || !is_valid_version(&ver)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // The archive is the module: curation decides on it, and an internal-namespace module is
    // served from the cache only, never fetched from its source URL.
    let module = module_identity(&ns, &name, &provider);
    let storage_key = format!(
        "terraform/modules/{}/{}/{}/{}/source.tar.gz",
        ns, name, provider, ver
    );
    // A cached archive passed the dated download gate when it was fetched: it is served
    // without asking the registry again.
    let publish_date = if state.storage.stat(&storage_key).await.is_some() {
        None
    } else {
        module_publish_date(&state, &ns, &name, &provider, &ver, None).await
    };
    let internal = match tf_decide(&state, &headers, &module, Some(&ver), publish_date) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    // Immutable: if cached, serve directly, pin-checked and with bounded memory: a copy above
    // `stream_threshold_mb` is streamed with its pin checked as it goes (review R71).
    let (cached, read_failure) = crate::registry::cached_read(
        crate::registry::read_bounded(&state, "terraform", &storage_key).await,
    );
    if let Some((data, _)) = cached {
        state.metrics.record_download("terraform");
        state.metrics.record_cache_hit("terraform");
        let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
            state.config.curation.terraform.quarantine.as_ref().or(state
                .config
                .curation
                .quarantine
                .as_ref()),
            state
                .config
                .curation
                .terraform
                .quarantine_ttl
                .as_deref()
                .or(state.config.curation.quarantine_ttl.as_deref()),
        );
        // A digest with no record counts from when its copy was cached (R4-C05).
        if let Some(resp) = crate::digest_quarantine::cache_gate_digest(
            &state.digest_store,
            &state.storage,
            &storage_key,
            "terraform",
            &data.digest(),
            &q_mode,
            q_secs,
            None,
        )
        .await
        {
            return resp;
        }

        // Resume support for the module archive — same rationale as the provider
        // binary above.
        if let Some(response) = range_binary(&state, &storage_key, &headers, &data).await {
            return response;
        }
        return data.serve(&state, "terraform", &storage_key, internal, with_binary);
    }

    if internal {
        return internal_answer(&state, None, read_failure.as_ref(), &storage_key, &module);
    }
    // With the upstream switched off, a source URL stored while it was on is not followed: the
    // archive is served from storage or not at all.
    let Some(base) = upstream_url(&state) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    // Resolve original upstream URL from cached metadata
    let source_url_key = format!(
        "terraform/modules/{}/{}/{}/{}/_source_url",
        ns, name, provider, ver
    );
    // No stored address is a 404; a store that cannot be read is a retryable 503.
    let upstream_url = match crate::registry::cache_read(
        state.storage.get(&source_url_key).await,
        "terraform",
        &source_url_key,
        false,
    ) {
        // The stored address may carry a `//subdir`: that is the client's, not part of the URL.
        Ok(Some(data)) => split_subdir(&String::from_utf8_lossy(&data)).0,
        // Not stored: the download's background write had not landed, another replica answered
        // the download, or it is gone. The upstream's download endpoint is asked again, as the
        // download asks it (#1150); only an archive source is followed and stored.
        Ok(None) => {
            let module = format!("{ns}/{name}/{provider}/{ver}");
            match upstream_module_source(&state, &base, &ns, &name, &provider, &ver).await {
                Ok(Some(original))
                    if rewrite_module_source_url(
                        &original,
                        &nora_base_url(&state),
                        &ns,
                        &name,
                        &provider,
                        &ver,
                    ) != original =>
                {
                    state.spawn_cache("terraform", source_url_key, Bytes::from(original.clone()));
                    split_subdir(&original).0
                }
                // A source that is not an archive (a VCS or non-HTTP one) is the client's to
                // fetch: there is nothing here to serve.
                Ok(Some(_)) => return StatusCode::NOT_FOUND.into_response(),
                // A 2xx without the source header breaks the protocol: a failed upstream, as
                // the module download answers it.
                Ok(None) => {
                    return UpstreamMiss::of(&ProxyError::Upstream(502))
                        .response("terraform", &module)
                }
                Err(e) => return UpstreamMiss::of(&e).response("terraform", &module),
            }
        }
        Err(response) => return response,
    };

    // Only proxy HTTP/HTTPS URLs (git:: or other schemes can't be proxied)
    if !upstream_url.starts_with("http://") && !upstream_url.starts_with("https://") {
        tracing::debug!(url = %upstream_url, "Module source URL is not HTTP — cannot proxy");
        return StatusCode::NOT_FOUND.into_response();
    }
    let client = match content_url_client(
        &state,
        "terraform",
        &upstream_url,
        state.config.terraform.allow_private_hosts,
        state.config.terraform.proxy_timeout_dl,
    ) {
        Ok(client) => client,
        Err(status) => return status.into_response(),
    };

    // Spooled above `stream_threshold_mb`, one upstream fetch per key and URL (A099), as
    // for a provider file.
    let fetched = proxy_fetch_artifact_with(
        &state,
        &client,
        &format!("{storage_key}#{upstream_url}"),
        "terraform",
        &upstream_url,
        state.config.terraform.proxy_timeout_dl,
        own_origin_auth(&state, &upstream_url, &base),
        RegistryType::Terraform,
    )
    .await;
    // The magic bytes: a tar's sit at 257..262.
    let head = match &fetched {
        Ok((data, _)) => Some(data.head(262).await),
        Err(_) => None,
    };
    match fetched {
        // A web page (a repository's) is no module: not served, not cached as one (#1209).
        // Settled first, unreadable or refused: the next request starts a fill of its own
        // instead of being handed this body.
        Ok((_, duty)) if !matches!(&head, Some(Ok(head)) if looks_like_archive(head)) => {
            duty.settle();
            if let Some(Err(e)) = &head {
                tracing::warn!(key = %storage_key, error = %e, "terraform: spooled module unreadable");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            tracing::warn!(
                module = %format!("{ns}/{name}/{provider}"),
                version = %ver,
                url = %upstream_url,
                "module source is not an archive, not served or cached"
            );
            StatusCode::BAD_GATEWAY.into_response()
        }
        Ok((data, duty)) => {
            let fetched = duty.settle();
            state.metrics.record_download("terraform");
            state.metrics.record_cache_miss("terraform");
            state.activity.push(ActivityEntry::new(
                ActionType::ProxyFetch,
                format!("{}/{}/{} v{}", ns, name, provider, ver),
                crate::registry_type::RegistryType::Terraform,
                "PROXY",
            ));

            // Immutable cache, by the request whose fetch ran.
            if fetched {
                spawn_cache_body(&state, "terraform", storage_key.clone(), data.clone());
            }
            let (q_mode, q_secs) = crate::digest_quarantine::resolve_global(
                state.config.curation.terraform.quarantine.as_ref().or(state
                    .config
                    .curation
                    .quarantine
                    .as_ref()),
                state
                    .config
                    .curation
                    .terraform
                    .quarantine_ttl
                    .as_deref()
                    .or(state.config.curation.quarantine_ttl.as_deref()),
            );
            if !matches!(q_mode, crate::digest_quarantine::QuarantineMode::Off) {
                if let Some(resp) = crate::digest_quarantine::proxy_gate_digest(
                    &state.digest_store,
                    "terraform",
                    &data.digest(),
                    &q_mode,
                    q_secs,
                    &upstream_url,
                    None,
                )
                .await
                {
                    return resp;
                }
            }
            data.serve("terraform", &storage_key, with_binary).await
        }
        Err(ProxyError::NotFound) => StatusCode::NOT_FOUND.into_response(),
        // NORA refused the body itself (cap, spool busy, local disk): never upstream's fault.
        Err(ProxyError::Spool(e)) => e.response("terraform"),
        Err(ProxyError::CircuitOpen(reg)) => circuit_open_response(&reg),
        Err(e) => {
            tracing::debug!(error = ?e, "Terraform module source download error");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

// ── Provider Network Mirror Protocol handlers (#801) ───────────────────
//
// Terraform's `network_mirror` speaks a different protocol from the Registry
// Protocol above: no service discovery, provider coordinates carry the origin
// {hostname}, and metadata is served as `index.json` (version list) and
// `{version}.json` (per-platform archives). These two handlers are thin adapters
// that reuse the Registry-Protocol cache/upstream/curation primitives and route
// the actual binary download through the existing (cached, quarantined,
// integrity-verified) `/terraform/v1/providers/download/{*path}` handler.
//
// Single upstream: NORA has one configured Terraform upstream (`terraform.proxy`)
// and its cache keys carry no hostname, so the mirror answers only the origin
// hostnames listed in `terraform.mirror_hostnames` (audit A105). Any other
// {hostname} is 404 ("not in this mirror") before curation, cache or upstream.
//
// Integrity note (accepted): NORA does not itself GPG-verify SHA256SUMS.sig, and
// Terraform in network_mirror mode does not run the origin-registry GPG check —
// so mirror mode is a weaker trust anchor than the Registry Protocol. Archives are
// served with a `zh:<sha256>` hash from the upstream metadata; any platform whose
// shasum is unavailable is omitted (fail-closed: never serve an unhashed archive).

/// Whether the mirror answers for origin `hostname` (`terraform.mirror_hostnames`).
fn mirror_host_allowed(state: &AppState, hostname: &str) -> bool {
    state
        .config
        .terraform
        .mirror_hostnames
        .iter()
        .any(|h| h.eq_ignore_ascii_case(hostname))
}

/// `index.json` — List Available Versions (network mirror protocol).
/// Reshapes the Registry-Protocol versions list into `{"versions":{"X":{}}}`.
async fn mirror_provider_index(
    State(state): State<AppState>,
    Path((hostname, ns, ptype)): Path<(String, String, String)>,
) -> Response {
    if !is_valid_name(&hostname) || !is_valid_name(&ns) || !is_valid_name(&ptype) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !mirror_host_allowed(&state, &hostname) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let provider = provider_identity(&ns, &ptype);
    let internal = match tf_decide(&state, &HeaderMap::new(), &provider, None, None) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    // An internal provider's version list comes from the cache only (#68/#733).
    let versions =
        match mirror_fetch_versions(&state, &ns, &ptype, internal, Budget::start(&state)).await {
            Ok(v) => v,
            Err(resp) => return *resp,
        };

    let versions_json =
        hide_young_versions(&state, &ns, &ptype, internal, versions.json.clone()).await;
    let mirror = build_mirror_index(&versions_json);
    debug_assert!(
        mirror
            .get("versions")
            .map(|v| v.is_object())
            .unwrap_or(false),
        "mirror index must carry a `versions` object"
    );
    state.metrics.record_download("terraform");
    versions.answer(
        "mirror_provider_index",
        serde_json::to_vec(&mirror).unwrap_or_default(),
    )
}

/// `{version}.json` — List Available Installation Packages (network mirror protocol).
/// Emits `{"archives":{"os_arch":{"url":<NORA path>,"hashes":["zh:<sha256>"]}}}`.
async fn mirror_provider_version(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((hostname, ns, ptype, version_file)): Path<(String, String, String, String)>,
) -> Response {
    // `{version}.json` — strip the `.json` BEFORE validating (is_valid_version allows
    // '.', so `1.0.0.json` would otherwise pass the charset check and reach storage keys).
    let ver = match version_file.strip_suffix(".json") {
        Some(v) => v,
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    if !is_valid_name(&hostname)
        || !is_valid_name(&ns)
        || !is_valid_name(&ptype)
        || !is_valid_version(ver)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !mirror_host_allowed(&state, &hostname) {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Curation parity (SEC #2): version.json is decided as the download-metadata step is, so a
    // blocked version lists no archives to a mirror client (its files are refused on the binary
    // path as well). An internal provider (#68/#733) is answered from the cache only: its version
    // list and each platform's metadata.
    let provider = provider_identity(&ns, &ptype);
    let publish_date = extract_terraform_publish_date(&state, &ns, &ptype, ver, None).await;
    let internal = match tf_decide(&state, &headers, &provider, Some(ver), publish_date) {
        Ok(internal) => internal,
        Err(refusal) => return *refusal,
    };

    // Version list drives the platform enumeration. The fork's release-date query keeps its own
    // timeouts, so the budget starts here and covers the version list's revalidation (#1230).
    let budget = Budget::start(&state);
    let versions = match mirror_fetch_versions(&state, &ns, &ptype, internal, budget).await {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let platforms = extract_platforms(&versions.json, ver);
    if platforms.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }

    let base_url = nora_base_url(&state);
    // Fetch every platform's metadata concurrently (bounded by the platform count,
    // typically ≤ ~14). A cold-cache `terraform init` against a fresh mirror is the
    // #801 reporter's exact scenario; a serial per-platform fan-out would risk
    // blowing Terraform's client-side request timeout. Bind shared refs (all Copy) so
    // each future captures its own copy rather than moving the owned values.
    let (state_ref, base_ref, ns_ref, ptype_ref) =
        (&state, base_url.as_str(), ns.as_str(), ptype.as_str());
    let results = futures::future::join_all(platforms.iter().map(|(os, arch)| async move {
        let res = mirror_fetch_archive(
            state_ref,
            base_ref,
            ns_ref,
            ptype_ref,
            ver,
            (os.as_str(), arch.as_str()),
            internal,
        )
        .await;
        (os.clone(), arch.clone(), res)
    }))
    .await;

    let mut archives = serde_json::Map::new();
    let mut incomplete = false;
    let mut unreadable: Option<Box<Response>> = None;
    for (os, arch, res) in results {
        match res {
            // Fail-closed (SEC #1): only serve an archive that carries an integrity
            // hash. `zh:` is Terraform's zip-hash scheme (hex sha256 of the .zip).
            Ok(Some((url, Some(shasum)))) => {
                archives.insert(
                    format!("{}_{}", os, arch),
                    serde_json::json!({ "url": sign_download_url(&url), "hashes": [format!("zh:{}", shasum)] }),
                );
            }
            Ok(_) => {}
            // A platform the upstream failed to describe (not one it answered 4xx for):
            // the list would be incomplete, and a client on that platform would read
            // "not supported" from an outage.
            Err(ArchiveMiss::Upstream(e)) => {
                incomplete |= UpstreamMiss::of(&e).status().is_server_error()
            }
            Err(ArchiveMiss::Unreadable(response)) => unreadable = Some(response),
        }
    }
    if let Some(response) = unreadable {
        return *response;
    }
    if incomplete {
        tracing::warn!(registry = "terraform", %ns, %ptype, %ver, "upstream failed for a platform, returning 502");
        return StatusCode::BAD_GATEWAY.into_response();
    }
    if archives.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }

    state.metrics.record_download("terraform");
    // Built from a version list the upstream could not revalidate, the answer is stale as well.
    versions.answer(
        "mirror_provider_version",
        serde_json::to_vec(&serde_json::json!({ "archives": archives })).unwrap_or_default(),
    )
}

/// A provider's Registry-Protocol version list for the mirror handlers, and whether it is a stored
/// copy the upstream could not revalidate.
struct VersionList {
    json: serde_json::Value,
    /// Why the upstream could not revalidate a stored copy that stands in for its answer.
    stale: Option<ProxyError>,
}

impl VersionList {
    fn current(json: serde_json::Value) -> Self {
        Self { json, stale: None }
    }

    /// The JSON answer built from this list: marked stale when the list is, and only then logged
    /// and counted as a stale answer under `endpoint` — a request the list answers with a 404 or
    /// 502 served nothing stale (#1230).
    fn answer(&self, endpoint: &str, body: Vec<u8>) -> Response {
        match &self.stale {
            Some(error) => {
                note_stale(endpoint, error);
                with_stale_json(body)
            }
            None => with_json(body),
        }
    }
}

/// Fetch + parse the Registry-Protocol versions JSON for the mirror handlers.
/// Mirrors `provider_versions`' cache/TTL/namespace-isolation/serve-stale logic but
/// returns parsed JSON. `Err(Response)` carries the terminal response (block, 404,
/// circuit-open, 502) to return verbatim. A usable stored copy stands in, marked `stale`, for an
/// upstream that failed, answered something that is not JSON, or has an open breaker; it is asked
/// of the upstream within `budget` (#1230). An answer that is not JSON is never stored.
async fn mirror_fetch_versions(
    state: &AppState,
    ns: &str,
    ptype: &str,
    internal: bool,
    budget: Budget,
) -> Result<VersionList, Box<Response>> {
    let storage_key = format!("terraform/providers/{}/{}/versions.json", ns, ptype);
    let (cached_data, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);

    // TTL cache — serve fresh if within TTL.
    if let Some(ref data) = cached_data {
        if let Some(meta) = state.storage.stat(&storage_key).await {
            if is_within_ttl(meta.modified, state.config.terraform.metadata_ttl) {
                state.metrics.record_cache_hit("terraform");
                return parse_json(data).map(VersionList::current);
            }
        }
    }

    // #68/#733 namespace isolation: an internal-namespace provider must never be
    // fetched upstream. Serve any local copy, else block — never proxy.
    if internal {
        if let Some(ref data) = cached_data {
            state.metrics.record_cache_hit("terraform");
            return parse_json(data).map(VersionList::current);
        }
        if let Some(e) = &read_failure {
            return Err(Box::new(crate::registry::local_copy_unreadable(
                "terraform",
                &storage_key,
                e,
            )));
        }
        return Err(Box::new(tf_isolation_refusal(
            state,
            &provider_identity(ns, ptype),
        )));
    }

    // No upstream when the operator switched it off: what is stored is all there is.
    let Some(proxy_url) = upstream_url(state) else {
        return match cached_data {
            Some(ref data) => parse_json(data).map(VersionList::current),
            None => Err(Box::new(StatusCode::NOT_FOUND.into_response())),
        };
    };
    let url = format!(
        "{}/v1/providers/{}/{}/versions",
        proxy_url.trim_end_matches('/'),
        ns,
        ptype
    );
    let fallback = cached_data
        .as_deref()
        .and_then(|data| serde_json::from_slice::<serde_json::Value>(data).ok());
    let fetched = fetch_metadata(state, &url, fallback.is_some(), budget)
        .await
        .and_then(|text| {
            serde_json::from_str::<serde_json::Value>(&text)
                .map(|json| (text, json))
                .map_err(|e| unreadable(&url, &e))
        });
    match fetched {
        Ok((text, json)) => {
            state.metrics.record_cache_miss("terraform");
            state.spawn_cache("terraform", storage_key, Bytes::from(text));
            Ok(VersionList::current(json))
        }
        Err(ProxyError::NotFound) => Err(Box::new(StatusCode::NOT_FOUND.into_response())),
        Err(e) => {
            tracing::debug!(provider = format!("{}/{}", ns, ptype), error = ?e, "Terraform mirror versions upstream error");
            // Serve the usable stored copy if allowed — an open breaker included — else the
            // failure: 503 for an open breaker, 502 otherwise.
            match fallback {
                Some(json) if state.config.terraform.serve_stale => Ok(VersionList {
                    json,
                    stale: Some(e),
                }),
                _ => Err(Box::new(upstream_failure(&e))),
            }
        }
    }
}

/// Resolve one platform's NORA download URL + upstream shasum for the archives map.
/// Reuses the download-metadata cache (NORA-rewritten `download_url` via
/// `rewrite_download_url` — air-gap safe) or fetches + rewrites + caches upstream.
/// Returns `(nora_url, shasum?)`; `None` if the platform metadata is not usable, and the
/// upstream's error if fetching it failed.
async fn mirror_fetch_archive(
    state: &AppState,
    base_url: &str,
    ns: &str,
    ptype: &str,
    ver: &str,
    (os, arch): (&str, &str),
    internal: bool,
) -> Result<Option<(String, Option<String>)>, ArchiveMiss> {
    if !is_valid_name(os) || !is_valid_name(arch) {
        return Ok(None);
    }
    let storage_key = format!(
        "terraform/providers/{}/{}/{}/{}_{}.json",
        ns, ptype, ver, os, arch
    );

    // Cached metadata already carries the NORA-rewritten download_url; reuse it. An internal
    // provider's platform without it is not listed: its metadata is never fetched (#68/#733).
    let (cached, read_failure) =
        crate::registry::cached_read(state.storage.get(&storage_key).await);
    let meta_text = match cached {
        Some(data) => String::from_utf8_lossy(&data).to_string(),
        // An internal provider's platform whose metadata the store could not read is unavailable:
        // dropped from the list, it would read as "not supported on this platform".
        None if internal => {
            return match read_failure {
                Some(e) => Err(ArchiveMiss::Unreadable(Box::new(
                    crate::registry::local_copy_unreadable("terraform", &storage_key, &e),
                ))),
                None => Ok(None),
            }
        }
        None => {
            // No upstream when the operator switched it off: the archive is not listed.
            let Some(proxy_url) = upstream_url(state) else {
                return Ok(None);
            };
            let url = format!(
                "{}/v1/providers/{}/{}/{}/download/{}/{}",
                proxy_url.trim_end_matches('/'),
                ns,
                ptype,
                ver,
                os,
                arch
            );
            let text = proxy_fetch_text(
                &state.http_client,
                &url,
                Duration::from_secs(state.config.terraform.proxy_timeout),
                expose_opt(&state.config.terraform.proxy_auth).map(UpstreamAuth::Basic),
                None,
                &state.circuit_breaker,
                RegistryType::Terraform,
            )
            .await
            .map_err(ArchiveMiss::Upstream)?;
            let rewritten = rewrite_download_url(&text, base_url, ns, ptype, ver);
            cache_platform_meta(state, ns, &storage_key, &rewritten)
                .await
                .map_err(|response| ArchiveMiss::Unreadable(Box::new(response)))?;
            rewritten
        }
    };

    let Ok(json) = serde_json::from_str::<serde_json::Value>(&meta_text) else {
        return Ok(None);
    };
    let Some(url) = json.get("download_url").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    let shasum = json
        .get("shasum")
        .and_then(|v| v.as_str())
        .map(String::from);
    Ok(Some((url.to_string(), shasum)))
}

/// Why a platform's archive could not be listed by the network mirror.
enum ArchiveMiss {
    /// The upstream failed, or answered no.
    Upstream(ProxyError),
    /// The store could not read an internal provider's cached metadata: the answer to give.
    Unreadable(Box<Response>),
}

/// Reshape Registry-Protocol `{"versions":[{"version":"X",..}]}` into the network
/// mirror `{"versions":{"X":{},..}}` form.
fn build_mirror_index(versions_json: &serde_json::Value) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(arr) = versions_json.get("versions").and_then(|v| v.as_array()) {
        for entry in arr {
            if let Some(ver) = entry.get("version").and_then(|v| v.as_str()) {
                map.insert(ver.to_string(), serde_json::json!({}));
            }
        }
    }
    serde_json::json!({ "versions": serde_json::Value::Object(map) })
}

/// Extract the `[(os, arch)]` platform list for `ver` from the versions JSON.
fn extract_platforms(versions_json: &serde_json::Value, ver: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(arr) = versions_json.get("versions").and_then(|v| v.as_array()) {
        for entry in arr {
            if entry.get("version").and_then(|v| v.as_str()) == Some(ver) {
                if let Some(plats) = entry.get("platforms").and_then(|v| v.as_array()) {
                    for p in plats {
                        if let (Some(os), Some(arch)) = (
                            p.get("os").and_then(|v| v.as_str()),
                            p.get("arch").and_then(|v| v.as_str()),
                        ) {
                            out.push((os.to_string(), arch.to_string()));
                        }
                    }
                }
            }
        }
    }
    out
}

/// Parse cached/proxied JSON bytes, mapping a parse failure to a 502 Response.
fn parse_json(data: &[u8]) -> Result<serde_json::Value, Box<Response>> {
    serde_json::from_slice::<serde_json::Value>(data)
        .map_err(|_| Box::new(StatusCode::BAD_GATEWAY.into_response()))
}

// ── Helpers ────────────────────────────────────────────────────────────

/// True when a configured Terraform proxy points at the official
/// registry.terraform.io — the only upstream with a per-version date source (its
/// `/v2` API). Gates the v2 query so internal namespaces are never sent there.
/// True when a URL points at the official registry.terraform.io — the only Terraform
/// upstream with a per-version date source (its `/v2` API). A private/self-hosted
/// registry returns false, so its coordinates are never sent to the public host
/// (#68/#733).
fn url_is_official_terraform(u: &str) -> bool {
    u.contains("registry.terraform.io")
}

fn terraform_upstream_is_official(state: &AppState) -> bool {
    upstream_url(state).is_some_and(|u| url_is_official_terraform(&u))
}

/// Best-effort release dates of every version of a Terraform provider via the
/// registry.terraform.io `/v2` API, by version. The *standard* provider protocol
/// exposes no date (neither `versions` nor `download/{os}/{arch}` carry one —
/// verified against the live API), so this v2 endpoint is the only trusted source,
/// and it only exists on the official registry. One lookup per provider for
/// `terraform.metadata_ttl`, shared by every route (`upstream_dates`). A dated answer is
/// kept at [`registry_dates_key`]; when the API gives none, that last answer stands (a
/// `published-at` never changes), so an outage leaves only never-dated versions undated.
async fn fetch_terraform_registry_dates(
    state: &AppState,
    ns: &str,
    ptype: &str,
    wanted: &[&str],
) -> super::upstream_dates::Answer {
    let path = format!("providers/{ns}/{ptype}");
    let kept = registry_dates_key(ns, ptype);
    v2_dates(state, &path, "provider-versions", wanted, Some(kept)).await
}

/// The `/v2/<path>?include=<include>` dates (`upstream_dates`, keyed by `path`). With
/// `kept`, a dated answer is stored there and stands in for no answer.
async fn v2_dates(
    state: &AppState,
    path: &str,
    include: &str,
    wanted: &[&str],
    kept: Option<String>,
) -> super::upstream_dates::Answer {
    let api = registry_api();
    let url = format!("{api}/v2/{path}?include={include}");
    let timeout = Duration::from_secs(state.config.terraform.proxy_timeout);
    let ttl = Duration::from_secs(state.config.terraform.metadata_ttl.max(0) as u64);
    let fetching = state.clone();
    let keeping = kept.clone();
    let mut answer = super::upstream_dates::dates(
        state,
        RegistryType::Terraform,
        path,
        ttl,
        wanted,
        move || async move {
            let body =
                super::upstream_dates::get(&fetching, RegistryType::Terraform, &api, &url, timeout)
                    .await
                    .ok()?;
            let json: serde_json::Value = serde_json::from_slice(&body).ok()?;
            let dates = parse_registry_dates(&json);
            if let Some(key) = keeping.filter(|_| !dates.is_empty()) {
                let stored = serde_json::to_vec(&dates).unwrap_or_default();
                if let Err(e) = fetching.storage.put(&key, &stored).await {
                    crate::record_cache_write_error("terraform", &key, &e);
                }
            }
            Some(dates)
        },
    )
    .await;
    if let (None, Some(key)) = (&answer.dates, kept) {
        answer.dates = state
            .storage
            .get(&key)
            .await
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .map(std::sync::Arc::new);
    }
    answer
}

/// Where the last dated `/v2` answer of a provider is kept: outside its listing tree.
fn registry_dates_key(ns: &str, ptype: &str) -> String {
    format!("terraform/_v2-dates/{ns}/{ptype}.json")
}

/// The only Terraform upstream with a date API.
const TERRAFORM_REGISTRY: &str = "https://registry.terraform.io";

/// Where the `/v2` date API is asked: the official registry (tests: see the end of the file).
#[cfg(not(test))]
fn registry_api() -> String {
    TERRAFORM_REGISTRY.to_string()
}

/// `version → published-at` (unix seconds) from a `/v2/…?include=provider-versions` (or
/// `module-versions`) body.
fn parse_registry_dates(json: &serde_json::Value) -> std::collections::HashMap<String, i64> {
    let mut dates = std::collections::HashMap::new();
    for item in json
        .get("included")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let Some(attrs) = item.get("attributes") else {
            continue;
        };
        if let (Some(version), Some(date)) = (
            attrs.get("version").and_then(|v| v.as_str()),
            attrs
                .get("published-at")
                .and_then(|v| v.as_str())
                .and_then(crate::curation::parse_iso8601_to_unix),
        ) {
            dates.insert(version.to_string(), date);
        }
    }
    dates
}

/// The date min-release-age judges one provider version by: its date from
/// [`fetch_terraform_registry_dates`]. Without it: held when a kept answer lacking it was
/// reused unasked (R01), otherwise judged (`[curation.terraform] unknown_date`, A082); a
/// version held is dated by the write time of its `cached` copy, if any (R42).
async fn fetch_terraform_registry_date(
    state: &AppState,
    ns: &str,
    ptype: &str,
    ver: &str,
    cached: Option<&str>,
) -> Option<i64> {
    let engine = &state.curation().curation_engine;
    let trust = state.config.server.trust_upstream_dates;
    let answer = fetch_terraform_registry_dates(state, ns, ptype, &[ver]).await;
    let date = answer
        .dates
        .filter(|_| !answer.unasked)
        .and_then(|dates| dates.get(ver).copied());
    engine
        .judged_release_date_of_copy(
            RegistryType::Terraform,
            trust,
            date,
            answer.unasked,
            &state.storage,
            cached,
        )
        .await
}

/// Q04 for Terraform (Maestra): drop the versions `min_release_age` refuses from a
/// provider version list (`{"versions":[{"version":..},..]}`), so a client resolving a
/// constraint picks the newest allowed version instead of failing on the refused
/// download (Terraform reports that 403 as "rejected the given authentication
/// credentials"). Dated by the official registry's `/v2` API, regardless of
/// `trust_upstream_dates` (hiding cannot let a version through); an internal provider or
/// another upstream hides nothing (the download gate still applies). A version no answer
/// dated is hidden when the download gate would hold it.
async fn hide_young_versions(
    state: &AppState,
    ns: &str,
    ptype: &str,
    internal: bool,
    mut versions_json: serde_json::Value,
) -> serde_json::Value {
    let engine = &state.curation().curation_engine;
    if internal
        || !engine.metadata_filter_active()
        || engine
            .min_release_age_secs(crate::curation::RegistryType::Terraform)
            .is_none()
        || !terraform_upstream_is_official(state)
    {
        return versions_json;
    }
    let listed: Vec<&str> = versions_json
        .get("versions")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("version").and_then(|v| v.as_str()))
        .collect();
    let answer = fetch_terraform_registry_dates(state, ns, ptype, &listed).await;
    let dates = answer.dates.unwrap_or_default();
    // A listed version without a date is judged as the download gate judges it (A082), once
    // per list: a kept answer reused unasked holds it, else `unknown_date` decides.
    let trust = state.config.server.trust_upstream_dates;
    let undated = if listed.iter().all(|v| dates.contains_key(*v)) {
        None
    } else if answer.unasked {
        engine.unasked_release_date(RegistryType::Terraform, trust)
    } else {
        engine.judged_release_date(RegistryType::Terraform, trust, None)
    };
    drop_hidden_versions(
        engine,
        &provider_identity(ns, ptype),
        versions_json.get_mut("versions"),
        &dates,
        undated,
    );
    versions_json
}

/// A module version list (`{"modules":[{"versions":[{"version":..},..]}]}`) without the
/// versions `min_release_age` refuses, dated by the official registry's `/v2` module API
/// (A083). Only a dated young version is hidden; an undated one is left to the download gate.
async fn serve_module_versions(
    state: &AppState,
    module: (&str, &str, &str),
    internal: bool,
    data: Vec<u8>,
) -> Vec<u8> {
    let engine = &state.curation().curation_engine;
    let (ns, name, system) = module;
    if internal
        || !engine.metadata_filter_active()
        || engine
            .min_release_age_secs(RegistryType::Terraform)
            .is_none()
        || !terraform_upstream_is_official(state)
    {
        return data;
    }
    let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&data) else {
        return data;
    };
    let listed: Vec<String> = json
        .pointer("/modules/0/versions")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("version").and_then(|v| v.as_str()))
        .map(str::to_string)
        .collect();
    let wanted: Vec<&str> = listed.iter().map(String::as_str).collect();
    let path = format!("modules/{ns}/{name}/{system}");
    let answer = v2_dates(state, &path, "module-versions", &wanted, None).await;
    drop_hidden_versions(
        engine,
        &module_identity(ns, name, system),
        json.pointer_mut("/modules/0/versions"),
        &answer.dates.unwrap_or_default(),
        None,
    );
    serde_json::to_vec(&json).unwrap_or(data)
}

/// Remove from a `versions` array every version `engine` hides from metadata, by `dates`; a
/// version `dates` lacks is judged by `undated`.
fn drop_hidden_versions(
    engine: &crate::curation::CurationEngine,
    identity: &str,
    versions: Option<&mut serde_json::Value>,
    dates: &std::collections::HashMap<String, i64>,
    undated: Option<i64>,
) {
    if let Some(versions) = versions.and_then(|v| v.as_array_mut()) {
        versions.retain(|entry| {
            let Some(version) = entry.get("version").and_then(|v| v.as_str()) else {
                return true;
            };
            !engine.hides_from_metadata(
                crate::curation::RegistryType::Terraform,
                identity,
                version,
                dates.get(version).copied().or(undated),
            )
        });
    }
}

/// [`hide_young_versions`] over raw version-list bytes; unparsable bytes pass unchanged.
async fn serve_versions(
    state: &AppState,
    ns: &str,
    ptype: &str,
    internal: bool,
    data: &[u8],
) -> Vec<u8> {
    match serde_json::from_slice::<serde_json::Value>(data) {
        Ok(json) => {
            serde_json::to_vec(&hide_young_versions(state, ns, ptype, internal, json).await)
                .unwrap_or_else(|_| data.to_vec())
        }
        Err(_) => data.to_vec(),
    }
}

/// Release date for the quarantine first-seen clock (#748/#750).
///
/// The standard Terraform provider protocol carries no publish date, so the only
/// trusted source is registry.terraform.io's `/v2` API (official upstream only,
/// and spoofable → gated on `trust_upstream_dates` per #513). For self-hosted
/// providers the mtime of cached metadata ≈ first-publish. Otherwise `None` and
/// the quarantine falls back to NORA's own first-seen clock.
async fn extract_terraform_publish_date(
    state: &AppState,
    ns: &str,
    ptype: &str,
    ver: &str,
    cached: Option<&str>,
) -> Option<i64> {
    // Proxy mode: only the official registry has a per-version date, and only when
    // we're configured to trust upstream-provided dates (#513 — an attacker on a
    // custom mirror could spoof it).
    if upstream_url(state).is_some() {
        // #68/#733 dependency-confusion: an internal-namespace provider's coordinates
        // must never be sent to the hardcoded public registry.terraform.io/v2 — that
        // would leak them upstream. Block the date query for internal namespaces.
        if crate::curation::is_internal_namespace(
            &state.curation().curation_engine,
            crate::curation::RegistryType::Terraform,
            &format!("{}/{}", ns, ptype),
        ) {
            return None;
        }
        // #754: a cache hit's digest is already recorded (idempotent `record` ignores the
        // date), so /v2 is asked for it only when a release age reads the date (A067), and
        // its copy's write time bounds an answer without one.
        let wanted = cached.is_none()
            || state
                .curation()
                .curation_engine
                .reads_release_date(RegistryType::Terraform);
        if wanted
            && state.config.server.trust_upstream_dates
            && terraform_upstream_is_official(state)
        {
            return fetch_terraform_registry_date(state, ns, ptype, ver, cached).await;
        }
        return None;
    }

    // Hosted mode: mtime of any cached platform metadata ≈ first-publish time.
    // This is NORA's own observation (not upstream-controlled), so it is safe
    // regardless of the trust flag.
    for suffix in &["linux_amd64.json", "linux_arm64.json", "darwin_amd64.json"] {
        let meta_key = format!("terraform/providers/{}/{}/{}/{}", ns, ptype, ver, suffix);
        if let Some(ts) =
            crate::curation::extract_mtime_as_publish_date(&state.storage, &meta_key).await
        {
            return Some(ts);
        }
    }
    None
}

/// The date min-release-age judges a proxied module version by (A083): `published_at` of the
/// upstream's `/v1/modules/{ns}/{name}/{system}/{ver}`, else judged
/// (`[curation.terraform] unknown_date`; under `hold`, the write time of its `cached` copy).
/// `None`, and nothing asked, when no release age reads it: no upstream, an internal module,
/// untrusted upstream dates or no rule.
async fn module_publish_date(
    state: &AppState,
    ns: &str,
    name: &str,
    system: &str,
    ver: &str,
    cached: Option<&str>,
) -> Option<i64> {
    let engine = &state.curation().curation_engine;
    let trust = state.config.server.trust_upstream_dates;
    let proxy_url = upstream_url(state)?;
    if !trust
        || !engine.reads_release_date(RegistryType::Terraform)
        || crate::curation::is_internal_namespace(
            engine,
            RegistryType::Terraform,
            &module_identity(ns, name, system),
        )
    {
        return None;
    }
    // Memoised per version and asked on the `#dates` breaker (`upstream_dates`), so a cache hit
    // waits on no upstream inside the memo window and a failing detail endpoint never opens
    // the download breaker (R53). No `published_at` is a miss: judged, as before.
    let path = format!("v1/modules/{ns}/{name}/{system}/{ver}");
    let url = format!("{}/{path}", proxy_url.trim_end_matches('/'));
    let timeout = Duration::from_secs(state.config.terraform.proxy_timeout);
    let ttl = Duration::from_secs(state.config.terraform.metadata_ttl.max(0) as u64);
    let fetching = state.clone();
    let version = ver.to_string();
    let answer = super::upstream_dates::dates(
        state,
        RegistryType::Terraform,
        &path,
        ttl,
        &[ver],
        move || async move {
            let auth = expose_opt(&fetching.config.terraform.proxy_auth).map(UpstreamAuth::Basic);
            let body = super::upstream_dates::get_as(
                &fetching,
                RegistryType::Terraform,
                &proxy_url,
                &url,
                timeout,
                auth,
            )
            .await
            .ok()?;
            let json: serde_json::Value = serde_json::from_slice(&body).ok()?;
            let date = json
                .get("published_at")?
                .as_str()
                .and_then(crate::curation::parse_iso8601_to_unix)?;
            Some([(version, date)].into())
        },
    )
    .await;
    let date = answer.dates.and_then(|dates| dates.get(ver).copied());
    engine
        .judged_release_date_of_copy(
            RegistryType::Terraform,
            trust,
            date,
            false,
            &state.storage,
            cached,
        )
        .await
}

/// Resolve the real upstream download URL for a provider file.
///
/// Reads the provider's download metadata, which keeps the upstream's URLs beside the rewritten
/// ones: `_nora_upstream_url` for an archive, `_nora_upstream_shasums_url` for SHA256SUMS and
/// `_nora_upstream_shasums_sig_url` for its signature. Metadata that is not stored yet is asked
/// of the upstream: the file may be requested before the background write of the metadata
/// lands, on another replica, or after it was evicted (#1150). Nothing is guessed: a file whose
/// metadata the upstream does not give is not fetched from anywhere, and a file is fetched only
/// under the name the metadata gives it.
async fn resolve_upstream_download_url(
    state: &AppState,
    ns: &str,
    ptype: &str,
    ver: &str,
    filename: &str,
) -> Result<String, ProxyError> {
    let field = |json: &serde_json::Value| upstream_url_of_file(json, filename);

    // For binary .zip files, parse os/arch from filename to find the right metadata
    let platform = if let Some((os, arch)) = parse_os_arch_from_filename(filename) {
        let meta_key = format!(
            "terraform/providers/{}/{}/{}/{}_{}.json",
            ns, ptype, ver, os, arch
        );
        if let Ok(data) = state.storage.get(&meta_key).await {
            if let Some(url) = serde_json::from_slice(&data).ok().as_ref().and_then(field) {
                return Ok(url);
            }
        }
        (os.to_string(), arch.to_string())
    } else {
        // For shasums/sig files, scan any cached metadata for this provider version
        // (shasums URLs are the same regardless of os/arch)
        let prefix = format!("terraform/providers/{}/{}/{}/", ns, ptype, ver);
        let keys = state.storage.list(&prefix).await.unwrap_or_default();
        for key in keys {
            if key.ends_with(".json") {
                if let Ok(data) = state.storage.get(&key).await {
                    if let Some(url) = serde_json::from_slice(&data).ok().as_ref().and_then(field) {
                        return Ok(url);
                    }
                }
            }
        }
        // Any platform of the release names the same SHA256SUMS.
        upstream_platform(state, ns, ptype, ver).await?
    };
    let meta = upstream_download_meta(state, ns, ptype, ver, &platform).await?;
    field(&meta).ok_or(ProxyError::NotFound)
}

/// The upstream URL of the provider file a download metadata document names `filename`: the
/// archive, SHA256SUMS or its signature, each named by the last segment of the path of the URL the
/// upstream gives for it, decoded as a request path is. A query (a signed download link) or a
/// fragment is no part of the name; the URL is returned whole, so its query goes to the upstream.
/// The name in the link NORA answered for the file counts too: metadata stored by an earlier
/// release named a file whose URL query or fragment holds `/` by what followed that `/`, and a
/// client may hold such a link. `None` for a name the metadata does not give.
fn upstream_url_of_file(meta: &serde_json::Value, filename: &str) -> Option<String> {
    [
        ("_nora_upstream_url", "download_url"),
        ("_nora_upstream_shasums_url", "shasums_url"),
        ("_nora_upstream_shasums_sig_url", "shasums_signature_url"),
    ]
    .into_iter()
    .find(|(upstream, answered)| {
        [upstream, answered].into_iter().any(|field| {
            meta.get(field)
                .and_then(|v| v.as_str())
                .and_then(url_file_name)
                .as_deref()
                == Some(filename)
        })
    })
    .and_then(|(upstream, _)| meta.get(upstream)?.as_str().map(String::from))
}

/// The last segment of a URL's path, without its query or fragment, as the URL writes it.
fn url_path_segment(url: &str) -> &str {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    path.rsplit('/').next().unwrap_or(path)
}

/// The name a request path carries for the last segment of a URL's path: the segment
/// percent-decoded, as the request path is.
fn url_file_name(url: &str) -> Option<String> {
    percent_encoding::percent_decode_str(url_path_segment(url))
        .decode_utf8()
        .ok()
        .map(|name| name.into_owned())
}

/// A provider's download metadata for one platform from the upstream, rewritten and stored as
/// the download metadata handlers store it.
async fn upstream_download_meta(
    state: &AppState,
    ns: &str,
    ptype: &str,
    ver: &str,
    (os, arch): &(String, String),
) -> Result<serde_json::Value, ProxyError> {
    let Some(proxy_url) = upstream_url(state) else {
        return Err(ProxyError::NotFound);
    };
    if !is_valid_name(ns)
        || !is_valid_name(ptype)
        || !is_valid_version(ver)
        || !is_valid_name(os)
        || !is_valid_name(arch)
    {
        return Err(ProxyError::NotFound);
    }
    let url = format!(
        "{}/v1/providers/{}/{}/{}/download/{}/{}",
        proxy_url.trim_end_matches('/'),
        ns,
        ptype,
        ver,
        os,
        arch
    );
    let text = proxy_fetch_text(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.terraform.proxy_timeout),
        expose_opt(&state.config.terraform.proxy_auth).map(UpstreamAuth::Basic),
        None,
        &state.circuit_breaker,
        RegistryType::Terraform,
    )
    .await?;
    let rewritten = rewrite_download_url(&text, &nora_base_url(state), ns, ptype, ver);
    let json = serde_json::from_str(&rewritten).map_err(|e| unreadable(&url, &e))?;
    let storage_key = format!(
        "terraform/providers/{}/{}/{}/{}_{}.json",
        ns, ptype, ver, os, arch
    );
    state.spawn_cache("terraform", storage_key, Bytes::from(rewritten));
    Ok(json)
}

/// An upstream answer that is not the JSON the protocol names: a failed upstream.
fn unreadable(url: &str, e: &serde_json::Error) -> ProxyError {
    tracing::debug!(url = %url, error = %e, "Terraform upstream answer is not protocol JSON");
    ProxyError::Upstream(502)
}

/// A platform the upstream lists for a provider release, from its version list.
async fn upstream_platform(
    state: &AppState,
    ns: &str,
    ptype: &str,
    ver: &str,
) -> Result<(String, String), ProxyError> {
    let Some(proxy_url) = upstream_url(state) else {
        return Err(ProxyError::NotFound);
    };
    if !is_valid_name(ns) || !is_valid_name(ptype) || !is_valid_version(ver) {
        return Err(ProxyError::NotFound);
    }
    let url = format!(
        "{}/v1/providers/{}/{}/versions",
        proxy_url.trim_end_matches('/'),
        ns,
        ptype
    );
    let text = proxy_fetch_text(
        &state.http_client,
        &url,
        Duration::from_secs(state.config.terraform.proxy_timeout),
        expose_opt(&state.config.terraform.proxy_auth).map(UpstreamAuth::Basic),
        None,
        &state.circuit_breaker,
        RegistryType::Terraform,
    )
    .await?;
    let json: serde_json::Value = serde_json::from_str(&text).map_err(|e| unreadable(&url, &e))?;
    json["versions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["version"].as_str() == Some(ver))
        .flat_map(|v| v["platforms"].as_array().into_iter().flatten())
        .find_map(|p| {
            Some((
                p["os"].as_str()?.to_string(),
                p["arch"].as_str()?.to_string(),
            ))
        })
        .ok_or(ProxyError::NotFound)
}

/// The upstream's credential for `url`: sent to the upstream's own origin (`base`) only, never
/// to a host its metadata names (audit A104).
fn own_origin_auth<'a>(state: &'a AppState, url: &str, base: &str) -> Option<UpstreamAuth<'a>> {
    same_origin(url, base)
        .then(|| expose_opt(&state.config.terraform.proxy_auth).map(UpstreamAuth::Basic))
        .flatten()
}

/// Writes the rewritten platform metadata before the answer that names its archive goes out,
/// so the client's archive request right after finds the stored URL (audit A106). A failed
/// write is logged and counted; outside the `hashicorp` namespace, whose files the fallback
/// still finds, it answers a retryable 503 instead of naming an archive NORA could not fetch.
async fn cache_platform_meta(
    state: &AppState,
    ns: &str,
    key: &str,
    meta: &str,
) -> Result<(), Response> {
    match state
        .storage
        .put_bytes(key, Bytes::from(meta.to_owned()))
        .await
    {
        Ok(()) => state.repo_index.invalidate("terraform"),
        Err(e) => {
            crate::record_cache_write_error("terraform", key, &e);
            if !ns.eq_ignore_ascii_case("hashicorp") {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "30")],
                    "storage temporarily unavailable",
                )
                    .into_response());
            }
        }
    }
    Ok(())
}

/// Extract OS and arch from a terraform provider filename.
/// e.g. `terraform-provider-null_3.2.3_linux_amd64.zip` -> Some(("linux", "amd64"))
fn parse_os_arch_from_filename(filename: &str) -> Option<(&str, &str)> {
    let name = filename.strip_suffix(".zip")?;
    // Split from the right: ..._os_arch
    let (rest, arch) = name.rsplit_once('_')?;
    let (_, os) = rest.rsplit_once('_')?;
    Some((os, arch))
}

/// The configured upstream, or None when the operator switched it off with an empty
/// NORA_TF_PROXY: then nothing is asked of any upstream.
fn upstream_url(state: &AppState) -> Option<String> {
    crate::config::configured_upstream(&state.config.terraform.proxy).map(str::to_string)
}

use crate::cache_ttl::is_within_ttl;

fn with_json(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60, must-revalidate"),
            ),
        ],
        data,
    )
        .into_response()
}

/// The upstream time a metadata request may spend, counted from its start (#1230). With a stored
/// copy to serve stale, every round-trip the request makes — the release-date query and the
/// revalidation — shares `revalidate_timeout` (or `proxy_timeout`, if lower), so the copy comes
/// within it, past the 10 s Terraform waits for an answer never; with none, each round-trip has
/// the full `proxy_timeout`.
#[derive(Clone, Copy)]
struct Budget {
    started: Instant,
    ceiling: Duration,
    full: Duration,
}

impl Budget {
    fn start(state: &AppState) -> Self {
        let tf = &state.config.terraform;
        Self {
            started: Instant::now(),
            ceiling: Duration::from_secs(tf.revalidate_timeout.min(tf.proxy_timeout)),
            full: Duration::from_secs(tf.proxy_timeout),
        }
    }

    /// The timeout of the next round-trip: what is left of the copy's budget when a copy is there
    /// to fall back to, else the full proxy timeout.
    fn timeout(&self, fallback: bool) -> Duration {
        if fallback {
            self.ceiling.saturating_sub(self.started.elapsed())
        } else {
            self.full
        }
    }
}

/// A stored copy that can be served in place of the upstream's answer: one that is JSON. A copy
/// that is not — a write cut short, a garbled answer stored by an older release — is no fallback:
/// the request keeps its retry and full timeout, and the copy is never served.
fn usable(copy: Option<Bytes>) -> Option<Bytes> {
    copy.filter(|data| serde_json::from_slice::<serde::de::IgnoredAny>(data).is_ok())
}

/// Ask the upstream for metadata at `url` (#1230). With a stored copy to fall back to (`fallback`,
/// `serve_stale` on): once, within what is left of `budget`, and not at all when nothing is left —
/// a failure the copy answers. With nothing to fall back to: the full `proxy_timeout`, retried once.
async fn fetch_metadata(
    state: &AppState,
    url: &str,
    fallback: bool,
    budget: Budget,
) -> Result<String, ProxyError> {
    let fallback = fallback && state.config.terraform.serve_stale;
    let timeout = budget.timeout(fallback);
    if fallback && timeout.is_zero() {
        return Err(ProxyError::Network(
            "no time left of revalidate_timeout to ask the upstream".to_string(),
        ));
    }
    proxy_fetch_text_with_retry(
        &state.http_client,
        url,
        (timeout, Retry::unless_fallback(fallback)),
        expose_opt(&state.config.terraform.proxy_auth).map(UpstreamAuth::Basic),
        None,
        &state.circuit_breaker,
        RegistryType::Terraform,
    )
    .await
}

/// The answer to a metadata request whose upstream failed with no stored copy to serve: the 503
/// with `Retry-After` of an open breaker, else 502.
fn upstream_failure(error: &ProxyError) -> Response {
    match error {
        ProxyError::CircuitOpen(reg) => circuit_open_response(reg),
        _ => StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// A stored copy served because the upstream could not revalidate it: logged and counted (#1230).
fn note_stale(endpoint: &str, error: &ProxyError) {
    tracing::warn!(
        registry = "terraform",
        endpoint,
        error = ?error,
        "Upstream unreachable, serving stale cached metadata"
    );
    crate::metrics::PROXY_STALE_SERVED_TOTAL
        .with_label_values(&["terraform"])
        .inc();
}

/// Metadata from a stored copy the upstream could not revalidate: `X-Nora-Stale: true`, and a
/// `Cache-Control` that lets no client keep it as fresh (#532).
fn with_stale_json(data: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=0, must-revalidate"),
            ),
            (
                axum::http::header::HeaderName::from_static("x-nora-stale"),
                axum::http::header::HeaderValue::from_static("true"),
            ),
        ],
        data,
    )
        .into_response()
}

/// Serve stale cached metadata when the upstream failed or its breaker is open (#1230), else the
/// failure: [`upstream_failure`].
fn serve_stale_or_fail(
    state: &AppState,
    cached: Option<Bytes>,
    endpoint: &str,
    error: &ProxyError,
) -> Response {
    if let Some(data) = cached {
        if state.config.terraform.serve_stale {
            note_stale(endpoint, error);
            return with_stale_json(data.to_vec());
        }
    }
    upstream_failure(error)
}

fn with_binary(data: impl IntoResponse) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zip"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            ),
            (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
        ],
        data,
    )
        .into_response()
}

/// 206/416 counterpart of [`with_binary`]; `None` when there is no usable `Range`.
/// Not an `async fn`: a future holding `&CachedArtifact` (its open reader) is not `Send`.
fn range_binary<'a>(
    state: &'a AppState,
    storage_key: &'a str,
    headers: &'a axum::http::HeaderMap,
    cached: &crate::registry::CachedArtifact,
) -> impl std::future::Future<Output = Option<Response>> + Send + 'a {
    static IMMUTABLE: std::sync::LazyLock<[(header::HeaderName, String); 1]> =
        std::sync::LazyLock::new(|| {
            [(
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable".to_string(),
            )]
        });
    cached.range(
        &state.storage,
        storage_key,
        headers,
        "application/zip",
        &*IMMUTABLE,
    )
}

/// Rewrite download_url, shasums_url, and shasums_signature_url in provider
/// metadata JSON to point through NORA.
///
/// Also stores the original upstream URLs in `_nora_upstream_*` fields so the
/// binary download handler can fetch from the real host (e.g.
/// releases.hashicorp.com) instead of the registry API endpoint. NORA's link names
/// each file by the last segment of the path of the upstream's URL: a query or a
/// fragment (a signed download link) stays in the upstream URL, where the binary
/// download handler sends it, and is not part of NORA's link.
fn rewrite_download_url(
    json_text: &str,
    base_url: &str,
    ns: &str,
    ptype: &str,
    ver: &str,
) -> String {
    if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(json_text) {
        if let Some(obj) = json.as_object_mut() {
            let download_base = format!(
                "{}/terraform/v1/providers/download/{}/{}/{}",
                base_url, ns, ptype, ver
            );

            // Rewrite download_url
            if let Some(url_str) = obj
                .get("download_url")
                .and_then(|v| v.as_str())
                .map(String::from)
            {
                obj.insert(
                    "_nora_upstream_url".to_string(),
                    serde_json::Value::String(url_str.clone()),
                );
                let filename = url_path_segment(&url_str);
                obj.insert(
                    "download_url".to_string(),
                    serde_json::Value::String(format!("{}/{}", download_base, filename)),
                );
            }

            // Rewrite shasums_url
            if let Some(url_str) = obj
                .get("shasums_url")
                .and_then(|v| v.as_str())
                .map(String::from)
            {
                obj.insert(
                    "_nora_upstream_shasums_url".to_string(),
                    serde_json::Value::String(url_str.clone()),
                );
                let filename = url_path_segment(&url_str);
                obj.insert(
                    "shasums_url".to_string(),
                    serde_json::Value::String(format!("{}/{}", download_base, filename)),
                );
            }

            // Rewrite shasums_signature_url
            if let Some(url_str) = obj
                .get("shasums_signature_url")
                .and_then(|v| v.as_str())
                .map(String::from)
            {
                obj.insert(
                    "_nora_upstream_shasums_sig_url".to_string(),
                    serde_json::Value::String(url_str.clone()),
                );
                let filename = url_path_segment(&url_str);
                obj.insert(
                    "shasums_signature_url".to_string(),
                    serde_json::Value::String(format!("{}/{}", download_base, filename)),
                );
            }
        }
        serde_json::to_string(&json).unwrap_or_else(|_| json_text.to_string())
    } else {
        json_text.to_string()
    }
}

/// The `X-Terraform-Get` NORA answers for the source the upstream named (#1209). An HTTP source
/// that names an archive goes through NORA's module source endpoint, with `archive=<kind>` so
/// go-getter unpacks it and its `//subdir` kept. Anything else — a VCS source (`git::`, `hg::`),
/// a non-HTTP one (`s3::`, `ssh://`, a relative path), or an HTTP address nothing marks as an
/// archive — is answered unchanged, for the client to fetch itself.
fn rewrite_module_source_url(
    original_url: &str,
    base_url: &str,
    ns: &str,
    name: &str,
    provider: &str,
    ver: &str,
) -> String {
    // A VCS source (git::, hg::) or any non-HTTP one is the client's to fetch: NORA cannot
    // serve a repository as an archive (#1209: it served the repository's web page).
    let (vcs_prefix, inner_url) = strip_vcs_prefix(original_url);
    if !vcs_prefix.is_empty()
        || !(inner_url.starts_with("http://") || inner_url.starts_with("https://"))
    {
        return original_url.to_string();
    }
    let (source, subdir) = split_subdir(inner_url);
    // An HTTP address nothing marks as an archive may be anything (go-getter asks it for an
    // X-Terraform-Get of its own): the client follows it itself.
    let Some(kind) = archive_kind(&source) else {
        return original_url.to_string();
    };
    format!(
        "{}/terraform/v1/modules/download/{}/{}/{}/{}/source{}?archive={}",
        base_url.trim_end_matches('/'),
        ns,
        name,
        provider,
        ver,
        subdir.map(|sub| format!("//{sub}")).unwrap_or_default(),
        kind
    )
}

/// Strip internal `_nora_*` fields from cached metadata before sending to clients,
/// and sign its package URLs (see [`sign_download_url`]).
///
/// The cached JSON contains `_nora_upstream_url`, `_nora_upstream_shasums_url`, and
/// `_nora_upstream_shasums_sig_url` — needed internally by `resolve_upstream_download_url`
/// but must NOT be exposed to clients (air-gap URL leak).
fn strip_nora_internal_fields(data: &[u8]) -> Vec<u8> {
    if let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Some(obj) = json.as_object_mut() {
            obj.retain(|k, _| !k.starts_with("_nora_"));
            for key in ["download_url", "shasums_url", "shasums_signature_url"] {
                if let Some(serde_json::Value::String(url)) = obj.get_mut(key) {
                    *url = sign_download_url(url);
                }
            }
        }
        serde_json::to_vec(&json).unwrap_or_else(|_| data.to_vec())
    } else {
        tracing::warn!(
            "strip_nora_internal_fields: failed to parse cached JSON, returning raw data"
        );
        data.to_vec()
    }
}

/// Extract VCS prefix (`git::`, `hg::`) from a Terraform module source URL.
///
/// Returns `(prefix, inner_url)`. If no VCS prefix is present, prefix is empty.
/// Whether `bytes` open as an archive go-getter unpacks: gzip, zip, bzip2, xz or tar, by their
/// magic bytes. A module's source is served and cached only when they do (#1209): an HTTP
/// source can answer a web page (a git repository's), which is no module.
fn looks_like_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1f, 0x8b])
        || bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"BZh")
        || bytes.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00])
        || bytes.get(257..262) == Some(b"ustar".as_slice())
}

/// Archive kinds go-getter recognizes by extension, longest first.
const ARCHIVE_EXTENSIONS: [&str; 8] = [
    "tar.gz", "tar.bz2", "tar.xz", "tgz", "tbz2", "txz", "zip", "tar",
];

/// The kind of archive an HTTP source `address` names, as go-getter would read it: its
/// `archive=` query value, else the extension its path ends in, else GitHub's codeload form
/// (`/tar.gz/<ref>`, `/zip/<ref>`). `None` when nothing marks it as an archive.
fn archive_kind(address: &str) -> Option<String> {
    let (path, query) = address.split_once('?').unwrap_or((address, ""));
    if let Some(kind) = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("archive="))
        .filter(|k| !k.is_empty())
    {
        return Some(kind.to_string());
    }
    if let Some(ext) = ARCHIVE_EXTENSIONS
        .iter()
        .find(|ext| path.ends_with(&format!(".{ext}")))
    {
        return Some((*ext).to_string());
    }
    let after_host = path.splitn(4, '/').nth(3).unwrap_or("");
    if path.contains("://codeload.github.com/") {
        for kind in ["tar.gz", "zip"] {
            if after_host.contains(&format!("/{kind}/")) {
                return Some(kind.to_string());
            }
        }
    }
    None
}

/// A go-getter address split into the source and its `//subdir`, the query kept on the source.
fn split_subdir(address: &str) -> (String, Option<&str>) {
    let scheme_end = address.find("://").map_or(0, |i| i + 3);
    let (path, query) = address.split_once('?').unwrap_or((address, ""));
    let Some(i) = path[scheme_end..].find("//") else {
        return (address.to_string(), None);
    };
    let at = scheme_end + i;
    let subdir = Some(&path[at + 2..]).filter(|sub| !sub.is_empty());
    let source = if query.is_empty() {
        path[..at].to_string()
    } else {
        format!("{}?{query}", &path[..at])
    };
    (source, subdir)
}

fn strip_vcs_prefix(url: &str) -> (&str, &str) {
    for prefix in &["git::", "hg::"] {
        if let Some(inner) = url.strip_prefix(prefix) {
            return (prefix, inner);
        }
    }
    ("", url)
}

/// Validate namespace/type/provider names
fn is_valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.contains('/')
        && !name.contains('\0')
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Validate version string
fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 128
        && !version.contains('/')
        && !version.contains('\0')
        && !version.contains("..")
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '+')
}

/// Validate a provider file name (`terraform-provider-aws_5.0.0+ent_linux_amd64.zip`,
/// `..._SHA256SUMS`, `..._SHA256SUMS.sig`): one path segment of the characters a name or a version
/// may hold.
fn is_valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.contains("..")
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '+')
}

/// Path safety validation
fn is_safe_path(path: &str) -> bool {
    !path.contains("..")
        && !path.starts_with('/')
        && !path.contains("//")
        && !path.contains('\0')
        && !path.is_empty()
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_file_names_clients_ask_for_are_valid() {
        for name in [
            "terraform-provider-aws_5.0.0_linux_amd64.zip",
            "terraform-provider-aws_5.0.0+ent_darwin_arm64.zip",
            "terraform-provider-google-beta_6.1.0-rc.1_windows_386.zip",
            "terraform-provider-selectel_9.3.2_SHA256SUMS",
            "terraform-provider-selectel_9.3.2_SHA256SUMS.sig",
            "terraform-provider-null_3.2.3_SHA256SUMS.72D7468F.sig",
        ] {
            assert!(is_valid_file_name(name), "{name}");
        }
        for name in [
            "",
            "..",
            "a/b.zip",
            "a\tb.zip",
            "a\nb.zip",
            "a?b.zip",
            "a#b.zip",
            "a%2Fb.zip",
            "a b.zip",
            "a\\b.zip",
        ] {
            assert!(!is_valid_file_name(name), "{name:?}");
        }
        assert!(!is_valid_file_name(&"a".repeat(257)));
        assert!(is_valid_version("6.1.0-rc.1+build.7"));
    }

    #[test]
    fn test_url_is_official_terraform() {
        // official registry → true (the /v2 date source)
        assert!(url_is_official_terraform("https://registry.terraform.io"));
        assert!(url_is_official_terraform(
            "https://registry.terraform.io/v2/providers"
        ));
        // private/self-hosted registries → false: coordinates must NEVER reach the
        // public registry.terraform.io/v2 (#68/#733)
        assert!(!url_is_official_terraform("https://tf.internal.corp"));
        assert!(!url_is_official_terraform("https://app.terraform.io")); // TFC, not the public registry host
        assert!(!url_is_official_terraform(""));
    }

    #[test]
    fn test_valid_names() {
        assert!(is_valid_name("hashicorp"));
        assert!(is_valid_name("aws"));
        assert!(is_valid_name("google-beta"));
        assert!(is_valid_name("terraform-provider-azurerm"));
    }

    #[test]
    fn test_invalid_names() {
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("../evil"));
        assert!(!is_valid_name("foo/bar"));
        assert!(!is_valid_name("foo\0bar"));
    }

    #[test]
    fn test_valid_versions() {
        assert!(is_valid_version("5.0.0"));
        assert!(is_valid_version("3.67.0"));
        assert!(is_valid_version("1.0.0-beta1"));
    }

    #[test]
    fn test_rewrite_download_url() {
        let input = r#"{"download_url":"https://releases.hashicorp.com/terraform-provider-aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip","shasum":"abc123"}"#;
        let result = rewrite_download_url(input, "https://nora:4000", "hashicorp", "aws", "5.0.0");
        assert!(result.contains("https://nora:4000/terraform/v1/providers/download/hashicorp/aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip"));
        // Original upstream URL preserved
        assert!(result.contains("_nora_upstream_url"));
        assert!(result.contains("https://releases.hashicorp.com/terraform-provider-aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip"));
        // Other fields preserved
        assert!(result.contains("abc123"));
    }

    #[test]
    fn test_rewrite_download_url_no_url() {
        let input = r#"{"shasum":"abc123"}"#;
        let result = rewrite_download_url(input, "http://nora:4000", "hashicorp", "aws", "5.0.0");
        assert_eq!(result, input);
    }

    #[test]
    fn test_rewrite_download_url_invalid_json() {
        let input = "not json";
        let result = rewrite_download_url(input, "http://nora:4000", "hashicorp", "aws", "5.0.0");
        assert_eq!(result, input);
    }

    #[test]
    fn test_safe_path() {
        assert!(is_safe_path("hashicorp/aws/5.0.0/provider.zip"));
        assert!(!is_safe_path("../../etc/passwd"));
        assert!(!is_safe_path("/absolute/path"));
    }

    #[test]
    fn test_rewrite_module_source_url_http() {
        let result = rewrite_module_source_url(
            "https://codeload.github.com/hashicorp/terraform-aws-consul/tar.gz/v0.1.0",
            "http://nora:4000",
            "hashicorp",
            "consul",
            "aws",
            "0.1.0",
        );
        assert_eq!(
            result,
            "http://nora:4000/terraform/v1/modules/download/hashicorp/consul/aws/0.1.0/source?archive=tar.gz"
        );
        assert!(!result.contains("github.com"), "upstream URL must not leak");
    }

    #[test]
    fn test_rewrite_module_source_url_git_rewrite() {
        let git_url = "git::https://example.com/module.git";
        let result = rewrite_module_source_url(
            git_url,
            "http://nora:4000",
            "hashicorp",
            "consul",
            "aws",
            "0.1.0",
        );
        // #1209: NORA cannot serve a repository as an archive (it served the repository's web
        // page); the client clones the source itself.
        assert_eq!(result, git_url, "git:: sources pass through unchanged");
    }

    #[test]
    fn test_rewrite_module_source_url_hg_rewrite() {
        let hg_url = "hg::https://example.com/module.hg";
        let result = rewrite_module_source_url(
            hg_url,
            "http://nora:4000",
            "hashicorp",
            "consul",
            "aws",
            "0.1.0",
        );
        assert_eq!(
            result, hg_url,
            "hg:: sources pass through unchanged (#1209)"
        );
    }

    #[test]
    fn test_rewrite_module_source_url_s3_passthrough() {
        let s3_url = "s3::https://bucket.s3.amazonaws.com/module.zip";
        let result = rewrite_module_source_url(
            s3_url,
            "http://nora:4000",
            "hashicorp",
            "consul",
            "aws",
            "0.1.0",
        );
        assert_eq!(result, s3_url, "s3:: URLs should pass through unchanged");
    }

    #[test]
    fn test_strip_nora_internal_fields() {
        let input = serde_json::json!({
            "download_url": "http://nora:4000/terraform/providers/download/test.zip",
            "_nora_upstream_url": "https://releases.hashicorp.com/test.zip",
            "_nora_upstream_shasums_url": "https://releases.hashicorp.com/SHA256SUMS",
            "_nora_upstream_shasums_sig_url": "https://releases.hashicorp.com/SHA256SUMS.sig",
            "shasum": "abc123"
        });
        let stripped = strip_nora_internal_fields(input.to_string().as_bytes());
        let json: serde_json::Value = serde_json::from_slice(&stripped).unwrap();
        assert!(
            json.get("download_url").is_some(),
            "download_url must remain"
        );
        assert!(json.get("shasum").is_some(), "shasum must remain");
        assert!(
            json.get("_nora_upstream_url").is_none(),
            "_nora_upstream_url must be stripped"
        );
        assert!(
            json.get("_nora_upstream_shasums_url").is_none(),
            "shasums must be stripped"
        );
        assert!(
            json.get("_nora_upstream_shasums_sig_url").is_none(),
            "sig must be stripped"
        );
    }

    #[test]
    fn test_strip_nora_internal_fields_invalid_json() {
        let input = b"not json at all";
        let result = strip_nora_internal_fields(input);
        assert_eq!(result, input, "invalid JSON must pass through unchanged");
    }

    #[test]
    fn test_strip_vcs_prefix() {
        assert_eq!(
            strip_vcs_prefix("git::https://example.com"),
            ("git::", "https://example.com")
        );
        assert_eq!(
            strip_vcs_prefix("hg::https://example.com"),
            ("hg::", "https://example.com")
        );
        assert_eq!(
            strip_vcs_prefix("https://example.com"),
            ("", "https://example.com")
        );
        assert_eq!(strip_vcs_prefix("./local/path"), ("", "./local/path"));
        assert_eq!(
            strip_vcs_prefix("s3::https://bucket.s3.amazonaws.com/mod.zip"),
            ("", "s3::https://bucket.s3.amazonaws.com/mod.zip")
        );
    }

    // ── Network Mirror Protocol reshape (#801) ──

    #[test]
    fn test_build_mirror_index() {
        let versions = serde_json::json!({
            "versions": [
                {"version": "3.2.3", "protocols": ["5.0"], "platforms": [{"os": "linux", "arch": "amd64"}]},
                {"version": "3.2.2", "platforms": []}
            ]
        });
        let mirror = build_mirror_index(&versions);
        let obj = mirror.get("versions").and_then(|v| v.as_object()).unwrap();
        assert!(obj.contains_key("3.2.3"), "version must be a key");
        assert!(obj.contains_key("3.2.2"));
        // Each value is an empty object per the mirror protocol.
        assert!(obj["3.2.3"].as_object().unwrap().is_empty());
    }

    #[test]
    fn test_build_mirror_index_empty() {
        let mirror = build_mirror_index(&serde_json::json!({"versions": []}));
        assert_eq!(mirror, serde_json::json!({"versions": {}}));
        // Malformed input → empty versions, never a panic.
        let mirror2 = build_mirror_index(&serde_json::json!({"nope": 1}));
        assert_eq!(mirror2, serde_json::json!({"versions": {}}));
    }

    #[test]
    fn test_extract_platforms() {
        let versions = serde_json::json!({
            "versions": [
                {"version": "3.2.3", "platforms": [
                    {"os": "linux", "arch": "amd64"},
                    {"os": "darwin", "arch": "arm64"}
                ]},
                {"version": "3.2.2", "platforms": [{"os": "windows", "arch": "amd64"}]}
            ]
        });
        let mut p = extract_platforms(&versions, "3.2.3");
        p.sort();
        assert_eq!(
            p,
            vec![
                ("darwin".to_string(), "arm64".to_string()),
                ("linux".to_string(), "amd64".to_string())
            ]
        );
        // Unknown version → no platforms (→ handler returns 404).
        assert!(extract_platforms(&versions, "9.9.9").is_empty());
    }

    // ========================================================================
    // URL-rewrite systematic tests (#387)
    // ========================================================================

    /// Rewrite all three URL fields: download_url, shasums_url, shasums_signature_url (#387).
    #[test]
    fn test_rewrite_download_url_all_fields() {
        let input = serde_json::json!({
            "os": "linux",
            "arch": "amd64",
            "download_url": "https://releases.hashicorp.com/terraform-provider-aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip",
            "shasums_url": "https://releases.hashicorp.com/terraform-provider-aws/5.0.0/terraform-provider-aws_5.0.0_SHA256SUMS",
            "shasums_signature_url": "https://releases.hashicorp.com/terraform-provider-aws/5.0.0/terraform-provider-aws_5.0.0_SHA256SUMS.sig",
            "shasum": "abc123"
        });
        let result = rewrite_download_url(
            &input.to_string(),
            "http://nora:4000",
            "hashicorp",
            "aws",
            "5.0.0",
        );
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        // All three URLs must point to NORA
        assert!(
            json["download_url"]
                .as_str()
                .unwrap()
                .starts_with("http://nora:4000/terraform/"),
            "download_url must point to NORA"
        );
        assert!(
            json["shasums_url"]
                .as_str()
                .unwrap()
                .starts_with("http://nora:4000/terraform/"),
            "shasums_url must point to NORA"
        );
        assert!(
            json["shasums_signature_url"]
                .as_str()
                .unwrap()
                .starts_with("http://nora:4000/terraform/"),
            "shasums_signature_url must point to NORA"
        );
        // No upstream leak
        assert!(
            !result.contains("releases.hashicorp.com") || result.contains("_nora_upstream"),
            "upstream URL must only appear in _nora_upstream fields"
        );
        // Upstream URLs preserved in _nora_upstream_* fields
        assert!(json.get("_nora_upstream_url").is_some());
        assert!(json.get("_nora_upstream_shasums_url").is_some());
        assert!(json.get("_nora_upstream_shasums_sig_url").is_some());
    }

    /// Custom upstream (not hashicorp) — URLs still rewritten to NORA (#387).
    #[test]
    fn test_rewrite_download_url_custom_upstream() {
        let input = r#"{"download_url":"https://private.registry.corp/providers/myorg/myprovider/1.0.0/terraform-provider-myprovider_1.0.0_linux_amd64.zip"}"#;
        let result =
            rewrite_download_url(input, "http://nora:4000", "myorg", "myprovider", "1.0.0");
        assert!(
            result.contains(
                "http://nora:4000/terraform/v1/providers/download/myorg/myprovider/1.0.0/"
            ),
            "custom upstream must be rewritten to NORA"
        );
        assert!(
            !result.contains("private.registry.corp") || result.contains("_nora_upstream"),
            "custom upstream must not leak outside _nora_upstream fields"
        );
    }

    /// Base URL with trailing slash must not produce double-slash (#387).
    #[test]
    fn test_rewrite_module_source_url_trailing_slash() {
        let result = rewrite_module_source_url(
            "https://codeload.github.com/hashicorp/terraform-aws-consul/tar.gz/v0.1.0",
            "http://nora:4000/",
            "hashicorp",
            "consul",
            "aws",
            "0.1.0",
        );
        assert!(
            !result.contains("4000//terraform"),
            "trailing slash must not produce double-slash: {result}"
        );
        assert_eq!(
            result,
            "http://nora:4000/terraform/v1/modules/download/hashicorp/consul/aws/0.1.0/source?archive=tar.gz"
        );
    }

    /// #1209: what NORA answers in `X-Terraform-Get` for each kind of source the upstream names.
    /// An archive is proxied with what tells the getter it is one (`archive=`) and its
    /// subdirectory kept; a VCS source, or an HTTP address nothing marks as an archive, passes
    /// through unchanged for the client to fetch itself.
    #[test]
    fn module_source_answer_decision_table() {
        let nora = "http://nora:4000/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source";
        #[rustfmt::skip]
        let rows: [(&str, Option<&str>); 14] = [
            ("https://example.com/m.tar.gz",                 Some("?archive=tar.gz")),
            ("https://example.com/m.tgz",                    Some("?archive=tgz")),
            ("https://example.com/m.zip",                    Some("?archive=zip")),
            ("https://example.com/m.tar.bz2",                Some("?archive=tar.bz2")),
            ("https://example.com/m.tar.xz",                 Some("?archive=tar.xz")),
            ("https://example.com/m.tar",                    Some("?archive=tar")),
            ("https://gitlab.example/api/v4/m/file?archive=tgz", Some("?archive=tgz")),
            ("https://codeload.github.com/a/b/zip/v1",       Some("?archive=zip")),
            ("https://example.com/m.tar.gz//modules/vpc",    Some("//modules/vpc?archive=tar.gz")),
            ("git::https://github.com/a/b?ref=v1",           None),
            ("git::https://example.com/m.tar.gz",            None),
            ("hg::https://example.com/m",                    None),
            ("https://github.com/a/b",                       None),
            ("https://example.com/m.tar.gz.sig",             None),
        ];
        for (source, answer) in rows {
            let got = rewrite_module_source_url(
                source,
                "http://nora:4000",
                "acme",
                "vpc",
                "aws",
                "1.0.0",
            );
            match answer {
                Some(suffix) => assert_eq!(got, format!("{nora}{suffix}"), "{source}"),
                None => assert_eq!(got, source, "{source}"),
            }
        }
    }

    /// #1209: only bytes that open as an archive are served or cached as a module's source.
    #[test]
    fn a_module_source_is_an_archive_by_its_bytes() {
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        #[rustfmt::skip]
        let rows: [(&[u8], bool); 8] = [
            (&[0x1f, 0x8b, 0x08, 0x00],                    true),
            (b"PK\x03\x04rest",                           true),
            (b"PK\x05\x06",                               true),
            (b"BZh91AY",                                   true),
            (&[0xfd, b'7', b'z', b'X', b'Z', 0x00, 0x00], true),
            (&tar,                                         true),
            (b"<!DOCTYPE html><html>",                     false),
            (b"",                                          false),
        ];
        for (bytes, archive) in rows {
            assert_eq!(
                looks_like_archive(bytes),
                archive,
                "{:?}",
                &bytes[..bytes.len().min(8)]
            );
        }
    }

    #[test]
    fn test_rewrite_module_source_url_relative_passthrough() {
        let result = rewrite_module_source_url(
            "./modules/foo",
            "http://nora:4000",
            "hashicorp",
            "consul",
            "aws",
            "0.1.0",
        );
        assert_eq!(
            result, "./modules/foo",
            "relative paths should pass through"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod integration_tests {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    /// A cold miss is "not found" only when the upstream said so: a module download whose
    /// upstream failed (or answered without the source header) is 502, and a mirror version
    /// whose platform metadata failed is 502 rather than a list that leaves the platform out.
    #[tokio::test]
    async fn a_cold_miss_is_404_only_when_the_upstream_said_not_found() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let versions = r#"{"versions":[{"version":"3.2.3","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}"#;
        let upstream = |platform: u16| {
            let versions = versions.to_string();
            async move {
                let server = MockServer::start().await;
                Mock::given(method("GET"))
                    .and(path("/v1/providers/hashicorp/null/versions"))
                    .respond_with(ResponseTemplate::new(200).set_body_string(versions))
                    .mount(&server)
                    .await;
                Mock::given(method("GET"))
                    .respond_with(ResponseTemplate::new(platform))
                    .mount(&server)
                    .await;
                server
            }
        };
        let down = upstream(503).await;
        let missing = upstream(404).await;
        let module = "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download";
        let mirror = "/terraform/registry.terraform.io/hashicorp/null/3.2.3.json";
        for (server, uri, want) in [
            (&down, module, StatusCode::BAD_GATEWAY),
            (&missing, module, StatusCode::NOT_FOUND),
            (&down, mirror, StatusCode::BAD_GATEWAY),
            (&missing, mirror, StatusCode::NOT_FOUND),
        ] {
            let url = server.uri();
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.terraform.enabled = true;
                cfg.terraform.proxy = Some(url);
            });
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), want, "{uri} {}", server.uri());
        }
        let asked = down.received_requests().await.unwrap();
        assert!(asked
            .iter()
            .any(|r| r.url.path().ends_with("/download/linux/amd64")));
        assert!(asked
            .iter()
            .any(|r| r.url.path().ends_with("/0.1.0/download")));
    }

    #[tokio::test]
    async fn test_terraform_disabled_returns_404() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = false;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/.well-known/terraform.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_terraform_service_discovery() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/.well-known/terraform.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json.get("providers.v1").is_some());
        assert!(json.get("modules.v1").is_some());
    }

    #[tokio::test]
    async fn test_terraform_cached_binary() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });

        ctx.state
            .storage
            .put(
                "terraform/download/hashicorp/aws/5.0.0/provider.zip",
                b"zip-binary",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/download/hashicorp/aws/5.0.0/provider.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"zip-binary");
    }

    #[tokio::test]
    async fn test_terraform_unreachable_proxy() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.terraform.proxy_timeout = 1;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/hashicorp/aws/versions",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn test_terraform_invalid_name_rejected() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/../evil/versions",
            "",
        )
        .await;
        assert!(resp.status() == StatusCode::NOT_FOUND || resp.status() == StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_terraform_module_download_rewrites_cached_source_url() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });

        // Seed the source URL metadata (as if module_download had cached it)
        ctx.state
            .storage
            .put(
                "terraform/modules/hashicorp/consul/aws/0.1.0/_source_url",
                b"https://codeload.github.com/hashicorp/terraform-aws-consul/tar.gz/v0.1.0",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        let tf_get = resp
            .headers()
            .get("x-terraform-get")
            .expect("must have x-terraform-get header")
            .to_str()
            .unwrap();

        // Must point through NORA, not upstream
        assert!(
            tf_get.contains("/terraform/v1/modules/download/"),
            "X-Terraform-Get must point through NORA, got: {}",
            tf_get
        );
        assert!(
            !tf_get.contains("github.com"),
            "X-Terraform-Get must not leak upstream URL, got: {}",
            tf_get
        );
    }

    /// An upstream answering the module download with `X-Terraform-Get: <value>` at
    /// `/v1/modules/acme/vpc/aws/1.0.0/download`, serving `archive` at `/m.tar.gz`.
    async fn module_upstream(
        source: impl Fn(&str) -> String,
        archive: Vec<u8>,
    ) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/modules/acme/vpc/aws/1.0.0/download"))
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header("x-terraform-get", source(&server.uri()).as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/m.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(archive))
            .mount(&server)
            .await;
        server
    }

    const MODULE_DL: &str = "/terraform/v1/modules/acme/vpc/aws/1.0.0/download";
    const SOURCE_KEY: &str = "terraform/modules/acme/vpc/aws/1.0.0/source.tar.gz";

    fn tf_ctx(url: String) -> crate::test_helpers::TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(url);
            cfg.terraform.proxy_timeout = 2;
        })
    }

    /// #1209: a git source is answered as the upstream named it; NORA stores no source URL for it.
    #[tokio::test]
    async fn a_git_module_source_is_passed_through() {
        let git = "git::https://github.com/acme/terraform-aws-vpc?ref=v1.0.0";
        let server = module_upstream(|_| git.to_string(), Vec::new()).await;
        let ctx = tf_ctx(server.uri());
        let holders = ctx.state.storage.holders();
        let resp = send(&ctx.app, Method::GET, MODULE_DL, "").await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(resp.headers().get("x-terraform-get").unwrap(), git);
        crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx
            .state
            .storage
            .get("terraform/modules/acme/vpc/aws/1.0.0/_source_url")
            .await
            .is_err());
    }

    /// #1209: an archive source is proxied with `archive=` so the getter unpacks it, and its
    /// bytes are served as the upstream sent them.
    #[tokio::test]
    async fn an_archive_module_source_is_proxied_as_an_archive() {
        let archive = vec![0x1f, 0x8b, 0x08, 0x00, 1, 2, 3];
        let server = module_upstream(|uri| format!("{uri}/m.tar.gz"), archive.clone()).await;
        let ctx = tf_ctx(server.uri());
        let resp = send(&ctx.app, Method::GET, MODULE_DL, "").await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let get = resp
            .headers()
            .get("x-terraform-get")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            get.ends_with(
                "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source?archive=tar.gz"
            ),
            "{get}"
        );
        let path = &get[get.find("/terraform/").unwrap()..];
        let mut resp = send(&ctx.app, Method::GET, path, "").await;
        for _ in 0..20 {
            if resp.status() == StatusCode::OK {
                break;
            }
            // the source URL is stored in the background
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            resp = send(&ctx.app, Method::GET, path, "").await;
        }
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), archive.as_slice());
    }

    /// #1209: an archive source with a `//subdir`: the client is told the subdirectory, and NORA
    /// fetches the archive itself, without it.
    #[tokio::test]
    async fn an_archive_source_with_a_subdirectory_is_fetched_without_it() {
        let archive = vec![0x1f, 0x8b, 0x08, 0x00, 9];
        let server = module_upstream(
            |uri| format!("{uri}/m.tar.gz//modules/vpc"),
            archive.clone(),
        )
        .await;
        let ctx = tf_ctx(server.uri());
        let resp = send(&ctx.app, Method::GET, MODULE_DL, "").await;
        let get = resp
            .headers()
            .get("x-terraform-get")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            get.ends_with("/source//modules/vpc?archive=tar.gz"),
            "{get}"
        );
        // go-getter asks for the source without the subdirectory
        let path = "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source?archive=tar.gz";
        let mut resp = send(&ctx.app, Method::GET, path, "").await;
        for _ in 0..20 {
            if resp.status() == StatusCode::OK {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            resp = send(&ctx.app, Method::GET, path, "").await;
        }
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), archive.as_slice());
    }

    /// An upstream for `selectel/selectel 9.3.2` whose files live off releases.hashicorp.com
    /// (`/gh/...`, as on GitHub releases): the version list, the linux_amd64 download metadata
    /// and the zip, SHA256SUMS and signature it names.
    async fn provider_upstream() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let files = format!("{}/gh/v9.3.2", server.uri());
        let stem = "terraform-provider-selectel_9.3.2";
        Mock::given(method("GET"))
            .and(path("/v1/providers/selectel/selectel/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "versions": [
                    {"version": "9.0.0", "protocols": ["5.0"],
                        "platforms": [{"os": "freebsd", "arch": "arm"}]},
                    {"version": "9.3.2", "protocols": ["5.0"],
                        "platforms": [{"os": "linux", "arch": "amd64"}]}
                ]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/providers/selectel/selectel/9.3.2/download/linux/amd64",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "os": "linux", "arch": "amd64", "filename": format!("{stem}_linux_amd64.zip"),
                "download_url": format!("{files}/{stem}_linux_amd64.zip"),
                "shasums_url": format!("{files}/{stem}_SHA256SUMS"),
                "shasums_signature_url": format!("{files}/{stem}_SHA256SUMS.sig"),
                "shasum": "abc"
            })))
            .mount(&server)
            .await;
        for (file, body) in [
            (format!("{stem}_linux_amd64.zip"), b"zip".to_vec()),
            (format!("{stem}_SHA256SUMS"), b"sums".to_vec()),
            (format!("{stem}_SHA256SUMS.sig"), b"sig".to_vec()),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/gh/v9.3.2/{file}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .mount(&server)
                .await;
        }
        server
    }

    /// #1150: a provider file asked for before its download metadata is stored (the background
    /// write had not landed, another replica answered the metadata, or it was evicted) comes from
    /// where the upstream's metadata says, not from a releases.hashicorp.com guess.
    #[tokio::test]
    async fn a_provider_file_without_stored_metadata_comes_from_where_the_upstream_says() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        let base = "/terraform/v1/providers/download/selectel/selectel/9.3.2/terraform-provider-selectel_9.3.2";
        for (suffix, body) in [
            ("_linux_amd64.zip", &b"zip"[..]),
            ("_SHA256SUMS", &b"sums"[..]),
            ("_SHA256SUMS.sig", &b"sig"[..]),
        ] {
            let resp = send(&ctx.app, Method::GET, &format!("{base}{suffix}"), "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{suffix}");
            assert_eq!(body_bytes(resp).await.as_ref(), body, "{suffix}");
        }
    }

    /// #1150: metadata fetched for a file is stored like the download metadata handlers store it,
    /// so the next file of the release does not ask the upstream again.
    #[tokio::test]
    async fn metadata_fetched_for_a_file_is_stored() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        let zip = "/terraform/v1/providers/download/selectel/selectel/9.3.2/terraform-provider-selectel_9.3.2_linux_amd64.zip";
        assert_eq!(
            send(&ctx.app, Method::GET, zip, "").await.status(),
            StatusCode::OK
        );
        let key = "terraform/providers/selectel/selectel/9.3.2/linux_amd64.json";
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while ctx.state.storage.get(key).await.is_err() {
            assert!(std::time::Instant::now() < deadline, "{key} never stored");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let stored: serde_json::Value =
            serde_json::from_slice(&ctx.state.storage.get(key).await.unwrap()).unwrap();
        assert!(stored["_nora_upstream_url"]
            .as_str()
            .unwrap()
            .ends_with("/gh/v9.3.2/terraform-provider-selectel_9.3.2_linux_amd64.zip"));
    }

    /// #1150: with no metadata from the upstream either, nothing is guessed: the client gets the
    /// upstream's answer, not a file fetched from a host the upstream never named.
    #[tokio::test]
    async fn a_provider_file_the_upstream_does_not_know_is_not_guessed() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/download/selectel/selectel/9.3.2/terraform-provider-selectel_9.3.2_windows_arm64.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let asked: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(
            asked,
            ["/v1/providers/selectel/selectel/9.3.2/download/windows/arm64"],
            "the upstream is asked for the metadata, and nothing else is fetched"
        );
    }

    /// #1150: the platform read off a file name goes into the upstream's metadata URL only when it
    /// is a plain name: anything else is not asked for. A file name with characters no provider
    /// file has is a bad request, as any other part of the path that is not a name.
    #[tokio::test]
    async fn a_platform_that_is_not_a_name_is_not_asked_for() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        let base = "/terraform/v1/providers/download/selectel/selectel/9.3.2";
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("{base}/terraform-provider-selectel_9.3.2_linux%3Fx=1_amd64.zip"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        // `+` is in a file name (a version may hold it) but not in a platform.
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("{base}/terraform-provider-selectel_9.3.2_linux_am+d64.zip"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// The upstream's version list and download metadata are asked for only under plain names,
    /// whichever handler asks: a namespace, type or version that is not one is not sent.
    #[tokio::test]
    async fn the_upstream_is_asked_only_under_plain_names() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        let linux = ("linux".to_string(), "amd64".to_string());
        for (ns, ptype, ver) in [
            ("sel\tectel", "selectel", "9.3.2"),
            ("selectel", "sel\nectel", "9.3.2"),
            ("selectel", "selectel", "9.3.2?x"),
        ] {
            assert!(matches!(
                super::upstream_download_meta(&ctx.state, ns, ptype, ver, &linux).await,
                Err(super::ProxyError::NotFound)
            ));
            assert!(matches!(
                super::upstream_platform(&ctx.state, ns, ptype, ver).await,
                Err(super::ProxyError::NotFound)
            ));
        }
        let asked = asked(&server).await;
        assert!(asked.is_empty(), "upstream asked {asked:?}");
    }

    /// The paths the upstream behind `provider_upstream` was asked for.
    async fn asked(server: &wiremock::MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.to_string())
            .collect()
    }

    /// A provider file is fetched only under the name the upstream's metadata gives it: a name the
    /// metadata does not give is not fetched, even when its platform suffix matches a platform the
    /// upstream knows, so the archive is not served or stored under another name.
    #[tokio::test]
    async fn a_file_name_the_metadata_does_not_give_is_not_fetched() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        for name in [
            "nonexistent_linux_amd64.zip",
            "nonexistent_SHA256SUMS",
            "nonexistent_SHA256SUMS.sig",
            "terraform-provider-selectel_9.3.2_SHA512SUMS",
        ] {
            let resp = send(
                &ctx.app,
                Method::GET,
                &format!("/terraform/v1/providers/download/selectel/selectel/9.3.2/{name}"),
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{name}");
        }
        let fetched: Vec<String> = asked(&server)
            .await
            .into_iter()
            .filter(|u| u.contains("/gh/"))
            .collect();
        assert!(
            fetched.is_empty(),
            "files fetched for names the metadata does not give: {fetched:?}"
        );
        // Control: the names the metadata gives are fetched.
        let stem = "/terraform/v1/providers/download/selectel/selectel/9.3.2/terraform-provider-selectel_9.3.2";
        for suffix in ["_linux_amd64.zip", "_SHA256SUMS", "_SHA256SUMS.sig"] {
            let resp = send(&ctx.app, Method::GET, &format!("{stem}{suffix}"), "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{suffix}");
        }
    }

    /// The name a provider file is asked for under is the last segment of the path of the URL its
    /// metadata gives, decoded as the request path is: a query (a signed download link) or a
    /// fragment on that URL is not part of the name, and the query goes to the upstream with the
    /// request for the file.
    #[tokio::test]
    async fn a_file_url_with_a_query_or_an_encoded_name_is_fetched_under_its_path_name() {
        use wiremock::matchers::{method, path, path_regex, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::builder().start().await;
        let files = format!("{}/gh/v9.3.2", server.uri());
        let stem = "terraform-provider-selectel_9.3.2";
        Mock::given(method("GET"))
            .and(path("/v1/providers/selectel/selectel/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "versions": [{"version": "9.3.2", "protocols": ["5.0"],
                    "platforms": [{"os": "linux", "arch": "amd64"}]}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/providers/selectel/selectel/9.3.2/download/linux/amd64",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "os": "linux", "arch": "amd64", "filename": format!("{stem}_linux_amd64.zip"),
                "download_url": format!("{files}/{stem}_linux_amd64.zip?token=abc"),
                "shasums_url": format!("{files}/terraform-provider-selectel%5F9.3.2_SHA256SUMS"),
                "shasums_signature_url": format!("{files}/{stem}_SHA256SUMS.sig#sig"),
                "shasum": "abc"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/gh/v9.3.2/{stem}_linux_amd64.zip")))
            .and(query_param("token", "abc"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"zip".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/gh/v9\.3\.2/terraform-provider-selectel(_|%5F)9\.3\.2_SHA256SUMS$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"sums".to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/gh/v9.3.2/{stem}_SHA256SUMS.sig")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"sig".to_vec()))
            .mount(&server)
            .await;
        let ctx = tf_ctx(server.uri());
        let base = "/terraform/v1/providers/download/selectel/selectel/9.3.2";
        for (file, body) in [
            (format!("{stem}_linux_amd64.zip?token=abc"), &b"zip"[..]),
            (format!("{stem}_SHA256SUMS"), &b"sums"[..]),
            (format!("{stem}_SHA256SUMS.sig"), &b"sig"[..]),
        ] {
            let resp = send(&ctx.app, Method::GET, &format!("{base}/{file}"), "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{file}");
            assert_eq!(body_bytes(resp).await.as_ref(), body, "{file}");
        }
        // The query is no part of the name: a name ending in it is not given.
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("{base}/{stem}_linux_amd64.zip%3Ftoken=abc"),
            "",
        )
        .await;
        assert_ne!(resp.status(), StatusCode::OK);
    }

    /// An upstream for `selectel/selectel 9.3.2` whose file URLs carry a query or a fragment with
    /// `/` in it (signed download links): the file is served only when that query reaches it.
    async fn signed_link_upstream() -> wiremock::MockServer {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::builder().start().await;
        let files = format!("{}/gh/v9.3.2", server.uri());
        let stem = "terraform-provider-selectel_9.3.2";
        Mock::given(method("GET"))
            .and(path("/v1/providers/selectel/selectel/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "versions": [{"version": "9.3.2", "protocols": ["5.0"],
                    "platforms": [{"os": "linux", "arch": "amd64"}]}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/providers/selectel/selectel/9.3.2/download/linux/amd64",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "os": "linux", "arch": "amd64", "filename": format!("{stem}_linux_amd64.zip"),
                "download_url": format!("{files}/{stem}_linux_amd64.zip?token=a/b"),
                "shasums_url": format!("{files}/{stem}_SHA256SUMS?sig=x/y"),
                "shasums_signature_url": format!("{files}/{stem}_SHA256SUMS.sig#part/two"),
                "shasum": "abc"
            })))
            .mount(&server)
            .await;
        for (file, query, body) in [
            (
                format!("{stem}_linux_amd64.zip"),
                Some(("token", "a/b")),
                &b"zip"[..],
            ),
            (
                format!("{stem}_SHA256SUMS"),
                Some(("sig", "x/y")),
                &b"sums"[..],
            ),
            (format!("{stem}_SHA256SUMS.sig"), None, &b"sig"[..]),
        ] {
            let mock = Mock::given(method("GET")).and(path(format!("/gh/v9.3.2/{file}")));
            let mock = match query {
                Some((k, v)) => mock.and(query_param(k, v)),
                None => mock,
            };
            mock.respond_with(ResponseTemplate::new(200).set_body_bytes(body.to_vec()))
                .mount(&server)
                .await;
        }
        server
    }

    /// The part of a URL NORA answered that a client sends back to NORA: from `/terraform/` on.
    fn nora_request_target(url: &str) -> String {
        let at = url
            .find("/terraform/")
            .unwrap_or_else(|| panic!("not a NORA URL: {url}"));
        url[at..].to_string()
    }

    /// A client that follows the file URLs NORA answers gets each file, also when the upstream's
    /// URL carries a query or a fragment with `/` in it: NORA's link names the file by the path of
    /// the upstream's URL, and the upstream is asked with the query it gave. Both answers that
    /// hand out file URLs are followed: the download metadata and the network mirror's version.
    #[tokio::test]
    async fn a_client_following_the_answered_urls_gets_files_whose_query_holds_a_slash() {
        let stem = "terraform-provider-selectel_9.3.2";
        let server = signed_link_upstream().await;
        let ctx = tf_ctx(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/selectel/selectel/9.3.2/download/linux/amd64",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let meta: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        for (field, name, body) in [
            (
                "download_url",
                format!("{stem}_linux_amd64.zip"),
                &b"zip"[..],
            ),
            ("shasums_url", format!("{stem}_SHA256SUMS"), &b"sums"[..]),
            (
                "shasums_signature_url",
                format!("{stem}_SHA256SUMS.sig"),
                &b"sig"[..],
            ),
        ] {
            let url = meta[field].as_str().unwrap();
            let target = nora_request_target(url);
            let resp = send(&ctx.app, Method::GET, &target, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{field}: {url}");
            assert_eq!(body_bytes(resp).await.as_ref(), body, "{field}: {url}");
            // The link names the file as the upstream's URL path does.
            let path = target.split(['?', '#']).next().unwrap();
            assert!(path.ends_with(&format!("/{name}")), "{field}: {url}");
        }

        // The network mirror lists the same archive link, on a cold cache.
        let server = signed_link_upstream().await;
        let ctx = tf_ctx(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/selectel/selectel/9.3.2.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let version: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let url = version["archives"]["linux_amd64"]["url"].as_str().unwrap();
        let resp = send(&ctx.app, Method::GET, &nora_request_target(url), "").await;
        assert_eq!(resp.status(), StatusCode::OK, "mirror archive: {url}");
        assert_eq!(body_bytes(resp).await.as_ref(), b"zip");
    }

    /// Download metadata a NORA release before this one stored for such a URL named the archive by
    /// whatever followed the last `/` of the whole URL; a client holding that link still gets the
    /// archive, from the upstream's URL with its query.
    #[tokio::test]
    async fn a_link_from_metadata_stored_by_an_earlier_release_still_gets_its_file() {
        let stem = "terraform-provider-selectel_9.3.2";
        let server = signed_link_upstream().await;
        let ctx = tf_ctx(server.uri());
        let files = format!("{}/gh/v9.3.2", server.uri());
        let base = "http://localhost:4000/terraform/v1/providers/download/selectel/selectel/9.3.2";
        let stored = serde_json::json!({
            "os": "linux", "arch": "amd64", "filename": format!("{stem}_linux_amd64.zip"),
            "download_url": format!("{base}/b"),
            "_nora_upstream_url": format!("{files}/{stem}_linux_amd64.zip?token=a/b"),
            "shasums_url": format!("{base}/y"),
            "_nora_upstream_shasums_url": format!("{files}/{stem}_SHA256SUMS?sig=x/y"),
            "shasum": "abc"
        });
        ctx.state
            .storage
            .put(
                "terraform/providers/selectel/selectel/9.3.2/linux_amd64.json",
                serde_json::to_vec(&stored).unwrap().as_slice(),
            )
            .await
            .unwrap();
        for (name, body) in [("b", &b"zip"[..]), ("y", &b"sums"[..])] {
            let resp = send(
                &ctx.app,
                Method::GET,
                &format!("/terraform/v1/providers/download/selectel/selectel/9.3.2/{name}"),
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK, "{name}");
            assert_eq!(body_bytes(resp).await.as_ref(), body, "{name}");
        }
    }

    /// A blocklist rule holds for a provider asked for under a name the URL parser folds into the
    /// blocked one (a tab inside the namespace): curation and the upstream request see one name.
    #[tokio::test]
    async fn a_blocked_provider_is_not_fetched_under_a_name_the_url_parser_folds() {
        let server = provider_upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "terraform", "name": "selectel/selectel", "version": "*", "reason": "r"}]}"#,
        )
        .unwrap();
        let uri = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.terraform.proxy_timeout = 2;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        let file = "9.3.2/terraform-provider-selectel_9.3.2_linux_amd64.zip";
        // Control: the rule blocks the file under the provider's own name.
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/terraform/v1/providers/download/selectel/selectel/{file}"),
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "control");
        assert!(asked(&server).await.is_empty(), "control");
        for (ns, ptype) in [
            ("sel%09ectel", "selectel"),
            ("selectel", "sel%0Aectel"),
            ("selectel%0D", "selectel"),
        ] {
            let resp = send(
                &ctx.app,
                Method::GET,
                &format!("/terraform/v1/providers/download/{ns}/{ptype}/{file}"),
                "",
            )
            .await;
            let status = resp.status();
            assert!(
                status == StatusCode::BAD_REQUEST,
                "{ns}/{ptype}: status {status}, body {:?}",
                String::from_utf8_lossy(&body_bytes(resp).await)
            );
        }
        let asked = asked(&server).await;
        assert!(asked.is_empty(), "upstream asked {asked:?}");
    }

    /// An internal provider asked for under a name the URL parser folds into it is not asked of
    /// the upstream: its name does not leave NORA (#68), with or without the upstream's credentials.
    #[tokio::test]
    async fn an_internal_provider_is_not_asked_for_under_a_name_the_url_parser_folds() {
        let server = provider_upstream().await;
        let uri = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.terraform.proxy_timeout = 2;
            cfg.curation.internal_namespaces = vec!["selectel/**".to_string()];
        });
        let file = "9.3.2/terraform-provider-selectel_9.3.2_linux_amd64.zip";
        // Control: the provider's own name is refused by namespace isolation.
        let resp = send(
            &ctx.app,
            Method::GET,
            &format!("/terraform/v1/providers/download/selectel/selectel/{file}"),
            "",
        )
        .await;
        assert_ne!(resp.status(), StatusCode::OK, "control");
        for path in [
            format!("/terraform/v1/providers/download/sel%09ectel/selectel/{file}"),
            format!("/terraform/v1/providers/download/selectel/se%0Alectel/{file}"),
        ] {
            let resp = send(&ctx.app, Method::GET, &path, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
        }
        let asked = asked(&server).await;
        assert!(asked.is_empty(), "upstream asked {asked:?}");
    }

    /// No part of a provider file's path reaches the upstream unless it is a plain name (version:
    /// a plain version): a query, a fragment, a control character, an encoded slash or dot, a
    /// path step are a bad request, as in the other Terraform handlers, and nothing is asked.
    #[tokio::test]
    async fn a_download_path_part_that_is_not_a_name_is_not_asked_for() {
        let server = provider_upstream().await;
        let ctx = tf_ctx(server.uri());
        let file = "terraform-provider-selectel_9.3.2_linux_amd64.zip";
        let paths = [
            format!("selectel/selectel/9.3.2%3Fx/{file}"),
            format!("selectel/selectel/9.3.2%23x/{file}"),
            format!("selectel/selectel/9.3.2%09/{file}"),
            format!("selectel%3Fx/selectel/9.3.2/{file}"),
            format!("selectel/selectel%23x/9.3.2/{file}"),
            format!("selectel%20/selectel/9.3.2/{file}"),
            format!("selectel/selectel/9.3.2/{file}%3Fx"),
            format!("selectel/selectel/9.3.2/%09{file}"),
            format!("selectel/selectel/9.3.2/x%2F{file}"),
            format!("sel%2Fectel/selectel/9.3.2/{file}"),
            format!("%252e%252e/selectel/9.3.2/{file}"),
            format!("selectel/%2e%2e/9.3.2/{file}"),
            format!("selectel/selectel/%2e%2e/{file}"),
            "selectel/selectel/9.3.2/..".to_string(),
        ];
        for path in &paths {
            let resp = send(
                &ctx.app,
                Method::GET,
                &format!("/terraform/v1/providers/download/{path}"),
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{path}");
        }
        let asked = asked(&server).await;
        assert!(asked.is_empty(), "upstream asked {asked:?}");
    }

    /// A module source URL resolved from the upstream on a miss is stored, so the next request
    /// for the source does not ask the upstream's download endpoint again.
    #[tokio::test]
    async fn a_module_source_url_resolved_on_a_miss_is_stored() {
        let archive = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
        let server = module_upstream(|uri| format!("{uri}/m.tar.gz"), archive).await;
        let ctx = tf_ctx(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let key = "terraform/modules/acme/vpc/aws/1.0.0/_source_url";
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while ctx.state.storage.get(key).await.is_err() {
            assert!(std::time::Instant::now() < deadline, "{key} never stored");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            ctx.state.storage.get(key).await.unwrap().as_ref(),
            format!("{}/m.tar.gz", server.uri()).as_bytes()
        );
    }

    /// #1150: a module source asked for before its source URL is stored is resolved by asking the
    /// upstream's download endpoint again, as the module download does.
    #[tokio::test]
    async fn a_module_source_without_a_stored_url_asks_the_upstream() {
        let archive = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3];
        let server = module_upstream(|uri| format!("{uri}/m.tar.gz"), archive.clone()).await;
        let ctx = tf_ctx(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), archive.as_slice());
    }

    /// #1150: a source resolved from the upstream on a miss is followed only when it names an
    /// archive, as the download stores only those: a repository page is not fetched.
    #[tokio::test]
    async fn a_module_source_resolved_on_a_miss_is_followed_only_to_an_archive() {
        let server = module_upstream(|uri| format!("{uri}/acme/vpc"), Vec::new()).await;
        let ctx = tf_ctx(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let asked: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(asked, ["/v1/modules/acme/vpc/aws/1.0.0/download"]);
    }

    /// A module source asked for before its source URL is stored, whose upstream answers the
    /// download without the source header, is a failed upstream (502), as the module download
    /// answers it: not "not found", which a client would take for a missing module.
    #[tokio::test]
    async fn a_module_source_whose_upstream_names_no_source_is_a_failed_upstream() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/modules/acme/vpc/aws/1.0.0/download"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let ctx = tf_ctx(server.uri());
        // Control: the module download answers the same upstream answer with 502.
        let resp = send(&ctx.app, Method::GET, MODULE_DL, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "control");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// #1209: what the source URL answers is served and cached only when it is an archive: a web
    /// page (a repository's) is a 502 and is not cached as the module.
    #[tokio::test]
    async fn a_source_that_is_not_an_archive_is_not_served_or_cached() {
        let server = module_upstream(
            |uri| format!("{uri}/m.tar.gz"),
            b"<!DOCTYPE html><html>".to_vec(),
        )
        .await;
        let ctx = tf_ctx(server.uri());
        let holders = ctx.state.storage.holders();
        let resp = send(&ctx.app, Method::GET, MODULE_DL, "").await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        // No wait for the download's background write: the source resolves without it (#1150).
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
        assert!(ctx.state.storage.get(SOURCE_KEY).await.is_err());
    }

    /// #1209: a source URL an older release stored for a git source (the repository address,
    /// prefix stripped) names no archive: the module download asks the upstream again instead
    /// of pointing the client at it.
    #[tokio::test]
    async fn a_stored_source_url_that_names_no_archive_is_asked_again() {
        let git = "git::https://github.com/acme/terraform-aws-vpc?ref=v1.0.0";
        let server = module_upstream(|_| git.to_string(), Vec::new()).await;
        let ctx = tf_ctx(server.uri());
        ctx.state
            .storage
            .put(
                "terraform/modules/acme/vpc/aws/1.0.0/_source_url",
                b"https://github.com/acme/terraform-aws-vpc?ref=v1.0.0",
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, MODULE_DL, "").await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(resp.headers().get("x-terraform-get").unwrap(), git);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// A module with no stored source address asks the upstream's download endpoint again
    /// (#1150; unreachable here: 502); a store that cannot read the address is a retryable 503,
    /// not "no such module".
    #[tokio::test]
    async fn an_unreadable_source_url_is_503_and_a_missing_one_asks_the_upstream() {
        let (storage, outage) = crate::test_helpers::outage_storage();
        let ctx =
            crate::test_helpers::create_test_context_with_storage_and_config(storage, |cfg| {
                cfg.terraform.enabled = true;
                cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string());
            });
        let path = "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source";
        let missing = send(&ctx.app, Method::GET, path, "").await;
        assert_eq!(missing.status(), StatusCode::BAD_GATEWAY);

        ctx.state
            .storage
            .put(
                "terraform/modules/acme/vpc/aws/1.0.0/_source_url",
                b"http://127.0.0.1:1/m.tar.gz",
            )
            .await
            .unwrap();
        outage.fail_reads_of("/_source_url");
        let unreadable = send(&ctx.app, Method::GET, path, "").await;
        assert_eq!(unreadable.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn test_terraform_module_source_from_cache() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });

        // Seed cached module source tarball
        ctx.state
            .storage
            .put(
                "terraform/modules/hashicorp/consul/aws/0.1.0/source.tar.gz",
                b"fake-tarball-content",
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/hashicorp/consul/aws/0.1.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        assert_eq!(&body[..], b"fake-tarball-content");
    }

    #[tokio::test]
    async fn test_terraform_curation_enforce_blocks() {
        use crate::test_helpers::send_with_headers;

        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        let blocklist = serde_json::json!({
            "version": 1,
            "rules": [{"registry": "terraform", "name": "evilcorp/backdoor", "version": "*", "reason": "compromised"}]
        });
        std::fs::write(&blocklist_path, serde_json::to_string(&blocklist).unwrap()).unwrap();

        let bl_path = blocklist_path.to_str().unwrap().to_string();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.terraform.proxy_timeout = 1;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bl_path);
        });

        // Curation check happens before proxy fetch, so it should block even without upstream
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/evilcorp/backdoor/1.0.0/download/linux/amd64",
            vec![],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// Stale cache + unreachable upstream + serve_stale=true → 200 with X-Nora-Stale header (#532)
    #[tokio::test]
    async fn test_serve_stale_provider_versions() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.terraform.proxy_timeout = 1;
            cfg.terraform.metadata_ttl = 0; // force TTL expiry
            cfg.terraform.serve_stale = true;
        });

        // Pre-populate cache
        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/aws/versions.json",
                br#"{"versions":[{"version":"5.0.0"}]}"#,
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/hashicorp/aws/versions",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-nora-stale").map(|v| v.as_bytes()),
            Some(b"true".as_ref()),
        );
        let body = body_bytes(resp).await;
        assert!(String::from_utf8_lossy(&body).contains("5.0.0"));
    }

    /// Stale cache + unreachable upstream + serve_stale=false → 502 (#532)
    #[tokio::test]
    async fn test_serve_stale_disabled_returns_502() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.terraform.proxy_timeout = 1;
            cfg.terraform.metadata_ttl = 0;
            cfg.terraform.serve_stale = false;
        });

        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/aws/versions.json",
                br#"{"versions":[{"version":"5.0.0"}]}"#,
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/hashicorp/aws/versions",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(resp.headers().get("x-nora-stale").is_none());
    }

    /// No cache + unreachable upstream → 502 regardless of serve_stale (#532)
    #[tokio::test]
    async fn test_no_cache_upstream_down_returns_502() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string());
            cfg.terraform.proxy_timeout = 1;
            cfg.terraform.serve_stale = true;
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/hashicorp/aws/versions",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    // ── Provider Network Mirror Protocol (#801) ──

    /// index.json (mirror) reshapes the cached versions list into {"versions":{"X":{}}}.
    /// Also proves routing: index.json hits the mirror index handler, not {version_file}.
    #[tokio::test]
    async fn test_mirror_index_from_cache() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/null/versions.json",
                br#"{"versions":[{"version":"3.2.3","platforms":[{"os":"linux","arch":"amd64"}]},{"version":"3.2.2","platforms":[]}]}"#,
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/hashicorp/null/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let versions = json.get("versions").and_then(|v| v.as_object()).unwrap();
        assert!(versions.contains_key("3.2.3"));
        assert!(versions.contains_key("3.2.2"));
        assert!(versions["3.2.3"].as_object().unwrap().is_empty());
    }

    /// {version}.json (mirror) emits archives with the NORA download URL + zh: hash.
    /// url must go through NORA (air-gap); hash is zh:<upstream shasum>.
    #[tokio::test]
    async fn test_mirror_version_archives_from_cache() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/null/versions.json",
                br#"{"versions":[{"version":"3.2.3","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
            )
            .await
            .unwrap();
        // Cached download-metadata already carries the NORA-rewritten download_url.
        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/null/3.2.3/linux_amd64.json",
                br#"{"download_url":"http://localhost:4000/terraform/v1/providers/download/hashicorp/null/3.2.3/terraform-provider-null_3.2.3_linux_amd64.zip","shasum":"deadbeef"}"#,
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/hashicorp/null/3.2.3.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_bytes(resp).await;
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let arch = &json["archives"]["linux_amd64"];
        assert!(
            arch["url"]
                .as_str()
                .unwrap()
                .contains("/terraform/v1/providers/download/"),
            "url must route through NORA, got {arch}"
        );
        assert!(
            !arch["url"]
                .as_str()
                .unwrap()
                .contains("releases.hashicorp.com"),
            "upstream host must not leak"
        );
        assert_eq!(arch["hashes"][0].as_str().unwrap(), "zh:deadbeef");
    }

    /// SEC #2: mirror {version}.json MUST enforce the blocklist (curation parity with
    /// download-meta) — otherwise a mirror client bypasses it via the binary path.
    #[tokio::test]
    async fn test_mirror_version_blocklist_enforced() {
        let blocklist_dir = tempfile::TempDir::new().unwrap();
        let blocklist_path = blocklist_dir.path().join("blocklist.json");
        let blocklist = serde_json::json!({
            "version": 1,
            "rules": [{"registry": "terraform", "name": "evilcorp/backdoor", "version": "*", "reason": "compromised"}]
        });
        std::fs::write(&blocklist_path, serde_json::to_string(&blocklist).unwrap()).unwrap();
        let bl_path = blocklist_path.to_str().unwrap().to_string();

        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(bl_path);
        });
        // Seed versions so the platform list resolves from cache (no upstream needed).
        ctx.state
            .storage
            .put(
                "terraform/providers/evilcorp/backdoor/versions.json",
                br#"{"versions":[{"version":"1.0.0","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
            )
            .await
            .unwrap();

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/evilcorp/backdoor/1.0.0.json",
            "",
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "blocklisted provider must be blocked on the mirror path too"
        );
    }

    /// Internal-namespace providers must never be proxied upstream via the mirror
    /// path either (#68/#733 dependency confusion).
    #[tokio::test]
    async fn test_mirror_internal_namespace_not_proxied() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:1".to_string()); // would 502 if proxied
            cfg.terraform.proxy_timeout = 1;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.internal_namespaces = vec!["internalcorp/**".to_string()];
        });

        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/internalcorp/secret/index.json",
            "",
        )
        .await;
        // Blocked (not proxied): never 200, never a 502 from an upstream attempt.
        assert!(
            resp.status() == StatusCode::FORBIDDEN || resp.status() == StatusCode::NOT_FOUND,
            "internal namespace must be blocked, got {}",
            resp.status()
        );
    }

    /// version_file without a `.json` suffix → 404 (strip guard before validation).
    #[tokio::test]
    async fn test_mirror_version_requires_json_suffix() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/hashicorp/null/3.2.3",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// Feature flag: terraform disabled → mirror routes are not mounted → 404.
    #[tokio::test]
    async fn test_mirror_disabled_returns_404() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = false;
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/hashicorp/null/index.json",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// A cached provider zip resumes: 206 for a satisfiable range, 416 once the
    /// client already holds the whole archive, `Accept-Ranges` on the full 200.
    #[tokio::test]
    async fn test_terraform_provider_binary_range_request() {
        use crate::test_helpers::send_with_headers;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        let zip = b"0123456789";
        ctx.state
            .storage
            .put(
                "terraform/download/hashicorp/null/3.2.1/terraform-provider-null_3.2.1_linux_amd64.zip",
                zip,
            )
            .await
            .unwrap();
        let url =
            "/terraform/v1/providers/download/hashicorp/null/3.2.1/terraform-provider-null_3.2.1_linux_amd64.zip";

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=2-5")], "").await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(&body_bytes(resp).await[..], b"2345");

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=10-")], "").await;
        assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes */10"
        );

        let resp = send(&ctx.app, Method::GET, url, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
        assert_eq!(&body_bytes(resp).await[..], zip);
    }

    /// The module source archive shares the provider binary's ranged serve.
    #[tokio::test]
    async fn test_terraform_module_source_range_request() {
        use crate::test_helpers::send_with_headers;

        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
        });
        ctx.state
            .storage
            .put(
                "terraform/modules/acme/vpc/aws/1.0.0/source.tar.gz",
                b"0123456789",
            )
            .await
            .unwrap();
        let url = "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source";

        let resp =
            send_with_headers(&ctx.app, Method::GET, url, vec![("range", "bytes=2-5")], "").await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            resp.headers()
                .get("content-range")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(&body_bytes(resp).await[..], b"2345");

        let resp = send(&ctx.app, Method::GET, url, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("accept-ranges")
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes"
        );
    }
}

#[cfg(test)]
mod upstream_failure_cases {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const MODULE: &str = "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download";

    fn ctx_for(url: String) -> crate::test_helpers::TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(url);
        })
    }

    /// a module download that answers 2xx without `X-Terraform-Get` broke the protocol
    /// — a failed upstream, 502.
    #[tokio::test]
    async fn module_2xx_without_header_is_502() {
        for code in [200u16, 204] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(code))
                .mount(&server)
                .await;
            let ctx = ctx_for(server.uri());
            let resp = send(&ctx.app, Method::GET, MODULE, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{code}");
        }
    }

    /// a module download whose upstream is unreachable is 502.
    #[tokio::test]
    async fn module_unreachable_is_502() {
        let ctx = ctx_for("http://127.0.0.1:9".into());
        let resp = send(&ctx.app, Method::GET, MODULE, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// one platform described, another failed — 502, not a list that leaves it out.
    #[tokio::test]
    async fn mirror_one_platform_failed_is_502() {
        let versions = r#"{"versions":[{"version":"3.2.3","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"},{"os":"darwin","arch":"arm64"}]}]}"#;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/providers/hashicorp/null/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_string(versions))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/providers/hashicorp/null/3.2.3/download/linux/amd64"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"download_url":"https://releases.example/null_3.2.3_linux_amd64.zip","shasum":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let ctx = ctx_for(server.uri());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/hashicorp/null/3.2.3.json",
            "",
        )
        .await;
        let status = resp.status();
        let body = body_bytes(resp).await;
        assert_eq!(
            status,
            StatusCode::BAD_GATEWAY,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }
}

#[cfg(test)]
mod upstream_failure_edge_cases {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use std::time::Duration;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const MODULE: &str = "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download";
    const MIRROR: &str = "/terraform/registry.terraform.io/hashicorp/null/3.2.3.json";
    const OK_META: &str = r#"{"download_url":"https://releases.example/null.zip","shasum":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#;

    fn ctx_for(url: String) -> crate::test_helpers::TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy_timeout = 1;
            cfg.terraform.proxy = Some(url);
        })
    }

    /// A module download that times out is a failed upstream — 502.
    #[tokio::test]
    async fn module_timeout_is_502() {
        let slow = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(204).set_delay(Duration::from_secs(5)))
            .mount(&slow)
            .await;
        let ctx = ctx_for(slow.uri());
        let resp = send(&ctx.app, Method::GET, MODULE, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// #1202: the module download reports to the `terraform` breaker like every other path. An
    /// open breaker answers 503 with Retry-After without asking the upstream.
    #[tokio::test]
    async fn module_download_behind_an_open_breaker_is_503_and_not_asked() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header("x-terraform-get", "https://example.invalid/m.tar.gz"),
            )
            .expect(0)
            .mount(&upstream)
            .await;
        let url = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy_timeout = 1;
            cfg.terraform.proxy = Some(url);
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.reset_timeout = 3600;
        });
        ctx.state.circuit_breaker.open_for_test("terraform");
        let resp = send(&ctx.app, Method::GET, MODULE, "").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get("retry-after").map(|v| v.as_bytes()),
            Some(b"30".as_slice())
        );
    }

    /// #1202: a failed module download counts toward the breaker, so a dead upstream found by
    /// module downloads alone opens it for the other Terraform paths too.
    #[tokio::test]
    async fn a_failed_module_download_opens_the_breaker() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy_timeout = 1;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".into());
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.failure_threshold = 1;
            cfg.circuit_breaker.reset_timeout = 3600;
        });
        let resp = send(&ctx.app, Method::GET, MODULE, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(ctx.state.circuit_breaker.check("terraform").is_err());
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/hashicorp/null/versions",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// A module upstream answering 400 said "not here" — 404.
    #[tokio::test]
    async fn module_400_is_404() {
        let bad = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&bad)
            .await;
        let ctx = ctx_for(bad.uri());
        let resp = send(&ctx.app, Method::GET, MODULE, "").await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// A failed platform listed BEFORE a 4xx platform and a described one —
    /// still 502; a later 4xx must not erase the earlier failure.
    #[tokio::test]
    async fn mirror_failed_platform_before_a_4xx_one_is_502() {
        let versions = r#"{"versions":[{"version":"3.2.3","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"},{"os":"linux","arch":"arm"},{"os":"darwin","arch":"arm64"}]}]}"#;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/providers/hashicorp/null/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_string(versions))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/providers/hashicorp/null/3.2.3/download/linux/amd64",
            ))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/providers/hashicorp/null/3.2.3/download/linux/arm",
            ))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/v1/providers/hashicorp/null/3.2.3/download/darwin/arm64",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(OK_META))
            .mount(&server)
            .await;
        let ctx = ctx_for(server.uri());
        let resp = send(&ctx.app, Method::GET, MIRROR, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// `versions.json` is cached and fresh, the upstream is now
    /// unreachable — every platform failed with a network error, which is 502, not a
    /// 404 "no platforms".
    #[tokio::test]
    async fn mirror_platform_unreachable_is_502() {
        let versions = r#"{"versions":[{"version":"3.2.3","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}"#;
        let ctx = ctx_for("http://127.0.0.1:9".into());
        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/null/versions.json",
                versions.as_bytes(),
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, MIRROR, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// `versions.json` is cached and the breaker is open: the platform was not described, which
    /// is 502, not a list that leaves it out.
    #[tokio::test]
    async fn mirror_platform_behind_an_open_breaker_is_502() {
        let versions = r#"{"versions":[{"version":"3.2.3","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}"#;
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".into());
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.reset_timeout = 3600;
        });
        ctx.state
            .storage
            .put(
                "terraform/providers/hashicorp/null/versions.json",
                versions.as_bytes(),
            )
            .await
            .unwrap();
        ctx.state.circuit_breaker.open_for_test("terraform");
        let resp = send(&ctx.app, Method::GET, MIRROR, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }

    /// The platform metadata times out — 502.
    #[tokio::test]
    async fn mirror_platform_timeout_is_502() {
        let versions = r#"{"versions":[{"version":"3.2.3","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}"#;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/providers/hashicorp/null/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_string(versions))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(OK_META)
                    .set_delay(Duration::from_secs(5)),
            )
            .mount(&server)
            .await;
        let ctx = ctx_for(server.uri());
        let resp = send(&ctx.app, Method::GET, MIRROR, "").await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
}

/// Terraform names compare as the registry resolves them: Terraform lowercases provider
/// namespaces and types (terraform-registry-address `ParseProviderPart`), and registry.terraform.io
/// answers provider and module paths in any case. So an internal namespace or a rule holds for a
/// request in any case — a module source written `Acme/vpc/aws` is still `acme/**`.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod terraform_names_in_any_case {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream_paths(upstream: &MockServer) -> Vec<String> {
        upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect()
    }

    #[tokio::test]
    async fn an_internal_namespace_isolates_every_case() {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"versions": []})),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        for path in [
            "/terraform/v1/providers/Acme/infra/versions",
            "/terraform/v1/providers/ACME/infra/1.0.0/download/linux/amd64",
            "/terraform/v1/modules/Acme/vpc/aws/versions",
            "/terraform/v1/modules/Acme/vpc/aws/1.0.0/download",
        ] {
            let _ = send(&ctx.app, Method::GET, path, "").await;
        }
        let asked = upstream_paths(&upstream).await;
        assert!(asked.is_empty(), "internal names sent upstream: {asked:?}");
        // Control: the same paths for a public namespace reach the upstream.
        let _ = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/Public/infra/versions",
            "",
        )
        .await;
        let _ = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/Public/vpc/aws/versions",
            "",
        )
        .await;
        assert_eq!(
            upstream_paths(&upstream).await.len(),
            2,
            "public twins reach the upstream"
        );
    }

    // A module download is the module itself: an internal one never reaches the upstream,
    // whatever its case, and the archive is not fetched from a source URL either.
    #[tokio::test]
    async fn an_internal_module_download_never_reaches_upstream() {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header("x-terraform-get", "https://example.invalid/acme-vpc.tar.gz"),
            )
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri.clone());
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        // A source URL left from before the namespace was internal.
        ctx.state
            .storage
            .put(
                "terraform/modules/acme/vpc/aws/1.0.0/_source_url",
                format!("{}/archive.tar.gz", upstream.uri()).as_bytes(),
            )
            .await
            .unwrap();
        for path in [
            "/terraform/v1/modules/acme/vpc/aws/2.0.0/download",
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert!(!resp.status().is_success(), "{path}: {}", resp.status());
        }
        let asked = upstream_paths(&upstream).await;
        assert!(asked.is_empty(), "internal module sent upstream: {asked:?}");
    }

    // A blocklist rule on a module holds for its download and its archive.
    #[tokio::test]
    async fn a_blocked_module_is_refused() {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header("x-terraform-get", "https://example.invalid/evil.tar.gz"),
            )
            .mount(&upstream)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "terraform", "name": "evilcorp/backdoor/aws", "version": "*", "reason": "r"}]}"#,
        )
        .unwrap();
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        ctx.state
            .storage
            .put(
                "terraform/modules/evilcorp/backdoor/aws/1.0.0/source.tar.gz",
                b"TGZ",
            )
            .await
            .unwrap();
        for path in [
            "/terraform/v1/modules/evilcorp/backdoor/aws/1.0.0/download",
            "/terraform/v1/modules/download/evilcorp/backdoor/aws/1.0.0/source",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[tokio::test]
    async fn a_rule_holds_for_every_case() {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&upstream)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "terraform", "name": "HashiCorp/AWS", "version": "*", "reason": "r"}]}"#,
        )
        .unwrap();
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist.to_string_lossy().into_owned());
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/hashicorp/aws/5.0.0/download/linux/amd64",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

/// A module's name and version reach curation whole, in lowercase only, and an internal module
/// is answered from its cache.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod terraform_module_identity_and_cache {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream() -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(204)
                    .insert_header("x-terraform-get", "https://example.invalid/m.tar.gz"),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    fn list(dir: &tempfile::TempDir, file: &str, body: &str) -> String {
        let path = dir.path().join(file);
        std::fs::write(&path, body).unwrap();
        path.to_string_lossy().into_owned()
    }

    // P1 (m2): the module system compares without case like the namespace and the name.
    #[tokio::test]
    async fn a_module_rule_holds_for_every_case_of_every_segment() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = list(
            &dir,
            "blocklist.json",
            r#"{"version": 1, "rules": [{"registry": "terraform", "name": "EvilCorp/Backdoor/AWS", "version": "*", "reason": "r"}]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/evilcorp/backdoor/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // P2 (m3): `my-vpc` and `my_vpc` are two modules; an allowlist entry admits only its own.
    #[tokio::test]
    async fn an_allowlist_entry_admits_only_its_own_module() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let allowlist = list(
            &dir,
            "allowlist.json",
            r#"{"version": 1, "entries": [{"registry": "terraform", "name": "acme/my-vpc/aws", "version": "1.0.0"}]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.allowlist_path = Some(allowlist);
        });
        let other = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/acme/my_vpc/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(other.status(), StatusCode::FORBIDDEN, "a module not listed");
        let listed = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/ACME/My-VPC/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(listed.status(), StatusCode::NO_CONTENT, "the listed module");
    }

    // P3 (m8): curation sees the module's version — a rule on 1.0.0 refuses 1.0.0 and only it.
    #[tokio::test]
    async fn a_version_rule_holds_for_the_download_and_the_archive() {
        let upstream = upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let blocklist = list(
            &dir,
            "blocklist.json",
            r#"{"version": 1, "rules": [{"registry": "terraform", "name": "evilcorp/backdoor/aws", "version": "1.0.0", "reason": "r"}]}"#,
        );
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });
        ctx.state
            .storage
            .put(
                "terraform/modules/evilcorp/backdoor/aws/1.0.0/source.tar.gz",
                b"TGZ",
            )
            .await
            .unwrap();
        for path in [
            "/terraform/v1/modules/evilcorp/backdoor/aws/1.0.0/download",
            "/terraform/v1/modules/download/evilcorp/backdoor/aws/1.0.0/source",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        }
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/evilcorp/backdoor/aws/2.0.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT, "another version");
    }

    // P4 (m7, m7b, m12): an internal module is answered from its cache — the saved source URL
    // and the saved archive — with nothing sent upstream; the pattern names the module whole.
    #[tokio::test]
    async fn an_internal_module_is_served_from_its_cache() {
        let upstream = upstream().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/vpc/aws".to_string()];
        });
        let base = "terraform/modules/acme/vpc/aws/1.0.0";
        ctx.state
            .storage
            .put(
                &format!("{base}/_source_url"),
                b"https://example.invalid/acme-vpc.tar.gz",
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(&format!("{base}/source.tar.gz"), b"TGZ")
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/acme/vpc/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT, "download");
        let get = resp.headers()["x-terraform-get"]
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            get.contains("/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source"),
            "{get}"
        );
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/acme/vpc/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "archive");
        assert_eq!(&body_bytes(resp).await[..], b"TGZ");
        let asked = upstream.received_requests().await.unwrap();
        assert!(asked.is_empty(), "internal module sent upstream: {asked:?}");
    }
}

/// A provider's files (binary, checksums, signature) pass the curation its download metadata
/// passes, since a client can ask for them directly, and an internal provider's files are served
/// only from the cache.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod provider_files_under_curation_and_isolation {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::Method;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Same scenario the diff closed for modules: metadata cached before the namespace became
    // internal still names an upstream URL; the binary download must not follow it.
    #[tokio::test]
    async fn an_internal_provider_binary_never_reaches_upstream() {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ZIP".to_vec()))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        ctx.state
            .storage
            .put(
                "terraform/providers/acme/infra/1.0.0/linux_amd64.json",
                serde_json::json!({"_nora_upstream_url": format!("{}/infra.zip", upstream.uri())})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/download/acme/infra/1.0.0/terraform-provider-infra_1.0.0_linux_amd64.zip",
            "",
        )
        .await;
        let asked = upstream.received_requests().await.unwrap();
        assert!(
            asked.is_empty(),
            "internal provider binary fetched upstream ({}): {:?}",
            resp.status(),
            asked
                .iter()
                .map(|r| r.url.path().to_string())
                .collect::<Vec<_>>()
        );
    }

    const BINARY: &str = "/terraform/v1/providers/download/acme/infra/1.0.0/terraform-provider-infra_1.0.0_linux_amd64.zip";

    // With no metadata cached either, an internal provider's file is an isolation refusal, not
    // a guess at a public download URL.
    #[tokio::test]
    async fn an_internal_provider_without_metadata_is_refused() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        let resp = send(&ctx.app, Method::GET, BINARY, "").await;
        assert_eq!(resp.status(), axum::http::StatusCode::FORBIDDEN);
    }

    // An internal provider's cached file is served.
    #[tokio::test]
    async fn an_internal_provider_is_served_from_its_cache() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        ctx.state
            .storage
            .put(
                "terraform/download/acme/infra/1.0.0/terraform-provider-infra_1.0.0_linux_amd64.zip",
                b"ZIP",
            )
            .await
            .unwrap();
        let resp = send(&ctx.app, Method::GET, BINARY, "").await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    // A blocked provider version is refused on its files too, cached or not; another version is
    // served.
    #[tokio::test]
    async fn a_blocked_provider_version_is_refused_on_its_files() {
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [{"registry": "terraform", "name": "hashicorp/null", "version": "3.2.3", "reason": "bad"}]}"#,
        )
        .unwrap();
        let blocklist = blocklist.to_string_lossy().into_owned();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
        });
        for ver in ["3.2.3", "3.2.4"] {
            for file in [
                format!("terraform-provider-null_{ver}_linux_amd64.zip"),
                format!("terraform-provider-null_{ver}_SHA256SUMS"),
            ] {
                ctx.state
                    .storage
                    .put(
                        &format!("terraform/download/hashicorp/null/{ver}/{file}"),
                        b"F",
                    )
                    .await
                    .unwrap();
            }
        }
        for (ver, expected) in [
            ("3.2.3", axum::http::StatusCode::FORBIDDEN),
            ("3.2.4", axum::http::StatusCode::OK),
        ] {
            for file in [
                format!("terraform-provider-null_{ver}_linux_amd64.zip"),
                format!("terraform-provider-null_{ver}_SHA256SUMS"),
            ] {
                let url = format!("/terraform/v1/providers/download/hashicorp/null/{ver}/{file}");
                let resp = send(&ctx.app, Method::GET, &url, "").await;
                assert_eq!(resp.status(), expected, "{url}");
            }
        }
    }
}

/// An internal module refused for want of a cache is refused as an isolation refusal, and counted.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod internal_module_refusal_counted {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    #[tokio::test]
    async fn an_internal_module_refusal_is_counted() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        let refused = || {
            crate::metrics::NAMESPACE_ISOLATION_REFUSED_TOTAL
                .with_label_values(&["terraform"])
                .get()
        };
        let before = refused();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/acme/metric/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(refused() > before, "isolation refusal not counted");
    }
}

/// Every Terraform path in one order: curation before any cached copy; an internal name, in any
/// case and named whole, served from its cache and never fetched — files and archives too; every
/// isolation refusal counted.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod terraform_every_path_one_order {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn recording() -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-terraform-get", "https://example.invalid/m.tar.gz")
                    .set_body_bytes(b"UPSTREAM".to_vec()),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    async fn asked(upstream: &MockServer) -> Vec<String> {
        upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect()
    }

    fn blocklist(dir: &tempfile::TempDir, name: &str, version: &str) -> String {
        let path = dir.path().join("blocklist.json");
        std::fs::write(
            &path,
            format!(
                r#"{{"version": 1, "rules": [{{"registry": "terraform", "name": "{name}", "version": "{version}", "reason": "r"}}]}}"#
            ),
        )
        .unwrap();
        path.to_string_lossy().into_owned()
    }

    /// Provider metadata cached before the namespace became internal, naming upstream URLs for
    /// the archive, the checksums and their signature.
    async fn seed_provider_meta(
        ctx: &crate::test_helpers::TestContext,
        ns: &str,
        ptype: &str,
        uri: &str,
    ) {
        ctx.state
            .storage
            .put(
                &format!("terraform/providers/{ns}/{ptype}/1.0.0/linux_amd64.json"),
                serde_json::json!({
                    "_nora_upstream_url": format!("{uri}/infra.zip"),
                    "_nora_upstream_shasums_url": format!("{uri}/SHA256SUMS"),
                    "_nora_upstream_shasums_sig_url": format!("{uri}/SHA256SUMS.sig"),
                })
                .to_string()
                .as_bytes(),
            )
            .await
            .unwrap();
    }

    // t1 (inv. 2): a blocked module is refused on its download even when its source URL is
    // cached from before the rule.
    #[tokio::test]
    async fn a_blocked_module_with_a_cached_source_url_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let list = blocklist(&dir, "evilcorp/backdoor/aws", "*");
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(list);
        });
        ctx.state
            .storage
            .put(
                "terraform/modules/evilcorp/backdoor/aws/1.0.0/_source_url",
                b"https://example.invalid/evil.tar.gz",
            )
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/EvilCorp/backdoor/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "mixed case");
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/evilcorp/backdoor/aws/1.0.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "cached source URL");
    }

    // t2 (inv. 4): the download metadata a provider's files are curated like is curated with a
    // fresh cache too.
    #[tokio::test]
    async fn a_blocked_provider_version_is_refused_on_cached_download_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let list = blocklist(&dir, "hashicorp/null", "3.2.3");
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(list);
        });
        for ver in ["3.2.3", "3.2.4"] {
            ctx.state
                .storage
                .put(
                    &format!("terraform/providers/hashicorp/null/{ver}/linux_amd64.json"),
                    br#"{"download_url": "x", "shasum": "00"}"#,
                )
                .await
                .unwrap();
        }
        for (ver, expected) in [("3.2.3", StatusCode::FORBIDDEN), ("3.2.4", StatusCode::OK)] {
            let url = format!("/terraform/v1/providers/hashicorp/null/{ver}/download/linux/amd64");
            let resp = send(&ctx.app, Method::GET, &url, "").await;
            assert_eq!(resp.status(), expected, "{url}");
        }
    }

    // t3 (inv. 4): an internal provider's checksums and signature never reach the upstream,
    // whatever URL cached metadata names for them.
    #[tokio::test]
    async fn an_internal_provider_checksums_and_signature_never_reach_upstream() {
        let upstream = recording().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        seed_provider_meta(&ctx, "acme", "infra", &upstream.uri()).await;
        for file in [
            "terraform-provider-infra_1.0.0_SHA256SUMS",
            "terraform-provider-infra_1.0.0_SHA256SUMS.sig",
        ] {
            let url = format!("/terraform/v1/providers/download/acme/infra/1.0.0/{file}");
            let resp = send(&ctx.app, Method::GET, &url, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{url}");
        }
        let sent = asked(&upstream).await;
        assert!(
            sent.is_empty(),
            "internal provider files sent upstream: {sent:?}"
        );
    }

    // t4 (inv. 1, 4): an internal namespace pattern naming the provider itself isolates its
    // files.
    #[tokio::test]
    async fn an_internal_provider_named_whole_is_isolated_and_served_from_its_cache() {
        let upstream = recording().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/infra".to_string()];
        });
        seed_provider_meta(&ctx, "acme", "infra", &upstream.uri()).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/download/acme/infra/1.0.0/terraform-provider-infra_1.0.0_linux_amd64.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let sent = asked(&upstream).await;
        assert!(
            sent.is_empty(),
            "internal provider binary sent upstream: {sent:?}"
        );
        // Its own cached file is served: the pattern makes it internal, not merely refused.
        ctx.state.storage.put("terraform/download/acme/infra/2.0.0/terraform-provider-infra_2.0.0_linux_amd64.zip", b"OWN").await.unwrap();
        let resp = send(&ctx.app, Method::GET, "/terraform/v1/providers/download/acme/infra/2.0.0/terraform-provider-infra_2.0.0_linux_amd64.zip", "").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "cached internal provider file"
        );
    }

    // t5 (inv. 1, 4): an internal provider's files are isolated in any case.
    #[tokio::test]
    async fn an_internal_provider_in_any_case_is_isolated_and_served_from_its_cache() {
        let upstream = recording().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        seed_provider_meta(&ctx, "Acme", "INFRA", &upstream.uri()).await;
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/download/Acme/INFRA/1.0.0/terraform-provider-infra_1.0.0_linux_amd64.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let sent = asked(&upstream).await;
        assert!(
            sent.is_empty(),
            "internal provider binary sent upstream: {sent:?}"
        );
        // Its own cached file is served: the pattern makes it internal, not merely refused.
        ctx.state.storage.put("terraform/download/Acme/INFRA/2.0.0/terraform-provider-infra_2.0.0_linux_amd64.zip", b"OWN").await.unwrap();
        let resp = send(&ctx.app, Method::GET, "/terraform/v1/providers/download/Acme/INFRA/2.0.0/terraform-provider-infra_2.0.0_linux_amd64.zip", "").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "cached internal provider file, mixed case"
        );
    }

    // t6 (inv. 1, 3): an internal module's archive is isolated in any case.
    #[tokio::test]
    async fn an_internal_module_archive_in_any_case_is_isolated_and_served_from_its_cache() {
        let upstream = recording().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        ctx.state
            .storage
            .put(
                "terraform/modules/Acme/VPC/aws/1.0.0/_source_url",
                format!("{}/acme-vpc.tar.gz", upstream.uri()).as_bytes(),
            )
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/Acme/VPC/aws/1.0.0/source",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let sent = asked(&upstream).await;
        assert!(
            sent.is_empty(),
            "internal module archive sent upstream: {sent:?}"
        );
        // Its own cached file is served: the pattern makes it internal, not merely refused.
        ctx.state
            .storage
            .put("terraform/modules/Acme/VPC/aws/2.0.0/source.tar.gz", b"OWN")
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/download/Acme/VPC/aws/2.0.0/source",
            "",
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "cached internal module archive, mixed case"
        );
    }

    // t7 (inv. 3): an internal module's archive refused for want of a cache is counted as an
    // isolation refusal. Many refusals, so parallel tests cannot make up the count.
    #[tokio::test]
    async fn an_internal_module_archive_refusal_is_counted() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some("http://127.0.0.1:9".to_string());
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        let refused = || {
            crate::metrics::NAMESPACE_ISOLATION_REFUSED_TOTAL
                .with_label_values(&["terraform"])
                .get()
        };
        let before = refused();
        const N: u64 = 64;
        for _ in 0..N {
            let resp = send(
                &ctx.app,
                Method::GET,
                "/terraform/v1/modules/download/acme/counted/aws/1.0.0/source",
                "",
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
        assert!(
            refused() - before >= N,
            "archive isolation refusals not counted"
        );
    }

    // t11 (inv. 1): an internal namespace pattern naming the module whole isolates its version
    // list, in any case.
    #[tokio::test]
    async fn an_internal_module_named_whole_isolates_its_versions() {
        let upstream = recording().await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/vpc/aws".to_string()];
        });
        for path in [
            "/terraform/v1/modules/acme/vpc/aws/versions",
            "/terraform/v1/modules/ACME/Vpc/AWS/versions",
        ] {
            let resp = send(&ctx.app, Method::GET, path, "").await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        }
        let sent = asked(&upstream).await;
        assert!(
            sent.is_empty(),
            "internal module versions sent upstream: {sent:?}"
        );
    }
}

/// A mirror `{version}.json` for an internal provider whose version list is cached does not ask
/// upstream for its platforms' download metadata.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod internal_mirror_version_stays_local {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::Method;
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn an_internal_mirror_version_never_reaches_upstream() {
        let upstream = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "download_url": "https://example.invalid/infra.zip", "shasum": "00"
            })))
            .mount(&upstream)
            .await;
        let uri = upstream.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(uri);
            cfg.curation.internal_namespaces = vec!["acme/**".to_string()];
        });
        // The operator's own version list, published or cached; no platform metadata yet.
        ctx.state
            .storage
            .put(
                "terraform/providers/acme/infra/versions.json",
                serde_json::json!({"versions": [{"version": "1.0.0",
                    "platforms": [{"os": "linux", "arch": "amd64"}]}]})
                .to_string()
                .as_bytes(),
            )
            .await
            .unwrap();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/registry.terraform.io/acme/infra/1.0.0.json",
            "",
        )
        .await;
        let asked: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        assert!(
            asked.is_empty(),
            "internal provider metadata sent upstream ({}): {asked:?}",
            resp.status()
        );
    }
}

/// Every Terraform handler decides through `tf_decide` before it serves or fetches anything, the
/// decision's names come only from `provider_identity` and `module_identity`, and curation and
/// isolation are asked nowhere else: a white list over this file's production code. Its own
/// controls show the reader catches a handler that serves first, a second decision site and an
/// identity built by hand.
#[cfg(test)]
mod terraform_decides_once {
    use crate::test_helpers::source_reader::{body, holders, production};

    const HANDLERS: [&str; 8] = [
        "provider_versions",
        "provider_download_meta",
        "provider_download_binary",
        "module_versions",
        "module_download",
        "module_source_download",
        "mirror_provider_index",
        "mirror_provider_version",
    ];
    const SERVES_OR_FETCHES: [&str; 14] = [
        "with_json(",
        "fetch_metadata(",
        "with_stale_json(",
        "with_binary(",
        "NO_CONTENT",
        "proxy_fetch",
        "resolve_upstream_download_url(",
        "mirror_fetch_versions(",
        "mirror_fetch_archive(",
        "range_binary(",
        "serve_stale_or_fail(",
        ".send()",
        "storage.get_verified(",
        "read_bounded(",
    ];

    fn violations(source: &str) -> Vec<String> {
        let code = production(source);
        let mut wrong = Vec::new();
        for (needle, allowed) in [
            (
                "is_internal_namespace(",
                &[
                    "extract_terraform_publish_date",
                    "module_publish_date",
                    "tf_decide",
                ][..],
            ),
            ("check_download(", &["tf_decide"][..]),
            ("check_namespace_isolation(", &["tf_isolation_refusal"][..]),
            ("tf_decide(", &HANDLERS[..]),
        ] {
            for holder in holders(code, needle) {
                if !allowed.contains(&holder.as_str()) {
                    wrong.push(format!("{needle} in {holder}"));
                }
            }
        }
        for handler in HANDLERS {
            let Some(body) = body(code, handler) else {
                wrong.push(format!("{handler}: not found"));
                continue;
            };
            let Some(decide) = body.find("tf_decide(") else {
                wrong.push(format!("{handler}: no decision"));
                continue;
            };
            if let Some(first) = SERVES_OR_FETCHES
                .iter()
                .filter_map(|token| body.find(token).map(|at| (at, token)))
                .min()
            {
                if first.0 < decide {
                    wrong.push(format!("{handler}: {} before the decision", first.1));
                }
            }
            let call = &body[decide..];
            let identity = call[..call.find(';').unwrap_or(call.len())].to_string();
            if !(identity.contains("&provider") || identity.contains("&module")) {
                wrong.push(format!("{handler}: decides on {identity}"));
            }
            for (variable, builder) in [
                ("let provider = ", "provider_identity("),
                ("let module = ", "module_identity("),
            ] {
                if let Some(at) = body.find(variable) {
                    if !body[at + variable.len()..].starts_with(builder) {
                        wrong.push(format!("{handler}: {variable}not from {builder}"));
                    }
                }
            }
        }
        wrong
    }

    #[test]
    fn every_handler_decides_once_before_serving() {
        let wrong = violations(include_str!("terraform.rs"));
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn the_white_list_catches_a_handler_that_serves_first() {
        let source = include_str!("terraform.rs");
        let serves_first = source.replacen(
            "    let provider = provider_identity(&ns, &ptype);\n    let internal = match tf_decide(&state, &HeaderMap::new(), &provider, None, None) {",
            "    let _early = with_json(Vec::new());\n    let provider = provider_identity(&ns, &ptype);\n    let internal = match tf_decide(&state, &HeaderMap::new(), &provider, None, None) {",
            1,
        );
        assert_ne!(serves_first, source);
        assert!(!violations(&serves_first).is_empty());
        let second_site = source.replacen(
            "fn tf_isolation_refusal(",
            "fn tf_second(state: &AppState) { let _ = crate::curation::check_download(state); }\nfn tf_isolation_refusal(",
            1,
        );
        assert!(violations(&second_site)
            .iter()
            .any(|v| v.contains("check_download")));
        let by_hand = source.replacen(
            "    let provider = provider_identity(ns, ptype);",
            "    let provider = format!(\"{}\", ns);",
            1,
        );
        assert_ne!(by_hand, source);
        assert!(!violations(&by_hand).is_empty());
    }
}

/// The decision as a table: an internal name in any case and pattern form, a curation refusal
/// for an artifact's version only (a version list is not refused), every other name proxied.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tf_decide_table {
    use super::{module_identity, provider_identity, tf_decide};
    use crate::test_helpers::create_test_context_with_config;
    use axum::http::HeaderMap;

    #[test]
    fn every_name_is_decided_as_the_table_says() {
        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.json");
        std::fs::write(
            &blocklist,
            r#"{"version": 1, "rules": [
                {"registry": "terraform", "name": "evilcorp/backdoor", "version": "1.0.0", "reason": "r"},
                {"registry": "terraform", "name": "evilcorp/vpc/aws", "version": "*", "reason": "r"}
            ]}"#,
        )
        .unwrap();
        let blocklist = blocklist.to_string_lossy().into_owned();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.blocklist_path = Some(blocklist);
            cfg.curation.internal_namespaces = vec![
                "acme/**".to_string(),
                "corp/infra".to_string(),
                "corp/vpc/aws".to_string(),
            ];
        });
        let cases = [
            (
                provider_identity("acme", "infra"),
                Some("1.0.0"),
                "internal",
            ),
            (
                provider_identity("Acme", "INFRA"),
                Some("1.0.0"),
                "internal",
            ),
            (module_identity("acme", "vpc", "aws"), None, "internal"),
            (provider_identity("corp", "infra"), None, "internal"),
            (
                provider_identity("Corp", "Infra"),
                Some("2.0.0"),
                "internal",
            ),
            (
                module_identity("corp", "vpc", "aws"),
                Some("1.0.0"),
                "internal",
            ),
            (module_identity("CORP", "VPC", "AWS"), None, "internal"),
            (provider_identity("corp", "other"), Some("1.0.0"), "proxy"),
            (
                module_identity("corp", "vpc", "gcp"),
                Some("1.0.0"),
                "proxy",
            ),
            (provider_identity("acmecorp", "x"), Some("1.0.0"), "proxy"),
            (
                provider_identity("evilcorp", "backdoor"),
                Some("1.0.0"),
                "refused",
            ),
            (
                provider_identity("EvilCorp", "Backdoor"),
                Some("1.0.0"),
                "refused",
            ),
            (
                provider_identity("evilcorp", "backdoor"),
                Some("2.0.0"),
                "proxy",
            ),
            (provider_identity("evilcorp", "backdoor"), None, "proxy"),
            (
                module_identity("evilcorp", "vpc", "aws"),
                Some("3.1.0"),
                "refused",
            ),
            (module_identity("evilcorp", "vpc", "aws"), None, "proxy"),
        ];
        for (identity, version, expected) in cases {
            let got = match tf_decide(&ctx.state, &HeaderMap::new(), &identity, version, None) {
                Ok(true) => "internal",
                Ok(false) => "proxy",
                Err(_) => "refused",
            };
            assert_eq!(got, expected, "{identity} {version:?}");
        }
    }
}

/// The decision is given the version's publish date: a version younger than the minimum release
/// age is refused on its download metadata and its files, one old enough is served (hosted mode:
/// the date is when its metadata was stored).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod terraform_release_age_decided {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};

    fn age(root: &std::path::Path, needle: &str, days: u64) {
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.to_string_lossy().contains(needle) {
                    std::fs::File::options()
                        .write(true)
                        .open(&path)
                        .unwrap()
                        .set_modified(old)
                        .unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn a_version_younger_than_the_minimum_age_is_refused() {
        let ctx = create_test_context_with_config(|cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = None;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.min_release_age = Some("7d".to_string());
        });
        for ver in ["1.0.0", "2.0.0"] {
            ctx.state
                .storage
                .put(
                    &format!("terraform/providers/hashicorp/null/{ver}/linux_amd64.json"),
                    br#"{"download_url": "x"}"#,
                )
                .await
                .unwrap();
            ctx.state
                .storage
                .put(
                    &format!("terraform/download/hashicorp/null/{ver}/terraform-provider-null_{ver}_linux_amd64.zip"),
                    b"ZIP",
                )
                .await
                .unwrap();
        }
        age(ctx._tempdir.path(), "null/1.0.0/linux_amd64.json", 30);
        for (ver, expected) in [("1.0.0", StatusCode::OK), ("2.0.0", StatusCode::FORBIDDEN)] {
            for url in [
                format!("/terraform/v1/providers/hashicorp/null/{ver}/download/linux/amd64"),
                format!("/terraform/v1/providers/download/hashicorp/null/{ver}/terraform-provider-null_{ver}_linux_amd64.zip"),
            ] {
                let resp = send(&ctx.app, Method::GET, &url, "").await;
                assert_eq!(resp.status(), expected, "{url}");
            }
        }
    }
}

/// A082/A067/A083: a provider version the `/v2` API leaves undated is judged, its last dated
/// answer standing through an outage; a cached provider file is still dated; a module version
/// is dated by the registry's `published_at` on its download and on an uncached archive.
#[cfg(test)]
mod terraform_dates_judged {
    use crate::config::UnknownDate;
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, TestContext};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Points this thread's `/v2` date API at a mock until dropped.
    struct Api;
    impl Api {
        fn at(uri: &str) -> Self {
            super::TEST_REGISTRY_API.with(|api| *api.borrow_mut() = Some(uri.to_string()));
            Api
        }
    }
    impl Drop for Api {
        fn drop(&mut self) {
            super::TEST_REGISTRY_API.with(|api| *api.borrow_mut() = None);
        }
    }

    fn iso(ago_secs: i64) -> String {
        let at = crate::cache_ttl::now_unix() as i64 - ago_secs;
        crate::datetime::UtcTime::from_unix(at, 0)
            .unwrap()
            .rfc3339_secs()
    }

    fn ctx(upstream: String, unknown: Option<UnknownDate>) -> TestContext {
        create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(upstream);
            cfg.terraform.proxy_timeout = 2;
            cfg.server.trust_upstream_dates = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.quarantine = Some(crate::digest_quarantine::QuarantineMode::Observe);
            cfg.curation.terraform.min_release_age = Some("3d".into());
            cfg.curation.terraform.unknown_date = unknown;
        })
    }

    /// Sets the write time of every stored file whose path contains `needle` `days` back.
    fn age(ctx: &TestContext, needle: &str, days: u64) {
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
        let mut dirs = vec![ctx._tempdir.path().to_path_buf()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.to_string_lossy().contains(needle) {
                    std::fs::File::options()
                        .write(true)
                        .open(&p)
                        .unwrap()
                        .set_modified(old)
                        .unwrap();
                }
            }
        }
    }

    const META: &str = "/terraform/v1/providers/vfy/fresh/7.7.7/download/linux/amd64";
    const ZIP: &str =
        "/terraform/v1/providers/download/vfy/fresh/7.7.7/terraform-provider-fresh_7.7.7_linux_amd64.zip";
    const ZIP_KEY: &str =
        "terraform/download/vfy/fresh/7.7.7/terraform-provider-fresh_7.7.7_linux_amd64.zip";
    const MIRROR: &str = "/terraform/registry.terraform.io/vfy/fresh/7.7.7.json";
    const LIST: &str = "/terraform/v1/providers/vfy/fresh/versions";
    const INDEX: &str = "/terraform/registry.terraform.io/vfy/fresh/index.json";

    /// The official-registry stand-in: the v1 protocol under `/registry.terraform.io`, and
    /// `/v2` answering `v2` (status, versions dated `ago` seconds back).
    async fn registry(v2: u16, dated: &[(&str, i64)]) -> MockServer {
        let server = MockServer::start().await;
        let included: Vec<_> = dated
            .iter()
            .map(|(v, ago)| serde_json::json!({"attributes": {"version": v, "published-at": iso(*ago)}}))
            .collect();
        Mock::given(method("GET"))
            .and(path("/v2/providers/vfy/fresh"))
            .respond_with(
                ResponseTemplate::new(v2).set_body_json(serde_json::json!({"included": included})),
            )
            .mount(&server)
            .await;
        let platforms = r#"[{"os":"linux","arch":"amd64"}]"#;
        Mock::given(method("GET"))
            .and(path("/registry.terraform.io/v1/providers/vfy/fresh/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"{{"versions":[{{"version":"1.0.0","platforms":{platforms}}},{{"version":"7.7.7","platforms":{platforms}}}]}}"#
            )))
            .mount(&server)
            .await;
        for ver in ["1.0.0", "7.7.7", "8.8.8"] {
            Mock::given(method("GET"))
                .and(path(format!(
                    "/registry.terraform.io/v1/providers/vfy/fresh/{ver}/download/linux/amd64"
                )))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "os": "linux", "arch": "amd64",
                    "filename": format!("terraform-provider-fresh_{ver}_linux_amd64.zip"),
                    "download_url": format!("{}/fresh_{ver}.zip", server.uri()),
                    "shasum": "00",
                })))
                .mount(&server)
                .await;
        }
        server
    }

    async fn listed(ctx: &TestContext, uri: &str) -> String {
        String::from_utf8(
            body_bytes(send(&ctx.app, Method::GET, uri, "").await)
                .await
                .to_vec(),
        )
        .unwrap()
    }

    /// A082: `/v2` failing and no answer ever kept: under `hold` the version is refused on
    /// every path and hidden from both lists; nothing is cached for it.
    #[tokio::test]
    async fn an_undated_provider_version_is_held() {
        let server = registry(503, &[]).await;
        let _api = Api::at(&server.uri());
        let ctx = ctx(
            format!("{}/registry.terraform.io", server.uri()),
            Some(UnknownDate::Hold),
        );
        for uri in [META, ZIP, MIRROR] {
            assert_eq!(
                send(&ctx.app, Method::GET, uri, "").await.status(),
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        assert!(ctx.state.storage.stat(ZIP_KEY).await.is_none());
        assert!(!listed(&ctx, LIST).await.contains("7.7.7"));
        assert!(!listed(&ctx, INDEX).await.contains("7.7.7"));
    }

    /// The default `unknown_date = "log"` leaves the version undated: served, and counted.
    #[tokio::test]
    async fn an_undated_provider_version_is_logged_by_default() {
        let server = registry(503, &[]).await;
        let _api = Api::at(&server.uri());
        let ctx = ctx(format!("{}/registry.terraform.io", server.uri()), None);
        let counted = || {
            crate::metrics::CURATION_UNKNOWN_RELEASE_DATE_TOTAL
                .with_label_values(&["terraform"])
                .get()
        };
        let before = counted();
        assert_eq!(
            send(&ctx.app, Method::GET, META, "").await.status(),
            StatusCode::OK
        );
        assert!(counted() > before);
        assert!(listed(&ctx, LIST).await.contains("7.7.7"));
    }

    /// The last dated `/v2` answer is kept: during an outage it still dates (and passes) the
    /// versions it listed, while one it never listed is held.
    #[tokio::test]
    async fn a_kept_answer_dates_versions_through_an_outage() {
        let server = registry(200, &[("1.0.0", 30 * 86_400), ("7.7.7", 10 * 86_400)]).await;
        let _api = Api::at(&server.uri());
        let ctx = ctx(
            format!("{}/registry.terraform.io", server.uri()),
            Some(UnknownDate::Hold),
        );
        assert_eq!(
            send(&ctx.app, Method::GET, META, "").await.status(),
            StatusCode::OK
        );
        assert!(ctx
            .state
            .storage
            .stat(&super::registry_dates_key("vfy", "fresh"))
            .await
            .is_some());

        server.reset().await;
        let down = registry(503, &[]).await;
        drop(_api);
        let _api = Api::at(&down.uri());
        ctx.state.upstream_dates.lock().clear();
        for (uri, expected) in [
            (META, StatusCode::OK),
            (
                "/terraform/v1/providers/vfy/fresh/8.8.8/download/linux/amd64",
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(
                send(&ctx.app, Method::GET, uri, "").await.status(),
                expected,
                "{uri}"
            );
        }
    }

    /// A067: a cached provider file is dated too: young by `/v2`, it is refused; with `/v2`
    /// failing, its copy's write time dates it (an old copy passes, a new one is held).
    #[tokio::test]
    async fn a_cached_provider_file_is_dated() {
        let server = registry(200, &[("7.7.7", 3600)]).await;
        let _api = Api::at(&server.uri());
        let ctx = ctx(format!("{}/registry.terraform.io", server.uri()), None);
        ctx.state.storage.put(ZIP_KEY, b"ZIP").await.unwrap();
        assert_eq!(
            send(&ctx.app, Method::GET, ZIP, "").await.status(),
            StatusCode::FORBIDDEN
        );

        let down = registry(503, &[]).await;
        drop(_api);
        let _api = Api::at(&down.uri());
        let ctx = ctx_hold(&down);
        ctx.state.storage.put(ZIP_KEY, b"ZIP").await.unwrap();
        assert_eq!(
            send(&ctx.app, Method::GET, ZIP, "").await.status(),
            StatusCode::FORBIDDEN
        );
        age(&ctx, "fresh_7.7.7_linux_amd64.zip", 10);
        assert_eq!(
            send(&ctx.app, Method::GET, ZIP, "").await.status(),
            StatusCode::OK
        );
    }

    fn ctx_hold(server: &MockServer) -> TestContext {
        ctx(
            format!("{}/registry.terraform.io", server.uri()),
            Some(UnknownDate::Hold),
        )
    }

    const MOD_DL: &str = "/terraform/v1/modules/acme/young/aws/9.9.9/download";
    const MOD_SRC: &str =
        "/terraform/v1/modules/download/acme/young/aws/9.9.9/source?archive=tar.gz";
    const MOD_SRC_KEY: &str = "terraform/modules/acme/young/aws/9.9.9/source.tar.gz";
    const MOD_URL_KEY: &str = "terraform/modules/acme/young/aws/9.9.9/_source_url";

    /// A module registry whose `acme/young/aws/9.9.9` detail is `detail`.
    async fn modules(detail: serde_json::Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/modules/acme/young/aws/9.9.9"))
            .respond_with(ResponseTemplate::new(200).set_body_json(detail))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/modules/acme/young/aws/9.9.9/download"))
            .respond_with(ResponseTemplate::new(204).insert_header(
                "x-terraform-get",
                format!("{}/young.tar.gz", server.uri()).as_str(),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/young.tar.gz"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(vec![0x1f, 0x8b, 0x08, 0x00, 1, 2, 3]),
            )
            .mount(&server)
            .await;
        server
    }

    async fn module_ctx(server: &MockServer, unknown: Option<UnknownDate>) -> TestContext {
        let ctx = ctx(server.uri(), unknown);
        let source = format!("{}/young.tar.gz", server.uri());
        ctx.state
            .storage
            .put(MOD_URL_KEY, source.as_bytes())
            .await
            .unwrap();
        ctx
    }

    async fn module_answers(ctx: &TestContext) -> (StatusCode, StatusCode) {
        (
            send(&ctx.app, Method::GET, MOD_DL, "").await.status(),
            send(&ctx.app, Method::GET, MOD_SRC, "").await.status(),
        )
    }

    /// A083: a module version younger than the minimum age is refused on its download and
    /// on its archive, and the archive is not cached; an old one is served.
    #[tokio::test]
    async fn a_young_module_is_held_on_download_and_source() {
        let server = modules(serde_json::json!({"published_at": iso(60)})).await;
        let ctx = module_ctx(&server, None).await;
        assert_eq!(
            module_answers(&ctx).await,
            (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN)
        );
        assert!(ctx.state.storage.stat(MOD_SRC_KEY).await.is_none());

        let server = modules(serde_json::json!({"published_at": iso(10 * 86_400)})).await;
        let ctx = module_ctx(&server, None).await;
        assert_eq!(
            module_answers(&ctx).await,
            (StatusCode::NO_CONTENT, StatusCode::OK)
        );
    }

    /// A083: a module version list hides a version the `/v2` module API dates young, keeps an
    /// old one and an undated one (the download gate judges that), cached or fetched.
    #[tokio::test]
    async fn a_young_module_version_is_hidden_from_its_list() {
        let server = MockServer::start().await;
        let included = serde_json::json!({"included": [
            {"attributes": {"version": "1.0.0", "published-at": iso(30 * 86_400)}},
            {"attributes": {"version": "9.9.9", "published-at": iso(60)}},
        ]});
        Mock::given(method("GET"))
            .and(path("/v2/modules/acme/young/aws"))
            .respond_with(ResponseTemplate::new(200).set_body_json(included))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/registry.terraform.io/v1/modules/acme/young/aws/versions",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "modules": [{"versions": [
                    {"version": "1.0.0"}, {"version": "2.0.0"}, {"version": "9.9.9"}
                ]}]
            })))
            .mount(&server)
            .await;
        let _api = Api::at(&server.uri());
        let ctx = ctx(format!("{}/registry.terraform.io", server.uri()), None);
        let list = "/terraform/v1/modules/acme/young/aws/versions";
        let holders = ctx.state.storage.holders();
        for _ in 0..2 {
            let body: serde_json::Value = serde_json::from_str(&listed(&ctx, list).await).unwrap();
            let versions: Vec<_> = body["modules"][0]["versions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["version"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(versions, ["1.0.0", "2.0.0"]);
            crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
        }
    }

    /// A083: a module version the registry leaves undated follows `unknown_date`: `hold`
    /// refuses it unless its cached source address is old, `log` serves it.
    #[tokio::test]
    async fn an_undated_module_follows_unknown_date() {
        let server = modules(serde_json::json!({"id": "acme/young/aws/9.9.9"})).await;
        let held = module_ctx(&server, Some(UnknownDate::Hold)).await;
        assert_eq!(
            module_answers(&held).await,
            (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN)
        );
        age(&held, "young/aws/9.9.9/_source_url", 10);
        assert_eq!(
            send(&held.app, Method::GET, MOD_DL, "").await.status(),
            StatusCode::NO_CONTENT
        );
        // `log`: an uncached archive and a download with no cached source address pass.
        let logged = module_ctx(&server, None).await;
        assert_eq!(
            send(&logged.app, Method::GET, MOD_SRC, "").await.status(),
            StatusCode::OK
        );
        let logged = ctx(server.uri(), None);
        assert_eq!(
            send(&logged.app, Method::GET, MOD_DL, "").await.status(),
            StatusCode::NO_CONTENT
        );
    }

    /// R53: a module download's date is asked once per version and window, on the date
    /// breaker: a throttled detail endpoint neither delays every cached answer nor opens the
    /// breaker the Terraform downloads share.
    #[tokio::test]
    async fn a_module_date_is_memoised_on_the_date_breaker() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/modules/acme/young/aws/9.9.9"))
            .respond_with(ResponseTemplate::new(429))
            .expect(1)
            .mount(&server)
            .await;
        let upstream = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(upstream);
            cfg.terraform.proxy_timeout = 2;
            cfg.server.trust_upstream_dates = true;
            cfg.curation.mode = crate::config::CurationMode::Enforce;
            cfg.curation.terraform.min_release_age = Some("3d".into());
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.failure_threshold = 1;
            cfg.circuit_breaker.reset_timeout = 3600;
        });
        let source = format!("{}/young.tar.gz", server.uri());
        ctx.state
            .storage
            .put(MOD_URL_KEY, source.as_bytes())
            .await
            .unwrap();
        for _ in 0..3 {
            assert_eq!(
                send(&ctx.app, Method::GET, MOD_DL, "").await.status(),
                StatusCode::NO_CONTENT
            );
        }
        let cb = &ctx.state.circuit_breaker;
        assert!(cb.check("terraform").is_ok());
        let dates = super::super::upstream_dates::breaker_key(
            crate::registry_type::RegistryType::Terraform,
            &server.uri(),
        );
        assert!(cb.check(&dates).is_err(), "the lookup reports to {dates}");
    }

    /// R42: under `log` the write time of NORA's copy dates nothing: an undated provider file
    /// or module cached a moment ago is served on the cache hit as on the miss that cached it.
    #[tokio::test]
    async fn under_log_a_fresh_copy_of_an_undated_version_is_served() {
        let down = registry(503, &[]).await;
        let _api = Api::at(&down.uri());
        let ctx = ctx(format!("{}/registry.terraform.io", down.uri()), None);
        ctx.state.storage.put(ZIP_KEY, b"ZIP").await.unwrap();
        assert_eq!(
            send(&ctx.app, Method::GET, ZIP, "").await.status(),
            StatusCode::OK
        );

        let server = modules(serde_json::json!({"id": "acme/young/aws/9.9.9"})).await;
        let logged = module_ctx(&server, None).await;
        assert_eq!(
            send(&logged.app, Method::GET, MOD_DL, "").await.status(),
            StatusCode::NO_CONTENT
        );
    }
}

/// Maestra: signed package download URLs and young-version hiding.
#[cfg(test)]
mod maestra_tests {
    use super::*;
    use crate::test_helpers::{
        body_bytes, create_test_context_with_auth_and_config, send, send_with_headers,
    };
    use axum::http::Method;
    use base64::Engine;

    const ZIP: &str =
        "/terraform/v1/providers/download/hashicorp/null/3.2.3/terraform-provider-null_3.2.3_linux_amd64.zip";

    #[test]
    fn signed_url_round_trip() {
        let url = sign_download_url(&format!("https://packages.example{ZIP}"));
        let (path, query) = url
            .strip_prefix("https://packages.example")
            .unwrap()
            .split_once('?')
            .unwrap();
        assert_eq!(path, ZIP);
        assert!(download_signature_valid(path, Some(query)));
        // Another file, a changed expiry, a tampered or missing signature: refused.
        let other = ZIP.replace("linux_amd64", "linux_arm64");
        assert!(!download_signature_valid(&other, Some(query)));
        let exp: u64 = query
            .split('&')
            .find_map(|p| p.strip_prefix("nora_exp="))
            .unwrap()
            .parse()
            .unwrap();
        let sig = download_signature(ZIP, exp);
        let later = format!("nora_exp={}&nora_sig={sig}", exp + 1);
        assert!(!download_signature_valid(ZIP, Some(&later)));
        // Flip the last hex digit: a fixed replacement equals the real signature one time
        // in sixteen (CI on #103, 22.10.2026).
        let last = if sig.ends_with('0') { '1' } else { '0' };
        let tampered = format!("nora_exp={exp}&nora_sig={}{last}", &sig[..sig.len() - 1]);
        assert!(!download_signature_valid(ZIP, Some(&tampered)));
        assert!(!download_signature_valid(
            ZIP,
            Some(&format!("nora_exp={exp}"))
        ));
        assert!(!download_signature_valid(ZIP, None));
        // Expired, though correctly signed.
        let past = crate::cache_ttl::now_unix() - 1;
        let expired = format!("nora_exp={past}&nora_sig={}", download_signature(ZIP, past));
        assert!(!download_signature_valid(ZIP, Some(&expired)));
        // Only provider package paths are ever admitted.
        let meta = "/terraform/registry.terraform.io/hashicorp/null/index.json";
        let q = format!("nora_exp={exp}&nora_sig={}", download_signature(meta, exp));
        assert!(!download_signature_valid(meta, Some(&q)));
        // URLs outside the download prefix are not touched.
        let index =
            "https://packages.example/terraform/registry.terraform.io/hashicorp/null/index.json";
        assert_eq!(sign_download_url(index), index);
        // A signature that is not hex, or odd-length hex, is refused (audit B21).
        for bad in ["zz", "abc", ""] {
            let q = format!("nora_exp={exp}&nora_sig={bad}");
            assert!(!download_signature_valid(ZIP, Some(&q)), "{bad}");
        }
        // A URL lives at most 15 minutes (audit B25).
        let now = crate::cache_ttl::now_unix();
        assert!(exp > now && exp <= now + 900, "exp {exp}, now {now}");
    }

    /// Audit B21: the signer is standard HMAC-SHA256 over `path`, a newline and the decimal
    /// expiry. The vector comes from an independent implementation (Python `hmac`), so a
    /// change to the construction fails here even though signing and checking share code.
    #[test]
    fn download_mac_is_standard_hmac_sha256() {
        use hmac::Mac;
        let mac = super::mac_with(b"Jefe", "/terraform/v1/providers/download/x", 1_700_000_000);
        assert_eq!(
            hex::encode(mac.finalize().into_bytes()),
            "0c51004ff00d2485a197ef14d38ef3ef9fa7cf58ef5ea325567b76dd31a27a64"
        );
    }

    /// With auth on, the archive URL a mirror client gets is signed, and only that URL
    /// downloads without credentials (Terraform sends none for a package).
    #[tokio::test]
    async fn signed_archive_url_downloads_without_credentials() {
        let ctx = create_test_context_with_auth_and_config(&[("ci", "pw")], |cfg| {
            cfg.terraform.enabled = true;
        });
        let storage = &ctx.state.storage;
        storage
            .put(
                "terraform/providers/hashicorp/null/versions.json",
                br#"{"versions":[{"version":"3.2.3","platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
            )
            .await
            .unwrap();
        let meta =
            format!(r#"{{"download_url":"http://localhost:4000{ZIP}","shasum":"deadbeef"}}"#);
        storage
            .put(
                "terraform/providers/hashicorp/null/3.2.3/linux_amd64.json",
                meta.as_bytes(),
            )
            .await
            .unwrap();
        storage
            .put(
                "terraform/download/hashicorp/null/3.2.3/terraform-provider-null_3.2.3_linux_amd64.zip",
                b"zip-binary",
            )
            .await
            .unwrap();

        let version_json = "/terraform/registry.terraform.io/hashicorp/null/3.2.3.json";
        assert_eq!(
            send(&ctx.app, Method::GET, version_json, "").await.status(),
            StatusCode::UNAUTHORIZED
        );
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("ci:pw")
        );
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            version_json,
            vec![("authorization", &basic)],
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let url = json["archives"]["linux_amd64"]["url"].as_str().unwrap();
        let signed = &url[url.find(DOWNLOAD_PREFIX).unwrap()..];
        assert!(
            signed.starts_with(ZIP) && signed.contains("nora_sig="),
            "{url}"
        );

        let resp = send(&ctx.app, Method::GET, signed, "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(&body_bytes(resp).await[..], b"zip-binary");
        assert_eq!(
            send(&ctx.app, Method::GET, ZIP, "").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    /// The kept `/v2` dates keep the bytes NORA wrote before its dates left chrono (1.4.6 sync
    /// head): `published-at` read to whole unix seconds, stored and read back as such.
    #[test]
    fn kept_registry_dates_keep_their_stored_spelling() {
        let v2 = serde_json::json!({"included": [
            {"attributes": {"version": "1.0.0", "published-at": "2023-11-14T22:13:20Z"}},
        ]});
        let dates = parse_registry_dates(&v2);
        let stored = r#"{"1.0.0":1700000000}"#;
        assert_eq!(serde_json::to_string(&dates).unwrap(), stored);
        let read: std::collections::HashMap<String, i64> = serde_json::from_str(stored).unwrap();
        assert_eq!(read, dates);
    }

    #[test]
    fn registry_dates_and_hiding() {
        let now = crate::cache_ttl::now_unix() as i64;
        let iso = |ts: i64| {
            crate::datetime::UtcTime::from_unix(ts, 0)
                .unwrap()
                .rfc3339_secs()
        };
        let v2 = serde_json::json!({"included": [
            {"attributes": {"version": "1.0.0", "published-at": iso(now - 10 * 86400)}},
            {"attributes": {"version": "1.1.0", "published-at": iso(now - 3600)}},
            {"attributes": {"version": "1.2.0"}},
        ]});
        let dates = parse_registry_dates(&v2);
        assert_eq!(dates.len(), 2);
        assert!((dates["1.0.0"] - (now - 10 * 86400)).abs() <= 1);

        let mut engine = crate::curation::CurationEngine::new(crate::config::CurationConfig {
            mode: crate::config::CurationMode::Enforce,
            ..Default::default()
        });
        engine.set_min_release_age(crate::curation::MinReleaseAgeFilter::new(3 * 86400, "3d"));
        let mut versions = serde_json::json!({"versions": [
            {"version": "1.0.0"}, {"version": "1.1.0"}, {"version": "1.2.0"}
        ]});
        let listed = versions.clone();
        let kept = |versions: &serde_json::Value| -> Vec<String> {
            versions["versions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["version"].as_str().unwrap().to_string())
                .collect()
        };
        drop_hidden_versions(
            &engine,
            "hashicorp/null",
            versions.get_mut("versions"),
            &dates,
            None,
        );
        // The young version is hidden; an undated one is left to the download gate.
        assert_eq!(kept(&versions), ["1.0.0", "1.2.0"]);

        // A082: an undated version judged as released now (`unknown_date = "hold"`) is hidden
        // like a young one, and refused by the download gate.
        let held = engine.unknown_release_date();
        assert!(held.is_some_and(|at| (at - now).abs() <= 2));
        let mut versions = listed;
        drop_hidden_versions(
            &engine,
            "hashicorp/null",
            versions.get_mut("versions"),
            &dates,
            held,
        );
        assert_eq!(kept(&versions), ["1.0.0"]);
        assert!(crate::curation::check_download(
            &engine,
            None,
            &axum::http::HeaderMap::new(),
            crate::curation::RegistryType::Terraform,
            "hashicorp/null",
            crate::curation::RequestVersion::Known("1.2.0".into()),
            held,
        )
        .is_some());
    }
}

/// Audit A105: the network mirror answers only the origin hostnames in
/// `terraform.mirror_hostnames`; any other host is 404 before cache or upstream.
#[cfg(test)]
mod mirror_hostname_cases {
    use crate::test_helpers::{create_test_context_with_config, send};
    use axum::http::{Method, StatusCode};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn upstream() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/providers/acme/tool/versions"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"versions":[{"version":"1.0.0","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/providers/acme/tool/1.0.0/download/linux/amd64"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"{"download_url":"https://releases.example/tool_1.0.0_linux_amd64.zip","shasum":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#,
            ))
            .mount(&server)
            .await;
        server
    }

    fn paths(host: &str) -> [String; 2] {
        [
            format!("/terraform/{host}/acme/tool/index.json"),
            format!("/terraform/{host}/acme/tool/1.0.0.json"),
        ]
    }

    async fn status_of(ctx: &crate::test_helpers::TestContext, host: &str) -> [StatusCode; 2] {
        let [index, version] = paths(host);
        [
            send(&ctx.app, Method::GET, &index, "").await.status(),
            send(&ctx.app, Method::GET, &version, "").await.status(),
        ]
    }

    #[tokio::test]
    async fn only_configured_origin_hosts_are_mirrored() {
        let server = upstream().await;
        let url = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(url);
        });
        // Unlisted hosts first, on a cold cache: 404 and the upstream is never asked.
        for host in ["private.registry.corp.example", "registry.opentofu.org"] {
            assert_eq!(
                status_of(&ctx, host).await,
                [StatusCode::NOT_FOUND; 2],
                "{host}"
            );
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(
            status_of(&ctx, "registry.terraform.io").await,
            [StatusCode::OK; 2]
        );
        assert_eq!(
            status_of(&ctx, "REGISTRY.Terraform.IO").await,
            [StatusCode::OK; 2]
        );
    }

    #[tokio::test]
    async fn mirror_hostnames_replaces_the_default() {
        let server = upstream().await;
        let url = server.uri();
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(url);
            cfg.terraform.mirror_hostnames = vec!["registry.opentofu.org".into()];
        });
        assert_eq!(
            status_of(&ctx, "registry.terraform.io").await,
            [StatusCode::NOT_FOUND; 2]
        );
        assert_eq!(
            status_of(&ctx, "registry.opentofu.org").await,
            [StatusCode::OK; 2]
        );
    }
}

/// Archives the upstream's metadata names: the credential stays on the upstream's own origin,
/// no loopback/private host unless `terraform.allow_private_hosts` (audit A104), the
/// releases.hashicorp.com fallback only for the `hashicorp` namespace and the platform
/// metadata stored before its answer (audit A106).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod index_named_urls;

#[cfg(test)]
thread_local! {
    /// A test's mock `/v2` date API (requests run on the test's thread).
    static TEST_REGISTRY_API: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Where the `/v2` date API is asked in tests: the thread's mock, else the official registry.
#[cfg(test)]
fn registry_api() -> String {
    TEST_REGISTRY_API
        .with(|api| api.borrow().clone())
        .unwrap_or_else(|| TERRAFORM_REGISTRY.to_string())
}

/// A stored copy the upstream cannot revalidate is answered within one upstream timeout, marked
/// stale, on every Terraform metadata path (#1230): the upstream is asked once — a second attempt
/// would only delay the copy the answer falls back to — and the answer says the copy is stale
/// (`X-Nora-Stale: true`, `Cache-Control: public, max-age=0, must-revalidate`), with a warning in
/// the log and a count in `nora_proxy_stale_served_total`. With no copy to fall back to the failed
/// request is still retried once before the 502, a fresh copy is served without the upstream, and
/// a revalidation the upstream answers carries no stale marks. A provider archive or a module
/// source that is stored is served without waiting for the upstream at all.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod stale_copy_within_one_timeout {
    use crate::test_helpers::{body_bytes, create_test_context_with_config, send, LogCapture};
    use axum::http::{Method, StatusCode};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// The upstream timeout of these tests, in seconds.
    const TIMEOUT: u64 = 1;
    const SHASUM: &str = "5f8a5d2a4c2e0f7b9c1d3e5f7a9b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5b";
    const VERSIONS: &str = r#"{"versions":[{"version":"3.9.1","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}"#;
    const MODULE_VERSIONS: &str = r#"{"modules":[{"versions":[{"version":"0.1.0"}]}]}"#;

    fn platform_meta() -> String {
        serde_json::json!({
            "os": "linux",
            "arch": "amd64",
            "filename": "terraform-provider-random_3.9.1_linux_amd64.zip",
            "download_url": "http://localhost:4000/terraform/v1/providers/download/hashicorp/random/3.9.1/terraform-provider-random_3.9.1_linux_amd64.zip",
            "shasum": SHASUM,
            "_nora_upstream_url": "https://releases.example.invalid/terraform-provider-random_3.9.1_linux_amd64.zip",
        })
        .to_string()
    }

    /// Every Terraform metadata path, with what its stale answer must hold of the stored copy.
    const PATHS: [&str; 5] = [
        "/terraform/registry.terraform.io/hashicorp/random/index.json",
        "/terraform/registry.terraform.io/hashicorp/random/3.9.1.json",
        "/terraform/v1/providers/hashicorp/random/versions",
        "/terraform/v1/providers/hashicorp/random/3.9.1/download/linux/amd64",
        "/terraform/v1/modules/hashicorp/consul/aws/versions",
    ];

    /// The answer to `uri` holds the stored copy.
    fn holds_the_copy(uri: &str, body: &[u8]) {
        let json: serde_json::Value = serde_json::from_slice(body).unwrap();
        match uri {
            u if u.ends_with("index.json") => {
                assert!(json["versions"]["3.9.1"].is_object(), "{uri}: {json}")
            }
            u if u.ends_with("3.9.1.json") => assert_eq!(
                json["archives"]["linux_amd64"]["hashes"][0],
                format!("zh:{SHASUM}"),
                "{uri}: {json}"
            ),
            u if u.ends_with("/download/linux/amd64") => {
                assert_eq!(json["shasum"], SHASUM, "{uri}: {json}");
                assert!(json.get("_nora_upstream_url").is_none(), "{uri}: {json}");
            }
            u if u.contains("/modules/") => {
                assert_eq!(json["modules"][0]["versions"][0]["version"], "0.1.0")
            }
            _ => assert_eq!(json["versions"][0]["version"], "3.9.1", "{uri}: {json}"),
        }
    }

    /// An upstream that accepts every connection and never answers, as an address routed nowhere
    /// does — not one that refuses the connection. Counts the connections NORA opened to it. Its
    /// own thread accepts, so the count does not wait on the test's runtime.
    async fn blackhole() -> (String, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let opened = Arc::new(AtomicUsize::new(0));
        let count = opened.clone();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for socket in listener.incoming().flatten() {
                held.push(socket);
                count.store(held.len(), Ordering::SeqCst);
            }
        });
        (url, opened)
    }

    /// A NORA asking `upstream`, holding a copy of every path stored `ttl` seconds of
    /// `metadata_ttl` ago (`0` — expired).
    async fn warm(
        upstream: String,
        ttl: i64,
        serve_stale: bool,
    ) -> crate::test_helpers::TestContext {
        warm_with(upstream, move |cfg| {
            cfg.terraform.proxy_timeout = TIMEOUT;
            cfg.terraform.metadata_ttl = ttl;
            cfg.terraform.serve_stale = serve_stale;
        })
        .await
    }

    /// A NORA asking `upstream` with `customize` over the default settings, holding a copy of
    /// every path.
    async fn warm_with(
        upstream: String,
        customize: impl FnOnce(&mut crate::config::Config),
    ) -> crate::test_helpers::TestContext {
        let ctx = create_test_context_with_config(move |cfg| {
            cfg.terraform.enabled = true;
            cfg.terraform.proxy = Some(upstream);
            customize(cfg);
        });
        for (key, body) in [
            (
                "terraform/providers/hashicorp/random/versions.json",
                VERSIONS.to_string(),
            ),
            (
                "terraform/providers/hashicorp/random/3.9.1/linux_amd64.json",
                platform_meta(),
            ),
            (
                "terraform/modules/hashicorp/consul/aws/versions.json",
                MODULE_VERSIONS.to_string(),
            ),
        ] {
            ctx.state.storage.put(key, body.as_bytes()).await.unwrap();
        }
        ctx
    }

    fn header<'a>(resp: &'a axum::http::Response<axum::body::Body>, name: &str) -> Option<&'a str> {
        resp.headers().get(name).and_then(|v| v.to_str().ok())
    }

    /// The reporter's case on every metadata path: a warm, expired copy and an upstream that never
    /// answers. One attempt, the copy within one timeout, marked stale, a warning logged.
    #[tokio::test]
    async fn a_copy_the_upstream_cannot_revalidate_is_served_within_one_timeout_marked_stale() {
        let mut wrong = Vec::new();
        for uri in PATHS {
            let (upstream, opened) = blackhole().await;
            let ctx = warm(upstream, 0, true).await;
            let started = Instant::now();
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            let took = started.elapsed();
            let asked = opened.load(Ordering::SeqCst);
            let status = resp.status();
            let stale = header(&resp, "x-nora-stale").map(str::to_string);
            let cache = header(&resp, "cache-control").map(str::to_string);
            if status != StatusCode::OK
                || stale.as_deref() != Some("true")
                || cache.as_deref() != Some("public, max-age=0, must-revalidate")
                || asked != 1
                || took >= Duration::from_secs(2 * TIMEOUT)
            {
                wrong.push(format!(
                    "{uri}: {status}, x-nora-stale {stale:?}, cache-control {cache:?}, \
                     upstream asked {asked}x, answered after {took:.1?}"
                ));
                continue;
            }
            holds_the_copy(uri, &body_bytes(resp).await);
        }
        // The warning is checked on quick answers (an upstream that refuses the connection), each
        // in a capture started right before it. Another test's thread can switch every capture off
        // while a request is in flight (tracing-core 0.1.36 `callsite.rs:407-421`: a `JustOne`
        // rebuild takes the level of the rebuilding thread, which has no subscriber), so the
        // window is kept to milliseconds; the warning's callsite is registered first.
        prime_the_warning().await;
        let quick = warm("http://127.0.0.1:1".to_string(), 0, true).await;
        for uri in PATHS {
            let (log, _capture) = LogCapture::start();
            send(&quick.app, Method::GET, uri, "").await;
            let warned = log
                .text()
                .lines()
                .any(|l| l.contains("WARN") && l.contains("stale") && l.contains("terraform"));
            if !warned {
                wrong.push(format!("{uri}: no warning that a stale copy was served"));
            }
        }
        assert!(
            wrong.is_empty(),
            "a stale copy must come within one {TIMEOUT} s timeout, asked once, marked, logged:\n{}",
            wrong.join("\n")
        );
    }

    /// Every stale answer is counted, on every metadata path. Many requests, so parallel tests
    /// cannot make up the count; an upstream that refuses the connection keeps them quick.
    #[tokio::test]
    async fn every_stale_answer_is_counted() {
        let ctx = warm("http://127.0.0.1:1".to_string(), 0, true).await;
        let served = || {
            crate::metrics::PROXY_STALE_SERVED_TOTAL
                .with_label_values(&["terraform"])
                .get()
        };
        const N: u64 = 16;
        let mut uncounted = Vec::new();
        for uri in PATHS {
            let before = served();
            for _ in 0..N {
                let resp = send(&ctx.app, Method::GET, uri, "").await;
                assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            }
            if served() < before + N {
                uncounted.push(uri);
            }
        }
        assert!(
            uncounted.is_empty(),
            "stale answers not counted: {uncounted:?}"
        );
    }

    /// No copy to fall back to: the failed request is still asked twice, and the answer is 502.
    /// The same with a copy the operator does not want served stale.
    #[tokio::test]
    async fn without_a_copy_to_serve_the_upstream_is_still_asked_twice() {
        for uri in PATHS {
            let (upstream, opened) = blackhole().await;
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.terraform.enabled = true;
                cfg.terraform.proxy = Some(upstream);
                cfg.terraform.proxy_timeout = TIMEOUT;
            });
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{uri}");
            assert!(resp.headers().get("x-nora-stale").is_none(), "{uri}");
            assert_eq!(
                opened.load(Ordering::SeqCst),
                2,
                "{uri}: cold miss not retried"
            );
        }
        for uri in PATHS {
            let (upstream, opened) = blackhole().await;
            let ctx = warm(upstream, 0, false).await;
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{uri}");
            assert!(resp.headers().get("x-nora-stale").is_none(), "{uri}");
            assert_eq!(
                opened.load(Ordering::SeqCst),
                2,
                "{uri}: serve_stale=false, not retried"
            );
        }
    }

    /// A copy within its metadata TTL is answered without the upstream, unmarked.
    #[tokio::test]
    async fn a_fresh_copy_is_served_without_the_upstream() {
        for uri in PATHS {
            let (upstream, opened) = blackhole().await;
            let ctx = warm(upstream, 300, true).await;
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            assert!(resp.headers().get("x-nora-stale").is_none(), "{uri}");
            assert_eq!(
                header(&resp, "cache-control"),
                Some("public, max-age=60, must-revalidate"),
                "{uri}"
            );
            assert_eq!(
                opened.load(Ordering::SeqCst),
                0,
                "{uri}: fresh copy revalidated"
            );
            holds_the_copy(uri, &body_bytes(resp).await);
        }
    }

    /// An expired copy the upstream revalidates is answered from the upstream, with no stale mark.
    #[tokio::test]
    async fn a_revalidation_the_upstream_answers_carries_no_stale_marks() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        for (route, body) in [
            (
                "/v1/providers/hashicorp/random/versions",
                VERSIONS.to_string(),
            ),
            (
                "/v1/providers/hashicorp/random/3.9.1/download/linux/amd64",
                platform_meta(),
            ),
            (
                "/v1/modules/hashicorp/consul/aws/versions",
                MODULE_VERSIONS.to_string(),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;
        }
        for uri in PATHS {
            let ctx = warm(server.uri(), 0, true).await;
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            assert!(resp.headers().get("x-nora-stale").is_none(), "{uri}");
            assert_eq!(
                header(&resp, "cache-control"),
                Some("public, max-age=60, must-revalidate"),
                "{uri}"
            );
            holds_the_copy(uri, &body_bytes(resp).await);
        }
    }

    /// A stored provider archive and a stored module source address are answered without asking
    /// the upstream, however long it would take to answer.
    #[tokio::test]
    async fn a_stored_archive_does_not_wait_for_the_upstream() {
        let (upstream, opened) = blackhole().await;
        let ctx = warm(upstream, 0, true).await;
        let archive = b"PK\x03\x04 provider archive";
        ctx.state
            .storage
            .put(
                "terraform/download/hashicorp/random/3.9.1/terraform-provider-random_3.9.1_linux_amd64.zip",
                archive,
            )
            .await
            .unwrap();
        ctx.state
            .storage
            .put(
                "terraform/modules/hashicorp/consul/aws/0.1.0/_source_url",
                b"https://example.invalid/consul-0.1.0.tar.gz",
            )
            .await
            .unwrap();
        let started = Instant::now();
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/providers/download/hashicorp/random/3.9.1/terraform-provider-random_3.9.1_linux_amd64.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_bytes(resp).await.as_ref(), archive);
        let resp = send(
            &ctx.app,
            Method::GET,
            "/terraform/v1/modules/hashicorp/consul/aws/0.1.0/download",
            "",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(resp.headers().get("x-terraform-get").is_some());
        assert!(started.elapsed() < Duration::from_secs(TIMEOUT));
        assert_eq!(
            opened.load(Ordering::SeqCst),
            0,
            "a stored file waited for the upstream"
        );
    }

    /// The warning's callsite registered before a capture starts (see the first test).
    async fn prime_the_warning() {
        let primer = warm("http://127.0.0.1:1".to_string(), 0, true).await;
        for uri in PATHS {
            send(&primer.app, Method::GET, uri, "").await;
        }
    }

    /// An open breaker says the upstream is down without asking it: a stored copy is served at
    /// once, marked stale like any other, logged and counted; the upstream is not asked.
    #[tokio::test]
    async fn an_open_breaker_serves_the_copy_at_once() {
        prime_the_warning().await;
        let mut wrong = Vec::new();
        for uri in PATHS {
            let (upstream, opened) = blackhole().await;
            let ctx = warm_with(upstream, |cfg| {
                cfg.terraform.proxy_timeout = TIMEOUT;
                cfg.terraform.metadata_ttl = 0;
                cfg.circuit_breaker.enabled = true;
                cfg.circuit_breaker.reset_timeout = 3600;
            })
            .await;
            ctx.state.circuit_breaker.open_for_test("terraform");
            let (log, _capture) = LogCapture::start();
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            let status = resp.status();
            let stale = header(&resp, "x-nora-stale").map(str::to_string);
            let cache = header(&resp, "cache-control").map(str::to_string);
            let asked = opened.load(Ordering::SeqCst);
            let warned = log
                .text()
                .lines()
                .any(|l| l.contains("WARN") && l.contains("stale") && l.contains("terraform"));
            if status != StatusCode::OK
                || stale.as_deref() != Some("true")
                || cache.as_deref() != Some("public, max-age=0, must-revalidate")
                || asked != 0
                || !warned
            {
                wrong.push(format!(
                    "{uri}: {status}, x-nora-stale {stale:?}, cache-control {cache:?}, \
                     upstream asked {asked}x, warned {warned}"
                ));
                continue;
            }
            holds_the_copy(uri, &body_bytes(resp).await);
        }
        assert!(
            wrong.is_empty(),
            "behind an open breaker the stored copy must be served at once, marked stale:\n{}",
            wrong.join("\n")
        );
    }

    /// With no stored copy an open breaker is still the 503 with `Retry-After` it was.
    #[tokio::test]
    async fn an_open_breaker_without_a_copy_is_still_503() {
        for uri in PATHS {
            let (upstream, opened) = blackhole().await;
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.terraform.enabled = true;
                cfg.terraform.proxy = Some(upstream);
                cfg.terraform.proxy_timeout = TIMEOUT;
                cfg.circuit_breaker.enabled = true;
                cfg.circuit_breaker.reset_timeout = 3600;
            });
            ctx.state.circuit_breaker.open_for_test("terraform");
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
            assert_eq!(header(&resp, "retry-after"), Some("30"), "{uri}");
            assert!(resp.headers().get("x-nora-stale").is_none(), "{uri}");
            assert_eq!(opened.load(Ordering::SeqCst), 0, "{uri}");
        }
    }

    /// How long Terraform waits for one network mirror request, in seconds: measured with
    /// Terraform 1.9.8 — an `index.json` answered after 9 s is taken, after 12 s the request is
    /// abandoned and retried once (#1230).
    const TERRAFORM_WAITS: u64 = 10;

    /// The reporter's setup with every timeout at its default: an upstream that never answers
    /// and an expired copy. The copy comes well before Terraform gives up, on every path at once.
    #[tokio::test]
    async fn with_default_timeouts_a_copy_comes_before_terraform_gives_up() {
        let defaults = crate::config::TerraformConfig::default();
        assert_eq!(defaults.proxy_timeout, 30, "the default this test is about");
        let answers = futures::future::join_all(PATHS.iter().map(|uri| async move {
            let (upstream, opened) = blackhole().await;
            let ctx = warm_with(upstream, |cfg| cfg.terraform.metadata_ttl = 0).await;
            let started = Instant::now();
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            let took = started.elapsed();
            let stale = header(&resp, "x-nora-stale").map(str::to_string);
            (
                *uri,
                resp.status(),
                stale,
                took,
                opened.load(Ordering::SeqCst),
            )
        }))
        .await;
        let wrong: Vec<String> = answers
            .iter()
            .filter(|(_, status, stale, took, asked)| {
                *status != StatusCode::OK
                    || stale.as_deref() != Some("true")
                    || *took >= Duration::from_secs(6)
                    || *asked != 1
            })
            .map(|(uri, status, stale, took, asked)| {
                format!("{uri}: {status}, x-nora-stale {stale:?}, after {took:.1?}, asked {asked}x")
            })
            .collect();
        assert!(
            wrong.is_empty(),
            "with default timeouts a stored copy must come within 6 s, Terraform waits \
             {TERRAFORM_WAITS} s:\n{}",
            wrong.join("\n")
        );
    }

    /// With no stored copy the short revalidation ceiling does not apply: each of the two
    /// attempts waits the full proxy timeout before the 502.
    #[tokio::test]
    async fn without_a_copy_the_full_proxy_timeout_is_waited() {
        const PROXY: u64 = 2;
        let answers = futures::future::join_all(PATHS.iter().map(|uri| async move {
            let (upstream, opened) = blackhole().await;
            let ctx = create_test_context_with_config(move |cfg| {
                cfg.terraform.enabled = true;
                cfg.terraform.proxy = Some(upstream);
                cfg.terraform.proxy_timeout = PROXY;
                cfg.terraform.revalidate_timeout = 1;
            });
            let started = Instant::now();
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            (
                *uri,
                resp.status(),
                started.elapsed(),
                opened.load(Ordering::SeqCst),
            )
        }))
        .await;
        for (uri, status, took, asked) in answers {
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{uri}");
            assert_eq!(asked, 2, "{uri}");
            assert!(
                took >= Duration::from_secs(2 * PROXY),
                "{uri}: gave up after {took:?}, the proxy timeout is {PROXY} s per attempt"
            );
        }
    }

    const DOWNLOAD_META: &str =
        "/terraform/v1/providers/hashicorp/random/3.9.1/download/linux/amd64";
    const VERSION_JSON: &str = "/terraform/registry.terraform.io/hashicorp/random/3.9.1.json";

    /// The key each path falls back to.
    fn fallback_key(uri: &str) -> &'static str {
        match uri {
            DOWNLOAD_META => "terraform/providers/hashicorp/random/3.9.1/linux_amd64.json",
            u if u.contains("/modules/") => "terraform/modules/hashicorp/consul/aws/versions.json",
            _ => "terraform/providers/hashicorp/random/versions.json",
        }
    }

    /// An upstream that fails the first request with 503 and answers every later one.
    async fn flaky_upstream() -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        for (route, body) in [
            (
                "/v1/providers/hashicorp/random/versions",
                VERSIONS.to_string(),
            ),
            (
                "/v1/providers/hashicorp/random/3.9.1/download/linux/amd64",
                platform_meta(),
            ),
            (
                "/v1/modules/hashicorp/consul/aws/versions",
                MODULE_VERSIONS.to_string(),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_string(body))
                .mount(&server)
                .await;
        }
        server
    }

    /// Review finding 2: a stored copy that is not JSON is no fallback, so it does not cost the
    /// request its retry: an upstream that fails once and then answers gives the fresh answer, as
    /// it did before #1230, and the unusable copy is never served.
    #[tokio::test]
    async fn an_unusable_copy_keeps_the_retry() {
        let mut wrong = Vec::new();
        for uri in PATHS {
            let server = flaky_upstream().await;
            let ctx = warm_with(server.uri(), |cfg| {
                cfg.terraform.proxy_timeout = TIMEOUT;
                cfg.terraform.metadata_ttl = 0;
            })
            .await;
            ctx.state
                .storage
                .put(fallback_key(uri), b"{ not json")
                .await
                .unwrap();
            let resp = send(&ctx.app, Method::GET, uri, "").await;
            let status = resp.status();
            let stale = header(&resp, "x-nora-stale").map(str::to_string);
            let body = body_bytes(resp).await;
            let parsed = serde_json::from_slice::<serde_json::Value>(&body).is_ok();
            let asked = server.received_requests().await.unwrap().len();
            if status != StatusCode::OK || stale.is_some() || !parsed || asked < 2 {
                wrong.push(format!(
                    "{uri}: {status}, x-nora-stale {stale:?}, JSON body {parsed}, upstream asked {asked}x"
                ));
                continue;
            }
            holds_the_copy(uri, &body);
        }
        assert!(
            wrong.is_empty(),
            "an unusable copy must not stop the retry:\n{}",
            wrong.join("\n")
        );
    }

    /// An upstream answer that is not JSON is a failed upstream for the mirror paths: it is not
    /// stored over a usable copy, and the copy is served stale.
    #[tokio::test]
    async fn a_garbled_version_list_is_not_stored() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<html>maintenance</html>"))
            .mount(&server)
            .await;
        let ctx = warm_with(server.uri(), |cfg| {
            cfg.terraform.proxy_timeout = TIMEOUT;
            cfg.terraform.metadata_ttl = 0;
        })
        .await;
        let resp = send(&ctx.app, Method::GET, PATHS[0], "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(header(&resp, "x-nora-stale"), Some("true"));
        holds_the_copy(PATHS[0], &body_bytes(resp).await);
        // A background write would land within this.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let stored = ctx
            .state
            .storage
            .get("terraform/providers/hashicorp/random/versions.json")
            .await
            .unwrap();
        assert_eq!(
            stored.as_ref(),
            VERSIONS.as_bytes(),
            "the copy was overwritten"
        );
    }

    /// Review finding 3: a stale version list that answers nothing — a version it does not list
    /// (404), or a platform whose metadata cannot be had (502) — is not logged or counted as a
    /// stale answer. Many requests, so other tests' stale answers cannot make up the count.
    #[tokio::test]
    async fn a_stale_list_that_answers_nothing_is_not_counted() {
        let behind_open_breaker = |cfg: &mut crate::config::Config| {
            cfg.terraform.proxy_timeout = TIMEOUT;
            cfg.terraform.metadata_ttl = 0;
            cfg.circuit_breaker.enabled = true;
            cfg.circuit_breaker.reset_timeout = 3600;
        };
        let served = warm_with("http://127.0.0.1:1".to_string(), behind_open_breaker).await;
        served.state.circuit_breaker.open_for_test("terraform");
        let ctx = warm_with("http://127.0.0.1:1".to_string(), behind_open_breaker).await;
        ctx.state.circuit_breaker.open_for_test("terraform");
        ctx.state
            .storage
            .delete("terraform/providers/hashicorp/random/3.9.1/linux_amd64.json")
            .await
            .unwrap();
        prime_the_warning().await;
        // The capture starts right before the requests, as in the first test.
        let (log, _capture) = LogCapture::start();
        let warnings = || {
            log.text()
                .lines()
                .filter(|l| l.contains("WARN") && l.contains("serving stale"))
                .count()
        };
        // The control: a stale answer that is served is logged.
        let resp = send(&served.app, Method::GET, PATHS[0], "").await;
        assert_eq!(header(&resp, "x-nora-stale"), Some("true"));
        assert_eq!(warnings(), 1, "the control is not logged: {}", log.text());

        let counted = || {
            crate::metrics::PROXY_STALE_SERVED_TOTAL
                .with_label_values(&["terraform"])
                .get()
        };
        const N: u64 = 200;
        let before = counted();
        for _ in 0..N {
            let missing = "/terraform/registry.terraform.io/hashicorp/random/4.0.0.json";
            let resp = send(&ctx.app, Method::GET, missing, "").await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            let resp = send(&ctx.app, Method::GET, VERSION_JSON, "").await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        }
        let grew = counted() - before;
        assert!(
            grew < 2 * N,
            "{grew} stale answers counted for {} requests that were 404 and 502",
            2 * N
        );
        assert_eq!(warnings(), 1, "a 404 or 502 was logged as a stale answer");
    }
}
