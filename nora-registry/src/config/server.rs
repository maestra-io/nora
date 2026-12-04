// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Server and TLS configuration.

use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_server_host")]
    pub host: String,
    #[serde(default = "default_server_port")]
    pub port: u16,
    /// Public URL for generating pull commands (e.g., "registry.example.com")
    #[serde(default)]
    pub public_url: Option<String>,
    /// Maximum request body size in MB (default: 2048 = 2GB)
    #[serde(default = "default_body_limit_mb")]
    pub body_limit_mb: usize,
    /// Coalesce concurrent upstream fetches for the same key on a cache miss
    /// (single-flight, #595). Default `true`; set `false` to disable and let
    /// every concurrent request fetch independently (kill-switch).
    #[serde(default = "default_proxy_coalesce")]
    pub proxy_coalesce: bool,
    /// Trust upstream-provided publish dates (`published`/`time`/`created_at`/
    /// `upload_time`/etc.) when enforcing `min_release_age` curation. Default
    /// `false` (secure, ADR-8): an attacker controlling/MITM-ing an upstream
    /// registry could spoof an OLD date so a freshly-published malicious package
    /// appears old and bypasses the new-package quarantine. When `false`, NORA
    /// derives the package age from its OWN cache timestamp (mtime) instead.
    /// Set `true` to restore the legacy behavior of trusting upstream dates.
    /// NB: with `false`, age is measured from when NORA first cached the
    /// artifact (cache-age), not its real publish date — a long-published
    /// package just cached will be quarantined for `min_release_age`.
    #[serde(default = "default_trust_upstream_dates")]
    pub trust_upstream_dates: bool,
    /// Let the server's upstream clients reach loopback, private, link-local and metadata
    /// addresses. Default `false`: a redirect hop to such an address, or an upstream or JWKS
    /// host that resolves only to such addresses, fails the fetch (502), so an upstream cannot
    /// send NORA to its own internal listener or to a cluster-internal service. Set `true` to
    /// proxy an internal registry by a private address. Env `NORA_ALLOW_PRIVATE_UPSTREAMS`.
    #[serde(default)]
    pub allow_private_upstreams: bool,
    /// Seconds in-flight requests get to finish after SIGTERM/SIGINT before the
    /// connections still open are closed and shutdown continues (#1016). A client that
    /// stops reading could otherwise hold the process until the orchestrator kills it,
    /// losing the audit drain and the token flush. Default 15: with the scheduler wait
    /// (up to 10 s) it fits Kubernetes' default 30 s grace period.
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout: u64,
    /// Seconds a client has to send a complete request head: the first one of a connection
    /// from the accept, a later one from its first byte. A client that sends its head a byte
    /// at a time cannot hold a connection longer. Default 30.
    #[serde(default = "default_header_read_timeout")]
    pub header_read_timeout: u64,
    /// Seconds an idle keep-alive connection waits for the next request before it is
    /// closed. Default 120: above the idle timeout of the reverse proxies in front (traefik
    /// keeps idle backend connections 90 s, nginx 60 s), so the proxy, not NORA, closes an
    /// idle connection and never sends a request into one NORA is closing.
    #[serde(default = "default_keep_alive_timeout")]
    pub keep_alive_timeout: u64,
    /// Open client connections at most. Past it new connections wait in the listen backlog
    /// until one closes. Keep it below the process's open-file limit. Default 4096.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Seconds a connection may wait on its client past the request head, for request body
    /// bytes or for the client to read the response, before it is closed. An idle window,
    /// not a total: a slow transfer that moves within each window, and time the server takes
    /// itself (a handler, an upstream fetch), are never cut. Closes are logged and counted in
    /// `nora_connections_stalled_total`. Default 120, above traefik's 90 s idle; 0 = no limit.
    #[serde(default = "default_body_idle_timeout")]
    pub body_idle_timeout: u64,
    /// Seconds without a finished maintenance tick (upload-session expiry, storage
    /// reachability; one every 30 s) after which `/health` answers 503, so an
    /// orchestrator restarts the process. A tick is cut, and counts as finished, after a third
    /// of what this leaves past one tick (90 s for the default), so one waiting on a store
    /// that does not answer fails `/ready`, not liveness. Default 300; at least 90, three
    /// ticks: one failing tick and a slow one must not fail liveness.
    #[serde(default = "default_maintenance_stall_secs")]
    pub maintenance_stall_secs: u64,
    /// Port of an internal listener (same `host`) serving the detailed `/health`,
    /// `/ready` and `/metrics`, for the kubelet and the Prometheus scrape. When set,
    /// the main port no longer serves `/metrics`, and its `/health` reports the status
    /// only (no version, storage backend, registries, upstream breaker state). Keep
    /// the internal port off the public ingress. Default unset (all on `port`);
    /// `NORA_INTERNAL_PORT=0` unsets it.
    #[serde(default)]
    pub internal_port: Option<u16>,
    /// Port of a listener (same `host`) for the Teleport app agent. It serves the same
    /// routes as `port` but never trusts X-Forwarded-For / X-Real-IP (the client address
    /// is the TCP peer), and it is the port where `auth.teleport` reads the identity
    /// header. Default unset; `NORA_TELEPORT_PORT=0` unsets it.
    #[serde(default)]
    pub teleport_port: Option<u16>,
    /// Maximum body in MB of a publish that is buffered in memory (npm, Maven,
    /// Cargo, deb, rpm); a bigger one is answered 413. Bounded by `body_limit_mb` and by
    /// a non-zero `publish_inflight_mb` (a warning at start names that cut).
    /// Streamed uploads (Docker blobs, raw, NuGet push, PyPI upload) have their own
    /// caps. Default 512.
    #[serde(default = "default_publish_body_limit_mb")]
    pub publish_body_limit_mb: usize,
    /// MB all buffered publish bodies (see `publish_body_limit_mb`) may hold in memory at
    /// once. A publish that would pass it is refused with 503 + `Retry-After` as its body
    /// arrives (counted as `publish_busy` in `nora_spool_failures_total`); a body bigger
    /// than the whole budget is a 413. Default 2048; 0 = no budget.
    #[serde(default = "default_publish_inflight_mb")]
    pub publish_inflight_mb: u64,
    /// Proxied NuGet/npm/PyPI/Maven artifacts larger than this many MB are never held in
    /// memory whole: a cold miss is spooled to a temp file under `spool_dir`
    /// and served from it, a cache hit is streamed from storage with its digest
    /// checked as it streams. Smaller ones are buffered as before. Default 16;
    /// 0 buffers everything.
    #[serde(default = "default_stream_threshold_mb")]
    pub stream_threshold_mb: u64,
    /// Directory of the disk spools: proxied artifacts above `stream_threshold_mb`
    /// (`proxy-spool/`), NuGet pushes (`nuget-uploads/`), PyPI uploads
    /// (`pypi-uploads/`), raw uploads (`raw-uploads/`) and Hugging Face cache fills
    /// (`hf-proxy/`). Default `{storage.path}/tmp`. Point it at a volume of its
    /// own so a full spool cannot starve the tokens and the quarantine ledger.
    #[serde(default)]
    pub spool_dir: Option<String>,
    /// MB all spools may hold at once. A transfer that would exceed it is refused
    /// with 503 + `Retry-After` (counted in `nora_spool_failures_total`); keep it
    /// below the spool volume's size. Default 4096; 0 = no budget.
    #[serde(default = "default_spool_max_mb")]
    pub spool_max_mb: u64,
    /// Largest upstream artifact body in MB nora proxies: a bigger one is refused
    /// with 507 on its `Content-Length`, or as soon as the running count crosses the
    /// cap. Default 2048; 0 = no cap.
    #[serde(default = "default_proxy_max_artifact_mb")]
    pub proxy_max_artifact_mb: u64,
    /// Largest upstream body in MB nora reads whole into memory: the metadata of
    /// every format (a packument, a registration index, a simple page) and the
    /// artifacts of the formats that do not spool to disk. A bigger one is refused
    /// with 507 on its `Content-Length`, or as soon as the running count crosses the
    /// cap, instead of being buffered until the process is OOM-killed. Default 512
    /// (the largest npm packuments are about 40 MB); 0 = no cap. Not a bound on the
    /// artifacts that spool (NuGet, npm, PyPI, Maven, helm, apk, GitHub): those keep up to
    /// `stream_threshold_mb` in memory whatever this says, and are under this cap only
    /// with `stream_threshold_mb = 0`, when they are held whole in memory.
    #[serde(default = "default_proxy_max_buffered_mb")]
    pub proxy_max_buffered_mb: u64,
    /// Maestra: where people open the web UI to sign in and mint a token, shown on
    /// the `/ui/setup` page (the Teleport app; the UI is not on the public host).
    #[serde(default = "default_ui_docs_login_url")]
    pub ui_docs_login_url: String,
}

pub(super) fn default_ui_docs_login_url() -> String {
    String::from("https://packages.teleport.maestra.io")
}

/// Seconds traefik, by default, keeps an idle connection to a backend. A `keep_alive_timeout`
/// not above it lets NORA close an idle connection the proxy is about to reuse.
pub const PROXY_IDLE_SECS: u64 = 90;

/// The smallest `maintenance_stall_secs`: three maintenance ticks.
pub const MIN_MAINTENANCE_STALL_SECS: u64 = 90;

pub(super) fn default_server_host() -> String {
    String::from("127.0.0.1")
}

pub(super) fn default_server_port() -> u16 {
    4000
}

pub(super) fn default_body_limit_mb() -> usize {
    2048 // 2GB - enough for any Docker image
}

pub(super) fn default_proxy_coalesce() -> bool {
    true
}

pub(super) fn default_trust_upstream_dates() -> bool {
    false
}

pub(super) fn default_shutdown_timeout() -> u64 {
    15
}

pub(super) fn default_header_read_timeout() -> u64 {
    30
}

pub(super) fn default_keep_alive_timeout() -> u64 {
    120
}

pub(super) fn default_max_connections() -> usize {
    4096
}

pub(super) fn default_body_idle_timeout() -> u64 {
    120
}

pub(super) fn default_publish_body_limit_mb() -> usize {
    512
}

pub(super) fn default_publish_inflight_mb() -> u64 {
    2048
}

pub(super) fn default_stream_threshold_mb() -> u64 {
    16
}

pub(super) fn default_spool_max_mb() -> u64 {
    4096
}

pub(super) fn default_proxy_max_artifact_mb() -> u64 {
    2048
}

pub(super) fn default_proxy_max_buffered_mb() -> u64 {
    512
}

pub(super) fn default_maintenance_stall_secs() -> u64 {
    300
}

/// TLS configuration for NORA's outbound connections: upstream registries, import, and the S3 or
/// GCS storage client.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    /// Path to a PEM-encoded CA certificate bundle, trusted in addition to the system CAs by the
    /// upstream and import clients and by the S3/GCS storage client (#1186)
    #[serde(default)]
    pub ca_cert: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_server_host(),
            port: default_server_port(),
            public_url: None,
            body_limit_mb: default_body_limit_mb(),
            proxy_coalesce: default_proxy_coalesce(),
            shutdown_timeout: default_shutdown_timeout(),
            header_read_timeout: default_header_read_timeout(),
            keep_alive_timeout: default_keep_alive_timeout(),
            max_connections: default_max_connections(),
            body_idle_timeout: default_body_idle_timeout(),
            maintenance_stall_secs: default_maintenance_stall_secs(),
            trust_upstream_dates: default_trust_upstream_dates(),
            allow_private_upstreams: false,
            internal_port: None,
            teleport_port: None,
            publish_body_limit_mb: default_publish_body_limit_mb(),
            publish_inflight_mb: default_publish_inflight_mb(),
            stream_threshold_mb: default_stream_threshold_mb(),
            spool_dir: None,
            spool_max_mb: default_spool_max_mb(),
            proxy_max_artifact_mb: default_proxy_max_artifact_mb(),
            proxy_max_buffered_mb: default_proxy_max_buffered_mb(),
            ui_docs_login_url: default_ui_docs_login_url(),
        }
    }
}

impl ServerConfig {
    /// Byte cap of a buffered publish body: `publish_body_limit_mb`, never above
    /// the global `body_limit_mb`.
    pub fn publish_body_limit(&self) -> usize {
        self.publish_body_limit_mb
            .min(self.body_limit_mb)
            .saturating_mul(1024 * 1024)
    }

    /// `stream_threshold_mb` in bytes; 0 = never stream.
    pub fn stream_threshold(&self) -> u64 {
        self.stream_threshold_mb.saturating_mul(1024 * 1024)
    }

    /// `proxy_max_artifact_mb` in bytes; `None` = no cap.
    pub fn proxy_max_artifact(&self) -> Option<u64> {
        (self.proxy_max_artifact_mb > 0)
            .then(|| self.proxy_max_artifact_mb.saturating_mul(1024 * 1024))
    }

    /// `proxy_max_buffered_mb` in bytes; `None` = no cap.
    pub fn proxy_max_buffered(&self) -> Option<u64> {
        (self.proxy_max_buffered_mb > 0)
            .then(|| self.proxy_max_buffered_mb.saturating_mul(1024 * 1024))
    }

    /// The spool directory: `spool_dir`, else `{storage_path}/tmp`.
    pub fn spool_dir(&self, storage_path: &str) -> std::path::PathBuf {
        match &self.spool_dir {
            Some(dir) => dir.into(),
            None => std::path::Path::new(storage_path).join("tmp"),
        }
    }

    /// Format bind address for `TcpListener::bind`.
    ///
    /// IPv6 addresses contain colons and need bracket notation (`[::]:4000`)
    /// to avoid ambiguity with the host:port separator (#569).
    pub fn bind_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Build the base URL advertised to clients (npm/docker/nuget service
    /// index, UI install commands). Single source of truth for client-facing
    /// URLs — handlers and UI must not reconstruct it inline.
    ///
    /// Returns `public_url` (trailing slash trimmed) if set, otherwise falls
    /// back to `http://{host}:{port}`. The fallback only makes sense for a
    /// routable bind address; `validate()` rejects a wildcard bind without a
    /// public_url and warns on a loopback public_url (#510, #590), so a broken
    /// URL never silently ships.
    pub fn public_base_url(&self) -> String {
        let base = self
            .public_url
            .as_deref()
            .map(|u| u.trim_end_matches('/').to_string())
            // Reuse bind_addr() so IPv6 literals get bracket notation
            // (`http://[::1]:4000`) — keeping the authority format consistent
            // with the listen address and avoiding drift.
            .unwrap_or_else(|| format!("http://{}", self.bind_addr()));
        debug_assert!(
            base.starts_with("http://") || base.starts_with("https://"),
            "public_base_url must carry an http(s) scheme: {base}"
        );
        base
    }

    /// Host authority (`host[:port]`) advertised to clients, without scheme.
    ///
    /// For registry references that take no URL scheme — e.g.
    /// `docker pull {host}/repo:tag`. Derived from [`Self::public_base_url`]
    /// so it shares the single source of truth.
    pub fn public_host(&self) -> String {
        let base = self.public_base_url();
        base.strip_prefix("https://")
            .or_else(|| base.strip_prefix("http://"))
            .unwrap_or(&base)
            .trim_end_matches('/')
            .to_string()
    }

    /// Path prefix the UI must prepend to its root-absolute self-links so it
    /// works when NORA is mounted under a sub-path behind a reverse proxy
    /// (`location /nora/ { proxy_pass http://nora:4000/; }`, trailing slash
    /// strips `/nora`). Derived from the path component of `public_url`, trailing
    /// slash trimmed. Empty when `public_url` is unset or has no path — a no-op
    /// for every root-vhost deploy, which is the common case.
    pub fn base_path(&self) -> String {
        let Some(url) = self.public_url.as_deref() else {
            return String::new();
        };
        // Delegate to the shared "drop scheme + authority, keep path" helper so
        // this and the ansible metadata rewriter cannot drift; trim trailing slash.
        super::url_path_component(url)
            .trim_end_matches('/')
            .to_string()
    }

    /// Apply environment variable overrides for server config.
    pub(super) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_HOST") {
            self.host = val;
        }
        if let Ok(val) = env::var("NORA_PORT") {
            super::parse_env_warn("NORA_PORT", &val, &mut self.port);
        }
        if let Ok(val) = env::var("NORA_PUBLIC_URL") {
            self.public_url = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_UI_DOCS_LOGIN_URL") {
            if !val.is_empty() {
                self.ui_docs_login_url = val;
            }
        }
        if let Ok(val) = env::var("NORA_BODY_LIMIT_MB") {
            super::parse_env_warn("NORA_BODY_LIMIT_MB", &val, &mut self.body_limit_mb);
        }
        if let Ok(val) = env::var("NORA_SHUTDOWN_TIMEOUT") {
            super::parse_env_warn("NORA_SHUTDOWN_TIMEOUT", &val, &mut self.shutdown_timeout);
        }
        if let Ok(val) = env::var("NORA_HEADER_READ_TIMEOUT") {
            super::parse_env_warn(
                "NORA_HEADER_READ_TIMEOUT",
                &val,
                &mut self.header_read_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_INTERNAL_PORT") {
            // 0 = off.
            let mut port = self.internal_port.unwrap_or(0);
            super::parse_env_warn("NORA_INTERNAL_PORT", &val, &mut port);
            self.internal_port = (port > 0).then_some(port);
        }
        if let Ok(val) = env::var("NORA_TELEPORT_PORT") {
            // 0 = off.
            let mut port = self.teleport_port.unwrap_or(0);
            super::parse_env_warn("NORA_TELEPORT_PORT", &val, &mut port);
            self.teleport_port = (port > 0).then_some(port);
        }
        if let Ok(val) = env::var("NORA_KEEP_ALIVE_TIMEOUT") {
            super::parse_env_warn(
                "NORA_KEEP_ALIVE_TIMEOUT",
                &val,
                &mut self.keep_alive_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_MAX_CONNECTIONS") {
            super::parse_env_warn("NORA_MAX_CONNECTIONS", &val, &mut self.max_connections);
        }
        if let Ok(val) = env::var("NORA_BODY_IDLE_TIMEOUT") {
            super::parse_env_warn("NORA_BODY_IDLE_TIMEOUT", &val, &mut self.body_idle_timeout);
        }
        if let Ok(val) = env::var("NORA_STREAM_THRESHOLD_MB") {
            super::parse_env_warn(
                "NORA_STREAM_THRESHOLD_MB",
                &val,
                &mut self.stream_threshold_mb,
            );
        }
        if let Ok(val) = env::var("NORA_SPOOL_DIR") {
            self.spool_dir = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_SPOOL_MAX_MB") {
            super::parse_env_warn("NORA_SPOOL_MAX_MB", &val, &mut self.spool_max_mb);
        }
        if let Ok(val) = env::var("NORA_PROXY_MAX_ARTIFACT_MB") {
            super::parse_env_warn(
                "NORA_PROXY_MAX_ARTIFACT_MB",
                &val,
                &mut self.proxy_max_artifact_mb,
            );
        }
        if let Ok(val) = env::var("NORA_PROXY_MAX_BUFFERED_MB") {
            super::parse_env_warn(
                "NORA_PROXY_MAX_BUFFERED_MB",
                &val,
                &mut self.proxy_max_buffered_mb,
            );
        }
        if let Ok(val) = env::var("NORA_PUBLISH_BODY_LIMIT_MB") {
            super::parse_env_warn(
                "NORA_PUBLISH_BODY_LIMIT_MB",
                &val,
                &mut self.publish_body_limit_mb,
            );
        }
        if let Ok(val) = env::var("NORA_PUBLISH_INFLIGHT_MB") {
            super::parse_env_warn(
                "NORA_PUBLISH_INFLIGHT_MB",
                &val,
                &mut self.publish_inflight_mb,
            );
        }
        if let Ok(val) = env::var("NORA_MAINTENANCE_STALL_SECS") {
            super::parse_env_warn(
                "NORA_MAINTENANCE_STALL_SECS",
                &val,
                &mut self.maintenance_stall_secs,
            );
        }
        if let Ok(val) = env::var("NORA_TRUST_UPSTREAM_DATES") {
            super::parse_env_warn(
                "NORA_TRUST_UPSTREAM_DATES",
                &val,
                &mut self.trust_upstream_dates,
            );
        }
        if let Ok(val) = env::var("NORA_ALLOW_PRIVATE_UPSTREAMS") {
            super::parse_env_warn(
                "NORA_ALLOW_PRIVATE_UPSTREAMS",
                &val,
                &mut self.allow_private_upstreams,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The drain window defaults to 15 s (fits Kubernetes' default 30 s grace period
    /// together with the scheduler wait and the audit drain) and follows the env.
    #[test]
    fn shutdown_timeout_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        assert_eq!(ServerConfig::default().shutdown_timeout, 15);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_SHUTDOWN_TIMEOUT", "4");
        config.apply_env_overrides();
        std::env::remove_var("NORA_SHUTDOWN_TIMEOUT");
        assert_eq!(config.shutdown_timeout, 4);
    }

    /// The connection limits default to a 30 s head, a 120 s idle keep-alive (above
    /// traefik's 90 s) and 4096 connections, and follow the env.
    #[test]
    fn connection_limits_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        let defaults = ServerConfig::default();
        assert_eq!(defaults.header_read_timeout, 30);
        assert_eq!(defaults.keep_alive_timeout, 120);
        assert_eq!(defaults.max_connections, 4096);
        assert_eq!(defaults.body_idle_timeout, 120);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_BODY_IDLE_TIMEOUT", "0");
        config.apply_env_overrides();
        std::env::remove_var("NORA_BODY_IDLE_TIMEOUT");
        assert_eq!(config.body_idle_timeout, 0);
        std::env::set_var("NORA_HEADER_READ_TIMEOUT", "5");
        std::env::set_var("NORA_KEEP_ALIVE_TIMEOUT", "300");
        std::env::set_var("NORA_MAX_CONNECTIONS", "64");
        config.apply_env_overrides();
        std::env::remove_var("NORA_HEADER_READ_TIMEOUT");
        std::env::remove_var("NORA_KEEP_ALIVE_TIMEOUT");
        std::env::remove_var("NORA_MAX_CONNECTIONS");
        assert_eq!(config.header_read_timeout, 5);
        assert_eq!(config.keep_alive_timeout, 300);
        assert_eq!(config.max_connections, 64);
        assert_eq!(defaults.internal_port, None);
        std::env::set_var("NORA_INTERNAL_PORT", "9100");
        config.apply_env_overrides();
        std::env::remove_var("NORA_INTERNAL_PORT");
        assert_eq!(config.internal_port, Some(9100));
        assert_eq!(defaults.teleport_port, None);
        std::env::set_var("NORA_TELEPORT_PORT", "4001");
        config.apply_env_overrides();
        std::env::set_var("NORA_TELEPORT_PORT", "0");
        let mut off = config.clone();
        off.apply_env_overrides();
        std::env::remove_var("NORA_TELEPORT_PORT");
        assert_eq!(config.teleport_port, Some(4001));
        assert_eq!(off.teleport_port, None);
    }

    /// The upstream clients refuse private addresses unless the operator allows them.
    #[test]
    fn allow_private_upstreams_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        assert!(!ServerConfig::default().allow_private_upstreams);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_ALLOW_PRIVATE_UPSTREAMS", "true");
        config.apply_env_overrides();
        std::env::remove_var("NORA_ALLOW_PRIVATE_UPSTREAMS");
        assert!(config.allow_private_upstreams);
    }

    /// The publish cap defaults to 512 MB, follows the env and never exceeds the
    /// global body limit.
    #[test]
    fn publish_body_limit_default_env_override_and_ceiling() {
        let _lock = crate::test_env::env_lock();
        assert_eq!(
            ServerConfig::default().publish_body_limit(),
            512 * 1024 * 1024
        );
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_PUBLISH_BODY_LIMIT_MB", "64");
        config.apply_env_overrides();
        std::env::remove_var("NORA_PUBLISH_BODY_LIMIT_MB");
        assert_eq!(config.publish_body_limit(), 64 * 1024 * 1024);
        config.body_limit_mb = 8;
        assert_eq!(config.publish_body_limit(), 8 * 1024 * 1024);
        // A072: the in-flight budget of all buffered publish bodies.
        assert_eq!(ServerConfig::default().publish_inflight_mb, 2048);
        std::env::set_var("NORA_PUBLISH_INFLIGHT_MB", "0");
        config.apply_env_overrides();
        std::env::remove_var("NORA_PUBLISH_INFLIGHT_MB");
        assert_eq!(config.publish_inflight_mb, 0);
    }

    #[test]
    fn maintenance_stall_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        assert_eq!(ServerConfig::default().maintenance_stall_secs, 300);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_MAINTENANCE_STALL_SECS", "120");
        config.apply_env_overrides();
        std::env::remove_var("NORA_MAINTENANCE_STALL_SECS");
        assert_eq!(config.maintenance_stall_secs, 120);
    }

    fn server(host: &str, port: u16) -> ServerConfig {
        ServerConfig {
            host: host.to_string(),
            port,
            ..ServerConfig::default()
        }
    }

    /// The spool lives under `{storage.path}/tmp` unless moved, with a 4 GB budget
    /// and a 2 GB artifact cap by default; all three follow the env (R2-05).
    #[test]
    fn spool_knobs_default_and_env_override() {
        let _lock = crate::test_env::env_lock();
        let d = ServerConfig::default();
        assert_eq!(
            d.spool_dir("/data/storage"),
            std::path::Path::new("/data/storage/tmp")
        );
        assert_eq!(
            (d.spool_max_mb, d.proxy_max_artifact()),
            (4096, Some(2048 << 20))
        );
        // R4-P14: bodies read whole into memory are capped too.
        assert_eq!(d.proxy_max_buffered(), Some(512 << 20));
        let mut buffered = ServerConfig::default();
        std::env::set_var("NORA_PROXY_MAX_BUFFERED_MB", "64");
        buffered.apply_env_overrides();
        assert_eq!(buffered.proxy_max_buffered(), Some(64 << 20));
        std::env::set_var("NORA_PROXY_MAX_BUFFERED_MB", "0");
        buffered.apply_env_overrides();
        std::env::remove_var("NORA_PROXY_MAX_BUFFERED_MB");
        assert_eq!(buffered.proxy_max_buffered(), None);
        let mut config = ServerConfig::default();
        std::env::set_var("NORA_SPOOL_DIR", "/spool");
        std::env::set_var("NORA_SPOOL_MAX_MB", "100");
        std::env::set_var("NORA_PROXY_MAX_ARTIFACT_MB", "0");
        config.apply_env_overrides();
        std::env::remove_var("NORA_SPOOL_DIR");
        std::env::remove_var("NORA_SPOOL_MAX_MB");
        std::env::remove_var("NORA_PROXY_MAX_ARTIFACT_MB");
        assert_eq!(
            config.spool_dir("/data/storage"),
            std::path::Path::new("/spool")
        );
        assert_eq!(
            (config.spool_max_mb, config.proxy_max_artifact()),
            (100, None)
        );
    }

    #[test]
    fn bind_addr_ipv4() {
        assert_eq!(server("0.0.0.0", 4000).bind_addr(), "0.0.0.0:4000");
        assert_eq!(server("127.0.0.1", 8080).bind_addr(), "127.0.0.1:8080");
    }

    #[test]
    fn bind_addr_ipv6() {
        assert_eq!(server("::", 4000).bind_addr(), "[::]:4000");
        assert_eq!(server("::1", 4000).bind_addr(), "[::1]:4000");
        assert_eq!(
            server("2001:db8::1", 4000).bind_addr(),
            "[2001:db8::1]:4000"
        );
    }

    #[test]
    fn bind_addr_hostname() {
        assert_eq!(server("localhost", 4000).bind_addr(), "localhost:4000");
        assert_eq!(
            server("registry.example.com", 443).bind_addr(),
            "registry.example.com:443"
        );
    }

    #[test]
    fn public_base_url_falls_back_to_host_port() {
        // No public_url → http://{host}:{port}.
        assert_eq!(
            server("127.0.0.1", 4000).public_base_url(),
            "http://127.0.0.1:4000"
        );
    }

    #[test]
    fn public_base_url_brackets_ipv6_fallback() {
        // IPv6 literal host without public_url must be bracketed, matching
        // bind_addr() — otherwise the authority is ambiguous/malformed.
        assert_eq!(
            server("2001:db8::1", 4000).public_base_url(),
            "http://[2001:db8::1]:4000"
        );
        assert_eq!(server("::1", 4000).public_host(), "[::1]:4000");
    }

    #[test]
    fn base_path_extracts_public_url_path_or_empty() {
        // No public_url → empty (no-op for root-vhost deploys).
        assert_eq!(server("127.0.0.1", 4000).base_path(), "");

        let mut s = server("h", 4000);
        // public_url with no path → empty.
        s.public_url = Some("https://nora.example.com".into());
        assert_eq!(s.base_path(), "");
        s.public_url = Some("https://nora.example.com:8443".into());
        assert_eq!(s.base_path(), "");
        // Sub-path mount → the path prefix, trailing slash trimmed.
        s.public_url = Some("https://example.com/nora".into());
        assert_eq!(s.base_path(), "/nora");
        s.public_url = Some("https://example.com/nora/".into());
        assert_eq!(s.base_path(), "/nora");
        s.public_url = Some("https://example.com:8443/team/nora".into());
        assert_eq!(s.base_path(), "/team/nora");
    }

    #[test]
    fn public_base_url_uses_public_url_and_trims_slash() {
        let mut cfg = server("0.0.0.0", 4000);
        cfg.public_url = Some("https://registry.example.com/".to_string());
        // public_url wins over the bind address; trailing slash trimmed.
        assert_eq!(cfg.public_base_url(), "https://registry.example.com");
    }

    #[test]
    fn public_host_strips_scheme_for_docker_pull() {
        // Fallback case: scheme stripped, host:port kept.
        assert_eq!(
            server("registry.example.com", 4000).public_host(),
            "registry.example.com:4000"
        );

        // public_url case: scheme and trailing slash stripped — `docker pull`
        // takes a bare host, not a URL.
        let mut cfg = server("0.0.0.0", 4000);
        cfg.public_url = Some("https://nora.example.com/".to_string());
        assert_eq!(cfg.public_host(), "nora.example.com");

        cfg.public_url = Some("http://nora.example.com:8080".to_string());
        assert_eq!(cfg.public_host(), "nora.example.com:8080");
    }
}

impl TlsConfig {
    /// Apply environment variable overrides for TLS config.
    pub(super) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_TLS_CA_CERT") {
            self.ca_cert = if val.is_empty() { None } else { Some(val) };
        }
    }
}
