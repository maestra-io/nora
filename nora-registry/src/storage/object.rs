// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use async_trait::async_trait;
use axum::body::Bytes;
use futures::{StreamExt, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::aws::AwsCredential;
use object_store::aws::S3CopyIfNotExists;
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::path::Path;
use object_store::CredentialProvider;
use object_store::{
    Attribute, AttributeValue, Attributes, GetOptions, ObjectMeta, ObjectStore, ObjectStoreExt,
    PutMode, PutMultipartOptions, PutOptions, PutPayload, WriteMultipart,
};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{FileMeta, ListedAsRead, Result, StorageBackend, StorageError};

/// Downloads stream store -> server -> client under backpressure, so a slow
/// download client paces the store read. object_store's request timeout covers
/// the whole body of an attempt, and its retry deadline runs from the FIRST
/// request while gating every transparent ranged resume of a streamed body —
/// with the defaults (30 s attempt, 180 s deadline) any transfer slower than
/// object-size / 180 s is reset mid-stream. Size both for the slowest
/// tolerated download instead.
const STREAM_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3600);

fn streaming_client_options() -> object_store::ClientOptions {
    object_store::ClientOptions::new().with_timeout(STREAM_ATTEMPT_TIMEOUT)
}

/// Bounds for calls that do not stream a body to a client. The client timeout above
/// is sized for streamed downloads; without these a silently dropped connection holds
/// a HEAD or a small GET for STREAM_ATTEMPT_TIMEOUT. Request-to-headers / small ops /
/// each next page of a LIST or chunk of a read body (see [`idle_bounded`]):
const METADATA_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Whole in-memory body transfers (`put`, the body of `get`, a reader read whole).
pub(super) const BODY_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// The body of a `get` must make progress within this, or the GET is sent again (up
/// to GET_BODY_ATTEMPTS times): R2 sometimes stalls a body mid-transfer, and a client
/// gives up (cargo: 30 s without a byte) long before BODY_OP_TIMEOUT.
const GET_BODY_IDLE: std::time::Duration = std::time::Duration::from_secs(10);
const GET_BODY_ATTEMPTS: usize = 3;

/// Runs `attempt` (one GET plus its whole body) until it succeeds, up to
/// GET_BODY_ATTEMPTS times. NotFound is an answer, never retried.
async fn retry_stalled_body<T, F, Fut>(mut attempt: F) -> object_store::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = object_store::Result<T>>,
{
    let mut n = 1;
    loop {
        match attempt().await {
            // A store the answer timeout gave up on (#1182) is not asked again either.
            Err(e)
                if n < GET_BODY_ATTEMPTS
                    && !matches!(e, object_store::Error::NotFound { .. })
                    && !super::answer::is_unanswered(&e) =>
            {
                tracing::warn!(error = %e, attempt = n, "object store get failed, retrying");
                n += 1;
            }
            other => return other,
        }
    }
}

async fn bounded<T>(
    limit: std::time::Duration,
    fut: impl std::future::Future<Output = object_store::Result<T>>,
) -> object_store::Result<T> {
    tokio::time::timeout(limit, fut).await.unwrap_or_else(|_| {
        Err(object_store::Error::Generic {
            store: "object_store",
            source: format!("request exceeded {} s", limit.as_secs()).into(),
        })
    })
}

/// Cloudflare's edge, not R2 itself, sometimes answers a request with `409 Conflict` and a
/// plain-text body `error code: 1001` (an edge DNS resolution error) for a few seconds.
/// object_store maps every 409 to `AlreadyExists` and does not retry it, so a GET of a
/// cached artifact became a 503 to the client and a conditional PUT read as «already
/// there» (packages.maestra.io, 01.11.2026). A real conflict from R2 carries an S3 XML
/// body, never this marker.
const CF_EDGE_ERROR_MARKER: &str = "error code: 1001";
/// Pauses before each retry of an edge error: four attempts in about 1.4 s.
const EDGE_RETRY_BACKOFF: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

fn is_cf_edge_error(e: &object_store::Error) -> bool {
    matches!(
        e,
        object_store::Error::AlreadyExists { .. } | object_store::Error::Generic { .. }
    ) && e.to_string().contains(CF_EDGE_ERROR_MARKER)
}

/// [`bounded`], retried while the store answers a Cloudflare edge error. Each attempt
/// gets the full `limit`; any other outcome is returned as is.
async fn bounded_edge_retry<T, F, Fut>(limit: Duration, mut op: F) -> object_store::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = object_store::Result<T>>,
{
    let mut backoff = EDGE_RETRY_BACKOFF.iter();
    loop {
        match bounded(limit, op()).await {
            Err(e) if is_cf_edge_error(&e) => match backoff.next() {
                Some(pause) => {
                    tracing::warn!(error = %e, "object store edge error, retrying");
                    tokio::time::sleep(*pause).await;
                }
                None => return Err(e),
            },
            other => return other,
        }
    }
}

/// A LIST walk has no fixed size (its cost grows with the prefix), so it gets no total
/// bound. Each next entry must arrive within `idle` instead: entries come a page at a
/// time, so this bounds every page request, and a connection that goes silent mid-walk
/// fails the walk instead of holding it for STREAM_ATTEMPT_TIMEOUT. A read body is
/// bounded the same way: the clock runs only while the consumer waits for the next
/// chunk, so a slow download client (backpressure) never trips it, a stalled store does.
/// Fused: `object_store::collect_bytes` polls twice, and an empty S3 object's body ends
/// at the first poll; a bare `unfold` panics when it is polled again (a 500 on go).
fn idle_bounded<T: Send + 'static>(
    stream: futures::stream::BoxStream<'static, object_store::Result<T>>,
    idle: std::time::Duration,
) -> futures::stream::BoxStream<'static, object_store::Result<T>> {
    use futures::StreamExt;
    futures::stream::unfold(Some(stream), move |stream| async move {
        let mut stream = stream?;
        match tokio::time::timeout(idle, stream.next()).await {
            Ok(Some(item)) => Some((item, Some(stream))),
            Ok(None) => None,
            Err(_) => Some((
                Err(object_store::Error::Generic {
                    store: "object_store",
                    source: format!("no progress for {} s", idle.as_secs()).into(),
                }),
                None,
            )),
        }
    })
    .fuse()
    .boxed()
}

/// Why the bundle `[tls] ca_cert` names cannot be trusted by the object store client.
#[derive(Debug, thiserror::Error)]
pub enum CaBundleError {
    #[error("tls.ca_cert {path} is not readable: {source}")]
    Unreadable {
        path: String,
        source: std::io::Error,
    },
    #[error("tls.ca_cert {path} is not a PEM certificate bundle: {source}")]
    Pem {
        path: String,
        source: rustls::pki_types::pem::Error,
    },
    #[error("tls.ca_cert {path} holds a certificate that cannot be a trust anchor: {source}")]
    Anchor { path: String, source: rustls::Error },
    #[error("tls.ca_cert {path} holds a certificate the storage client cannot take: {source}")]
    Client {
        path: String,
        source: object_store::Error,
    },
    #[error("tls.ca_cert {path} holds no certificate")]
    Empty { path: String },
}

/// The certificates of the `[tls] ca_cert` bundle, for the S3 and GCS clients to trust next to
/// the system trust store (#1186); none when the setting is unset. Each one is checked here, as
/// a trust anchor, so a bundle the client could not take stops the start with its path instead
/// of failing every request later with nothing about the certificate.
pub fn root_certificates(
    ca_cert: Option<&str>,
) -> std::result::Result<Vec<object_store::Certificate>, CaBundleError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;

    let Some(path) = ca_cert else {
        return Ok(Vec::new());
    };
    let pem = std::fs::read(path).map_err(|source| CaBundleError::Unreadable {
        path: path.to_string(),
        source,
    })?;
    let at = || path.to_string();
    let mut anchors = rustls::RootCertStore::empty();
    let mut roots = Vec::new();
    for der in CertificateDer::pem_slice_iter(&pem) {
        let der = der.map_err(|source| CaBundleError::Pem { path: at(), source })?;
        anchors
            .add(der.clone())
            .map_err(|source| CaBundleError::Anchor { path: at(), source })?;
        roots.push(
            object_store::Certificate::from_der(&der)
                .map_err(|source| CaBundleError::Client { path: at(), source })?,
        );
    }
    if roots.is_empty() {
        return Err(CaBundleError::Empty {
            path: path.to_string(),
        });
    }
    Ok(roots)
}

/// `options` trusting `roots` as well. The system trust store stays: object_store verifies
/// with it plus the roots added here, unless told `with_no_system_certificates`.
fn trusting(
    options: object_store::ClientOptions,
    roots: &[object_store::Certificate],
) -> object_store::ClientOptions {
    roots
        .iter()
        .cloned()
        .fold(options, |options, root| options.with_root_certificate(root))
}

/// The client options `GoogleCloudStorageBuilder::from_env` holds for `env`: the builder's own
/// default (plain HTTP allowed, for the metadata server) and every `GOOGLE_*` client key, plus
/// the streaming timeout unless `GOOGLE_TIMEOUT` sets one. Root certificates can only be added
/// by replacing the builder's options, and this keeps what the environment put there.
fn gcs_env_client_options(
    env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> object_store::ClientOptions {
    use object_store::gcp::GoogleConfigKey;
    let mut options = object_store::ClientOptions::new().with_allow_http(true);
    let mut timeout_set = false;
    for (key, value) in env {
        let (Some(key), Some(value)) = (key.to_str(), value.to_str()) else {
            continue;
        };
        if !key.starts_with("GOOGLE_") {
            continue;
        }
        if let Ok(GoogleConfigKey::Client(client_key)) = key.to_ascii_lowercase().parse() {
            timeout_set |= client_key == object_store::ClientConfigKey::Timeout;
            options = options.with_config(client_key, value);
        }
    }
    if timeout_set {
        options
    } else {
        options.with_config(
            object_store::ClientConfigKey::Timeout,
            format!("{}s", STREAM_ATTEMPT_TIMEOUT.as_secs()),
        )
    }
}

/// object_store's reqwest 0.13 has no built-in TLS provider (`rustls-no-provider` keeps
/// aws-lc-rs out), so install ring; an install Err means a concurrent caller installed it.
/// Every object_store client must be built after this call: reqwest panics when it builds a
/// client with no process default provider. Each constructor calls it, so a deployment that
/// only uses one backend still installs it.
fn install_ring_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

fn streaming_retry_config() -> object_store::RetryConfig {
    object_store::RetryConfig {
        retry_timeout: STREAM_ATTEMPT_TIMEOUT.saturating_mul(2),
        ..Default::default()
    }
}

/// S3 credentials read from files in a directory — `access_key_id`,
/// `secret_access_key` and optional `session_token`, e.g. a Kubernetes Secret
/// volume that Vault Secrets Operator rotates in place (Maestra fork: STS-style
/// R2 temp creds need the session token and expire, so they cannot be frozen
/// into env at start). Re-read at most every [`DirCredentialProvider::TTL`]; a
/// failed re-read keeps serving the last good credential.
#[derive(Debug)]
pub struct DirCredentialProvider {
    dir: std::path::PathBuf,
    ttl: Duration,
    cached: Mutex<Option<(Instant, Arc<AwsCredential>)>>,
}

impl DirCredentialProvider {
    pub const TTL: Duration = Duration::from_secs(60);

    pub fn new(dir: &str) -> Self {
        Self {
            dir: dir.into(),
            ttl: Self::TTL,
            cached: Mutex::new(None),
        }
    }

    fn read(&self) -> std::io::Result<AwsCredential> {
        use std::io::{Error, ErrorKind};
        // A Kubernetes Secret volume publishes each generation by swapping the
        // `..data` symlink; resolve it once so all files come from the same
        // generation (a plain directory has no `..data` and is read as is).
        let dir =
            std::fs::canonicalize(self.dir.join("..data")).unwrap_or_else(|_| self.dir.clone());
        let file = |name: &str| -> std::io::Result<String> {
            Ok(std::fs::read_to_string(dir.join(name))?
                .trim_end()
                .to_string())
        };
        let required = |name: &str| -> std::io::Result<String> {
            let v = file(name)?;
            if v.is_empty() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("{name} is empty"),
                ));
            }
            Ok(v)
        };
        let token = match file("session_token") {
            Ok(t) if t.is_empty() => None,
            // object_store turns the token into a header with unwrap(): reject
            // what would panic there, keep the last good credential instead.
            Ok(t) if axum::http::HeaderValue::from_str(&t).is_err() => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "session_token is not a valid header value",
                ));
            }
            Ok(t) => Some(t),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(AwsCredential {
            key_id: required("access_key_id")?,
            secret_key: required("secret_access_key")?,
            token,
        })
    }
}

#[async_trait]
impl CredentialProvider for DirCredentialProvider {
    type Credential = AwsCredential;

    async fn get_credential(&self) -> object_store::Result<Arc<AwsCredential>> {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, cred)) = cached.as_ref() {
            if at.elapsed() < self.ttl {
                return Ok(Arc::clone(cred));
            }
        }
        match self.read() {
            Ok(cred) => {
                let cred = Arc::new(cred);
                *cached = Some((Instant::now(), Arc::clone(&cred)));
                Ok(cred)
            }
            Err(e) => match cached.take() {
                Some((_, cred)) => {
                    tracing::warn!(dir = %self.dir.display(), error = %e, "S3 credentials re-read failed, keeping the last good ones");
                    // Restart the TTL: a failing re-read is retried once per TTL,
                    // not on every request.
                    *cached = Some((Instant::now(), Arc::clone(&cred)));
                    Ok(cred)
                }
                None => Err(object_store::Error::Generic {
                    store: "S3",
                    source: format!("reading S3 credentials from {}: {e}", self.dir.display())
                        .into(),
                }),
            },
        }
    }
}

/// Object-store backend (S3-compatible or Google Cloud Storage) using the
/// `object_store` crate. Everything past construction goes through the
/// [`ObjectStore`] trait, so both providers share one implementation.
pub struct ObjectStorage {
    /// Every call except the maintenance probes waits for the store's answer as long as
    /// `[storage] answer_timeout_secs` allows (#1182).
    store: super::answer::Answering,
    /// "s3" or "gcs" — surfaced in /health.
    name: &'static str,
    /// Cached total size in bytes, refreshed by background task.
    cached_total_size: std::sync::atomic::AtomicU64,
    /// Whether cached_total_size has been initialized at least once.
    size_cache_initialized: std::sync::atomic::AtomicBool,
    /// Outcome of the last background reachability probe, served by `health_check()`.
    /// Starts `false` so readiness gates until the boot probe confirms the store —
    /// kubelet and LB health checks never touch the store themselves (#869).
    cached_reachable: std::sync::atomic::AtomicBool,
    /// Unix seconds of the last background refresh (`0` = never refreshed). Paired with
    /// `cached_reachable`, which is only ever written by the maintenance loop (one cheap
    /// request every 30 s tick, `refresh_reachability`): if that
    /// task stalls or dies, the stale flag would otherwise pin readiness forever. A refresh
    /// older than `HEALTH_MAX_STALE_SECS` is treated as unreachable (#872).
    last_refresh_unix: std::sync::atomic::AtomicU64,
}

/// Upper bound on one readiness probe, so a hung connection cannot stall the
/// maintenance loop that runs it.
const HEALTH_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl ObjectStorage {
    /// One GET of `path` with its whole body, each chunk within GET_BODY_IDLE.
    /// Also returns the [`version_token`] of the object read.
    async fn get_whole(
        &self,
        path: &Path,
    ) -> object_store::Result<(Bytes, Option<String>, String)> {
        let result = bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.get(path)).await?;
        let pin = read_pin(&result.attributes);
        let version = version_token(&result.meta);
        let size = result.meta.size;
        // One buffer of the object's size (no second copy), or the chunk itself when the
        // body arrives in one.
        let body = object_store::collect_bytes(
            idle_bounded(result.into_stream(), GET_BODY_IDLE),
            Some(size),
        );
        let body = bounded(BODY_OP_TIMEOUT, body).await?;
        Ok((body, pin, version))
    }

    /// Create new S3 storage with optional credentials.
    ///
    /// `virtual_hosted` selects the request addressing style: `false` (default) appends
    /// the bucket to the endpoint path (`<endpoint>/<bucket>/<key>`); `true` uses the
    /// endpoint VERBATIM (`<endpoint>/<key>`), so the endpoint itself must include the
    /// bucket host (e.g. `https://<bucket>.oss-<region>.aliyuncs.com`). Needed for
    /// providers that reject signed path-style requests, e.g. Alibaba Cloud OSS.
    // Maestra fork: production goes through `new_s3`; upstream's tests keep this.
    #[cfg(test)]
    pub fn new(
        s3_url: &str,
        bucket: &str,
        region: &str,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        virtual_hosted: bool,
        roots: &[object_store::Certificate],
    ) -> Self {
        Self::new_s3(
            s3_url,
            bucket,
            region,
            access_key,
            secret_key,
            None,
            virtual_hosted,
            roots,
        )
    }

    /// [`ObjectStorage::new`] plus `credentials_dir` (Maestra fork): when set, the
    /// S3 credentials are read from files in that directory and re-read as they
    /// rotate (see [`DirCredentialProvider`]), taking precedence over the static keys.
    // The fork's credentials dir and upstream's CA roots (#1269) are both S3 options.
    #[allow(clippy::too_many_arguments)]
    pub fn new_s3(
        s3_url: &str,
        bucket: &str,
        region: &str,
        access_key: Option<&str>,
        secret_key: Option<&str>,
        credentials_dir: Option<&str>,
        virtual_hosted: bool,
        roots: &[object_store::Certificate],
    ) -> Self {
        install_ring_provider();
        let url = s3_url.trim_end_matches('/');
        let allow_http = url.starts_with("http://");

        let mut builder = AmazonS3Builder::new()
            .with_endpoint(url)
            .with_bucket_name(bucket)
            .with_region(region)
            // One combined ClientOptions: with_client_options REPLACES the
            // options with_allow_http would have accumulated.
            .with_client_options(trusting(
                streaming_client_options().with_allow_http(allow_http),
                roots,
            ))
            .with_virtual_hosted_style_request(virtual_hosted)
            .with_retry(streaming_retry_config());
        if let Some(mode) = copy_if_not_exists_for(url) {
            builder = builder.with_copy_if_not_exists(mode);
        }

        // `s3_credentials_dir = ""` in TOML means unset, as the env override does.
        let credentials_dir = credentials_dir.filter(|d| !d.is_empty());
        match (credentials_dir, access_key, secret_key) {
            (Some(dir), _, _) => {
                builder = builder.with_credentials(Arc::new(DirCredentialProvider::new(dir)));
            }
            (None, Some(ak), Some(sk)) => {
                builder = builder.with_access_key_id(ak).with_secret_access_key(sk);
            }
            _ => {
                builder = builder.with_skip_signature(true);
            }
        }

        let store = builder.build().expect("Failed to build S3 client");

        Self {
            store: super::answer::Answering::new(Box::new(store)),
            name: "s3",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(false),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Create new Google Cloud Storage backend.
    ///
    /// Credentials resolve in order: explicit `service_account_path` (JSON key
    /// file), ambient `GOOGLE_*` environment (`GOOGLE_SERVICE_ACCOUNT`,
    /// `GOOGLE_APPLICATION_CREDENTIALS`, ...), then the instance metadata
    /// server — so GKE Workload Identity and GCE service accounts work with no
    /// key material at all. `base_url` overrides the endpoint for emulators
    /// or private access endpoints; an `http://` base_url also skips request
    /// signing (emulators don't verify signatures). object_store still asks the
    /// credential provider for a token on writes, so an emulator needs a key
    /// file with `"disable_oauth": true` (see `StorageConfig::gcs_base_url`).
    pub fn new_gcs(
        bucket: &str,
        service_account_path: Option<&str>,
        base_url: Option<&str>,
        roots: &[object_store::Certificate],
    ) -> Self {
        install_ring_provider();
        let mut builder = GoogleCloudStorageBuilder::from_env()
            .with_bucket_name(bucket)
            .with_retry(streaming_retry_config());
        // `with_client_options` would replace every env-derived client option
        // (`GOOGLE_PROXY_URL`, ...), so merge only the timeout — and only when
        // the operator has not set `GOOGLE_TIMEOUT` themselves.
        if std::env::var_os("GOOGLE_TIMEOUT").is_none() {
            builder = builder.with_config(
                object_store::gcp::GoogleConfigKey::Client(object_store::ClientConfigKey::Timeout),
                format!("{}s", STREAM_ATTEMPT_TIMEOUT.as_secs()),
            );
        }
        if let Some(path) = service_account_path {
            builder = builder.with_service_account_path(path);
        }
        if let Some(url) = base_url {
            let allow_http = url.starts_with("http://");
            builder = builder.with_base_url(url).with_client_options(trusting(
                streaming_client_options().with_allow_http(allow_http),
                roots,
            ));
            if allow_http {
                builder = builder.with_skip_signature(true);
            }
        } else if !roots.is_empty() {
            builder = builder
                .with_client_options(trusting(gcs_env_client_options(std::env::vars_os()), roots));
        }
        let store = builder.build().expect("Failed to build GCS client");

        Self {
            store: super::answer::Answering::new(Box::new(store)),
            name: "gcs",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(false),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// In-process object store for tests: same code path as S3/GCS, including
    /// user-metadata round-trips and store-side copy.
    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        Self {
            store: super::answer::Answering::new(Box::new(object_store::memory::InMemory::new())),
            name: "s3",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(true),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Over a store a test supplies (one that answers slowly, say), on the same code path as
    /// S3/GCS. Reachability is unknown until the first refresh, as on a real store.
    #[cfg(test)]
    pub(crate) fn over(store: Box<dyn ObjectStore>) -> Self {
        Self::over_named(store, "s3")
    }

    /// [`over`](Self::over), as the backend `name` (`"s3"` or `"gcs"`) the store stands for.
    #[cfg(test)]
    pub(crate) fn over_named(store: Box<dyn ObjectStore>, name: &'static str) -> Self {
        Self {
            store: super::answer::Answering::new(store),
            name,
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(false),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Test-only handle on the answer policy of the store (#1182).
    #[cfg(test)]
    pub(crate) fn answer_policy(&self) -> &super::answer::AnswerPolicy {
        self.store.policy()
    }

    /// Test-only handle on the raw store, for writing objects NORA itself would
    /// never write (e.g. one with no pin metadata).
    #[cfg(test)]
    pub(crate) fn store(&self) -> &dyn ObjectStore {
        self.store.unbounded()
    }

    /// Serve `reachable` to the probes from now on.
    fn record_reachability(&self, reachable: bool) {
        self.cached_reachable
            .store(reachable, std::sync::atomic::Ordering::Relaxed);
        // Stamp every run (success or failure): this marks the maintenance loop as alive so
        // `health_check` can expire the cached verdict if the loop stops (#872).
        self.last_refresh_unix.store(
            crate::cache_ttl::now_unix(),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// Records the store unreachable when dropped still holding it: a reachability request
/// dropped before the store answered, see `refresh_reachability`.
struct Unanswered<'a>(Option<&'a ObjectStorage>);

impl Drop for Unanswered<'_> {
    fn drop(&mut self) {
        if let Some(storage) = self.0 {
            storage.record_reachability(false);
        }
    }
}

/// Encode `@` in object keys to `%40` for SeaweedFS compatibility (shared by
/// every object-store backend so all providers use one key scheme).
///
/// SeaweedFS returns 500 on GET/PUT for keys containing `@`
/// (e.g. npm scoped packages like `npm/@babel/core/...`).
///
/// Uses `%40` (URL-encoding style) instead of `_at_` to avoid roundtrip
/// collisions with keys containing literal `_at_` (e.g. `look_at_this`) (#534).
fn encode_object_key(key: &str) -> String {
    key.replace('@', "%40")
}

/// Decode S3 keys back to original form.
///
/// `encode_object_key` maps `@` -> `%40`, but `object_store::path::Path` percent-
/// encodes the `%` we introduced (its INVALID set includes `%`, not `@`), so the
/// byte actually written — and returned by `list()`/`list_with_meta()` in
/// `meta.location` — is DOUBLE-encoded `%2540`, not `%40`. Reversing only `%40`
/// left the double form intact, so a follow-up `get()` on the listed key encoded a
/// third time (`%252540`) and 404'd. Net effect: scoped npm packages (`@scope/name`)
/// listed as if they had no versions, so scan-regenerate wrote an EMPTY packument on
/// every publish and `npm install` failed `ENOVERSIONS` (#878, S3/object_store only —
/// local FS has no `%` re-encoding). Undo `Path`'s encoding first, then our `%40`.
/// The same round trip broke every other byte `Path` encodes: a listed `raw/a~b` came
/// back as `raw/a%7Eb` and 404'd on re-read.
///
/// `_at_` (the pre-#534 encoding of `@`) is NOT decoded here: a literal `_at_` (e.g.
/// `cargo/look_at_this/`) would be wrongly decoded. Keys under that encoding are not
/// read either (none were left in the prod bucket, R4-P11).
fn decode_object_key(key: &str) -> String {
    // Every `%` in a stored location was written by `Path` itself (it encodes `%` as
    // `%25`), so one full percent-decode is the exact inverse of `Path`'s encoding of its
    // whole INVALID set (`~ * ? # [ ] { } ^ | < > " %` ...), not only of our `@`.
    percent_encoding::percent_decode_str(key)
        .decode_utf8_lossy()
        .replace("%40", "@")
}

/// `object_store` path parts, percent-decoded once: `Path::from` encodes `%`, `~`, `^`, `#`
/// and the rest of its set in each part. `None` for a part that decodes to a `/` or to bytes
/// that are not UTF-8 — no key a NORA write names.
fn part_as_read(location: &str) -> Option<String> {
    let parts: Option<Vec<String>> = location
        .split('/')
        .map(|part| {
            let decoded = percent_encoding::percent_decode_str(part)
                .decode_utf8()
                .ok()?;
            (!decoded.contains('/')).then(|| decoded.into_owned())
        })
        .collect();
    Some(parts?.join("/"))
}

/// The key a read finds the object at `location` under: the inverse of
/// `Path::from(encode_object_key(key))` — the parts decoded, then `%40` back to `@`.
/// [`decode_object_key`] reverses only the `@`, so a listed key holding another encoded
/// character (`~` as `%7E`) is not the key a `get` or `stat` of it reads (#1172).
fn key_as_read(location: &str) -> Option<String> {
    Some(part_as_read(location)?.replace("%40", "@"))
}

/// User-defined object metadata carrying the SHA-256 integrity pin — written
/// atomically with the object and returned with every GET/HEAD, so the pin
/// travels with the bytes (`x-amz-meta-sha256` / `x-goog-meta-sha256`).
const PIN_METADATA_KEY: &str = "sha256";

fn pin_attribute() -> Attribute {
    Attribute::Metadata(PIN_METADATA_KEY.into())
}

fn pin_attributes(sha256: &str) -> Attributes {
    [(
        pin_attribute(),
        AttributeValue::from(sha256.to_ascii_lowercase()),
    )]
    .into_iter()
    .collect()
}

fn read_pin(attributes: &Attributes) -> Option<String> {
    attributes
        .get(&pin_attribute())
        .map(|v| v.as_ref().to_string())
}

/// The version token of an object for [`StorageBackend::put_if_version`]: its ETag
/// (S3, R2, the in-memory store) and its generation (GCS), one per line. Empty when the
/// store reports neither; a conditional write is then not possible.
fn version_token(meta: &object_store::ObjectMeta) -> String {
    match (&meta.e_tag, &meta.version) {
        (None, None) => String::new(),
        (e_tag, version) => format!(
            "{}\n{}",
            e_tag.as_deref().unwrap_or(""),
            version.as_deref().unwrap_or("")
        ),
    }
}

/// [`version_token`] back to the precondition of a conditional PUT.
fn update_version(token: &str) -> object_store::UpdateVersion {
    let (e_tag, version) = token.split_once('\n').unwrap_or((token, ""));
    let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
    object_store::UpdateVersion {
        e_tag: some(e_tag),
        version: some(version),
    }
}

/// The create-only copy for `put_from_path_if_absent`: R2's CopyObject precondition
/// header, sent to an R2 endpoint only. Other S3 stores ignore an unknown header and copy
/// over the key, so they get none: the copy then reports itself unsupported and the
/// re-HEAD fallback runs, counted in `nora_storage_conditional_fallback_total`.
fn copy_if_not_exists_for(endpoint: &str) -> Option<S3CopyIfNotExists> {
    let url = reqwest::Url::parse(endpoint).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    host.ends_with(".r2.cloudflarestorage.com")
        .then(|| S3CopyIfNotExists::Header("cf-copy-destination-if-none-match".into(), "*".into()))
}

/// A conditional write the store cannot do, done unconditionally: counted and logged,
/// so a push never fails for it and the metric shows a store without the guarantee.
fn conditional_fallback(operation: &'static str, key: &str, why: &dyn std::fmt::Display) {
    crate::metrics::STORAGE_CONDITIONAL_FALLBACK
        .with_label_values(&[operation])
        .inc();
    tracing::warn!(key = %key, operation, reason = %why, "object store has no conditional write here; written unconditionally");
}

/// Map object_store errors to StorageError.
fn map_err(e: object_store::Error) -> StorageError {
    match e {
        object_store::Error::NotFound { .. } => StorageError::NotFound,
        other => match super::answer::unanswered_of(other) {
            Ok(why) => StorageError::Unavailable(why),
            Err(other) => StorageError::Network(other.to_string()),
        },
    }
}

#[async_trait]
impl StorageBackend for ObjectStorage {
    async fn put(&self, key: &str, data: &[u8], sha256: &str) -> Result<()> {
        self.put_bytes(key, Bytes::copy_from_slice(data), sha256)
            .await
    }

    async fn put_bytes(&self, key: &str, data: Bytes, sha256: &str) -> Result<()> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let payload = PutPayload::from(data);
        let opts = PutOptions {
            attributes: pin_attributes(sha256),
            ..Default::default()
        };
        bounded_edge_retry(BODY_OP_TIMEOUT, || {
            self.store.put_opts(&path, payload.clone(), opts.clone())
        })
        .await
        .map_err(map_err)?;
        Ok(())
    }

    async fn put_if_absent(&self, key: &str, data: Bytes, sha256: &str) -> Result<bool> {
        // `PutMode::Create` is a conditional PUT (`If-None-Match: *` on S3/R2, a
        // generation precondition on GCS): the store itself refuses to overwrite.
        let path = Path::from(encode_object_key(key));
        let opts = PutOptions {
            mode: PutMode::Create,
            attributes: pin_attributes(sha256),
            ..Default::default()
        };
        let payload = PutPayload::from(data.clone());
        let put = || self.store.put_opts(&path, payload.clone(), opts.clone());
        match bounded_edge_retry(BODY_OP_TIMEOUT, put).await {
            Ok(_) => Ok(true),
            // An edge error that outlived the retries is not an answer about the object.
            Err(e) if is_cf_edge_error(&e) => Err(map_err(e)),
            Err(object_store::Error::AlreadyExists { .. }) => Ok(false),
            // A store configured without conditional writes: check, then write.
            Err(object_store::Error::NotImplemented { .. }) => {
                if self.stat(key).await.is_some() {
                    return Ok(false);
                }
                self.put_bytes(key, data, sha256).await.map(|()| true)
            }
            Err(e) => Err(map_err(e)),
        }
    }

    async fn get(&self, key: &str) -> Result<(Bytes, Option<String>)> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        // BODY_OP_TIMEOUT bounds every attempt and all of them together.
        bounded(
            BODY_OP_TIMEOUT,
            retry_stalled_body(|| self.get_whole(&path)),
        )
        .await
        .map(|(data, pin, _)| (data, pin))
        .map_err(map_err)
    }

    async fn get_versioned(&self, key: &str) -> Result<(Bytes, Option<String>, String)> {
        let path = Path::from(encode_object_key(key));
        bounded(
            BODY_OP_TIMEOUT,
            retry_stalled_body(|| self.get_whole(&path)),
        )
        .await
        .map_err(map_err)
    }

    async fn put_if_version(
        &self,
        key: &str,
        data: Bytes,
        sha256: &str,
        expected: Option<&str>,
    ) -> Result<bool> {
        let Some(expected) = expected else {
            return self.put_if_absent(key, data, sha256).await;
        };
        if expected.is_empty() {
            conditional_fallback("put_if_version", key, &"the store reported no version");
            return self.put_bytes(key, data, sha256).await.map(|()| true);
        }
        // `PutMode::Update` is `If-Match: <etag>` on S3/R2 and a generation precondition
        // on GCS: the store refuses the write once another one replaced the object.
        let path = Path::from(encode_object_key(key));
        let opts = PutOptions {
            mode: PutMode::Update(update_version(expected)),
            attributes: pin_attributes(sha256),
            ..Default::default()
        };
        let payload = PutPayload::from(data.clone());
        let put = || self.store.put_opts(&path, payload.clone(), opts.clone());
        match bounded_edge_retry(BODY_OP_TIMEOUT, put).await {
            Ok(_) => Ok(true),
            Err(e) if is_cf_edge_error(&e) => Err(map_err(e)),
            Err(object_store::Error::Precondition { .. })
            | Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(e @ object_store::Error::NotImplemented { .. }) => {
                conditional_fallback("put_if_version", key, &e);
                self.put_bytes(key, data, sha256).await.map(|()| true)
            }
            Err(e) => Err(map_err(e)),
        }
    }

    async fn put_from_path_if_absent(
        &self,
        key: &str,
        src: &std::path::Path,
        sha256: &str,
    ) -> Result<bool> {
        // A multipart upload cannot be made conditional, so the body goes to a key of its
        // own and a store-side copy that refuses an existing destination publishes it.
        if self.stat(key).await.is_some() {
            return Ok(false);
        }
        // ponytail: a process killed between the upload and the delete leaves its temp
        // object under `.nora-uploads/` (hidden from every listing); a lifecycle rule on
        // that prefix collects them.
        let tmp = format!(".nora-uploads/{}", uuid::Uuid::new_v4());
        self.put_from_path(&tmp, src, Some(sha256)).await?;
        let (from, to) = (
            Path::from(encode_object_key(&tmp)),
            Path::from(encode_object_key(key)),
        );
        let copy = || self.store.copy_if_not_exists(&from, &to);
        let outcome = match bounded_edge_retry(BODY_OP_TIMEOUT, copy).await {
            Ok(()) => Ok(true),
            Err(e) if is_cf_edge_error(&e) => Err(map_err(e)),
            Err(object_store::Error::AlreadyExists { .. }) => Ok(false),
            // Checked again after the upload, so a key published while it ran is kept: what
            // stays open is the gap between this HEAD and the copy, not the whole upload. A
            // HEAD that fails is no answer about the key, so nothing is copied over it. An S3
            // store without a create-only copy (any endpoint but R2) answers NotSupported.
            Err(
                e @ (object_store::Error::NotImplemented { .. }
                | object_store::Error::NotSupported { .. }),
            ) => match bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.head(&to)).await {
                Ok(_) => Ok(false),
                Err(object_store::Error::NotFound { .. }) => {
                    conditional_fallback("put_from_path_if_absent", key, &e);
                    self.copy(&tmp, key, Some(sha256)).await.map(|()| true)
                }
                Err(head) => Err(map_err(head)),
            },
            Err(e) => Err(map_err(e)),
        };
        if let Err(e) = self.delete(&tmp).await {
            tracing::warn!(key = %tmp, error = %e, "temp upload object not deleted");
        }
        outcome
    }

    async fn pin(&self, key: &str) -> Option<String> {
        self.try_pin(key).await.ok().flatten()
    }

    async fn try_pin(&self, key: &str) -> Result<Option<String>> {
        let head = || GetOptions {
            head: true,
            ..Default::default()
        };
        let path = Path::from(encode_object_key(key));
        match bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.get_opts(&path, head())).await {
            Ok(result) => Ok(read_pin(&result.attributes)),
            Err(e) => match map_err(e) {
                StorageError::NotFound => Ok(None),
                e => Err(e),
            },
        }
    }

    async fn delete(&self, key: &str) -> Result<()> {
        // An object store answers a delete of an absent object with success. The local backend
        // answers NotFound, and callers rely on it: to fall back to a second copy, or to answer
        // 404. So the object is looked up first, and an absent one is NotFound here as well.
        let path = Path::from(encode_object_key(key));
        bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.head(&path))
            .await
            .map_err(map_err)?;
        bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.delete(&path))
            .await
            .map_err(map_err)?;
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let encoded = encode_object_key(prefix);
        let prefix_path = Path::from(encoded);
        let list_prefix = if prefix.is_empty() {
            None
        } else {
            Some(&prefix_path)
        };

        // Collect all objects from the listing stream.
        let objects: Vec<_> = idle_bounded(self.store.list(list_prefix), METADATA_OP_TIMEOUT)
            .try_collect()
            .await
            .map_err(map_err)?;

        Ok(objects
            .into_iter()
            .map(|meta| decode_object_key(meta.location.as_ref()))
            // The signing key is a secret, never an artifact — keep it out of
            // backup/migrate/GC/UI enumeration (see storage::SIGNING_KEY_PREFIX).
            .filter(|key| !super::is_reserved_signing_key(key))
            .collect())
    }

    async fn list_with_meta(&self, prefix: &str) -> Result<Vec<(String, FileMeta)>> {
        let encoded = encode_object_key(prefix);
        let prefix_path = Path::from(encoded);
        let list_prefix = if prefix.is_empty() {
            None
        } else {
            Some(&prefix_path)
        };

        let objects: Vec<_> = idle_bounded(self.store.list(list_prefix), METADATA_OP_TIMEOUT)
            .try_collect()
            .await
            .map_err(map_err)?;

        // The LIST response already carries size/last_modified — reuse it
        // instead of issuing a HEAD per key (#738).
        Ok(objects
            .into_iter()
            .map(|meta| {
                let modified = meta.last_modified.timestamp().try_into().unwrap_or(0u64);
                (
                    decode_object_key(meta.location.as_ref()),
                    FileMeta {
                        size: meta.size,
                        modified,
                    },
                )
            })
            .filter(|(key, _)| !super::is_reserved_signing_key(key))
            .collect())
    }

    async fn list_with_meta_as_read(&self, prefix: &str) -> Result<ListedAsRead> {
        let modified =
            |meta: &ObjectMeta| meta.last_modified.timestamp().try_into().unwrap_or(0u64);
        let current_prefix = Path::from(encode_object_key(prefix));
        let current = self
            .store
            .list((!prefix.is_empty()).then_some(&current_prefix))
            .try_collect::<Vec<_>>()
            .await
            .map_err(map_err)?
            .into_iter()
            .filter_map(|meta| {
                let name = key_as_read(meta.location.as_ref())?;
                let file = FileMeta {
                    size: meta.size,
                    modified: modified(&meta),
                };
                Some((name, file))
            })
            .filter(|(key, _)| !super::is_reserved_signing_key(key))
            .collect();

        // R4-P11: a read never falls back to the pre-#534 `_at_` form, so no older form is
        // listed as readable either.
        Ok(ListedAsRead {
            current,
            older: None,
        })
    }

    async fn stat(&self, key: &str) -> Option<FileMeta> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let meta = bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.head(&path))
            .await
            .ok()?;

        let modified = meta.last_modified.timestamp().try_into().unwrap_or(0u64);

        Some(FileMeta {
            size: meta.size,
            modified,
        })
    }

    async fn health_check(&self) -> bool {
        // Cached outcome of the last background probe (#869) — kubelet probes must never hit
        // the store. False until the boot probe succeeds, so readiness still gates a
        // misconfigured store at rollout. Self-expiring (#872): the flag is only written by
        // the maintenance loop, so a stalled or dead loop lets the staleness window lapse
        // and un-readies the pod rather than pinning a stale `true` forever.
        self.cached_reachable
            .load(std::sync::atomic::Ordering::Relaxed)
            && crate::cache_ttl::is_within_ttl(
                self.last_refresh_unix
                    .load(std::sync::atomic::Ordering::Relaxed),
                super::HEALTH_MAX_STALE_SECS,
            )
    }

    async fn total_size(&self) -> u64 {
        self.cached_total_size
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn backend_name(&self) -> &'static str {
        self.name
    }

    async fn refresh_reachability(&self) {
        // A request dropped before the store answers, as a maintenance tick cut at its
        // deadline drops it, records the store unreachable: one that has not answered by the
        // deadline is not ready, and the last verdict would keep `/ready` up until it expires.
        let mut unanswered = Unanswered(Some(self));
        // One request whatever the bucket holds: the first page of its listing (the listing
        // is fetched page by page, and only the first is asked for). An empty bucket answers
        // with an empty page, which is an answer. Maestra: bounded by HEALTH_PROBE_TIMEOUT
        // too, so a hung connection un-readies the store within one tick. Asked of the store
        // itself, not with the answer timeout (#1182); an answer lets writes through again.
        let reachable = match tokio::time::timeout(
            HEALTH_PROBE_TIMEOUT,
            self.store.unbounded().list(None).next(),
        )
        .await
        {
            Ok(None) | Ok(Some(Ok(_))) => true,
            Ok(Some(Err(e))) => {
                tracing::warn!(backend = self.name, error = %e, "object store readiness probe failed");
                false
            }
            Err(_) => {
                tracing::warn!(
                    backend = self.name,
                    "object store readiness probe timed out"
                );
                false
            }
        };
        unanswered.0 = None;
        if reachable {
            self.store.policy().answered();
        }
        self.record_reachability(reachable);
    }

    fn set_answer_timeout(&self, limit: Option<std::time::Duration>) {
        self.store.policy().set_limit(limit);
    }

    async fn refresh_total_size(&self) {
        // The whole listing, as long as it takes (each page idle-bounded, summed as it
        // streams); readiness does not wait for it.
        let total = idle_bounded(self.store.unbounded().list(None), METADATA_OP_TIMEOUT)
            .try_fold(0u64, |acc, m| async move {
                Ok::<_, object_store::Error>(acc + m.size)
            })
            .await;
        match total {
            Ok(total) => {
                self.cached_total_size
                    .store(total, std::sync::atomic::Ordering::Relaxed);
                self.size_cache_initialized
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Err(e) => {
                tracing::warn!(backend = self.name, error = %e, "object store size refresh failed");
            }
        }
    }

    async fn put_from_path(
        &self,
        key: &str,
        src: &std::path::Path,
        sha256: Option<&str>,
    ) -> Result<()> {
        let encoded = encode_object_key(key);
        let s3_path = Path::from(encoded);

        // Streaming multipart upload: read file in 8 MiB chunks, feed to
        // WriteMultipart which buffers into 5 MiB parts and uploads in
        // parallel. Never loads the entire file into RAM (#580).
        let mut file = tokio::fs::File::open(src).await?;

        // CANCEL-SAFETY: if dropped between put_multipart and finish,
        // S3 does NOT automatically abort orphaned parts. Cleanup depends
        // on S3 lifecycle policy (AbortIncompleteMultipartUpload rule).
        // No partial objects are visible to readers (upload never completed).
        // finish() calls abort() on its own errors; cancellation (future
        // dropped) relies on lifecycle policy only.
        // The pin rides on the multipart init, so it lands with the object or
        // not at all — no window where the bytes exist unpinned.
        let opts = PutMultipartOptions {
            attributes: sha256.map(pin_attributes).unwrap_or_default(),
            ..Default::default()
        };
        let upload = self
            .store
            .put_multipart_opts(&s3_path, opts)
            .await
            .map_err(map_err)?;
        let mut writer = WriteMultipart::new(upload);

        let mut buf = vec![0u8; 8 * 1024 * 1024]; // 8 MiB read buffer
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            // Backpressure: without this the read loop outruns the upload and
            // queues the whole file as in-flight parts in RAM.
            writer.wait_for_capacity(8).await.map_err(map_err)?;
            writer.write(&buf[..n]);
        }
        writer.finish().await.map_err(map_err)?;

        let _ = tokio::fs::remove_file(src).await;
        Ok(())
    }

    async fn copy(&self, src: &str, dst: &str, _sha256: Option<&str>) -> Result<()> {
        // Store-side copy (S3 CopyObject / GCS rewrite) — no bytes cross the
        // network through this process. A store-side copy carries the source's
        // user metadata, so `dst` inherits the pin without re-writing it.
        let from_path = Path::from(encode_object_key(src));
        let to_path = Path::from(encode_object_key(dst));
        bounded_edge_retry(BODY_OP_TIMEOUT, || self.store.copy(&from_path, &to_path))
            .await
            .map_err(map_err)
    }

    async fn get_reader(
        &self,
        key: &str,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        let encoded = encode_object_key(key);
        let path = Path::from(encoded);
        let result = bounded_edge_retry(METADATA_OP_TIMEOUT, || self.store.get(&path))
            .await
            .map_err(map_err)?;
        let size = result.meta.size;
        let pin = read_pin(&result.attributes);
        let stream =
            idle_bounded(result.into_stream(), METADATA_OP_TIMEOUT).map_err(std::io::Error::other);
        let reader = tokio_util::io::StreamReader::new(stream);
        Ok((size as u64, pin, Box::pin(reader)))
    }

    async fn get_range(
        &self,
        key: &str,
        start: u64,
        end: u64,
    ) -> Result<(u64, Option<String>, Pin<Box<dyn AsyncRead + Send + Unpin>>)> {
        let make_opts = || GetOptions {
            range: Some(object_store::GetRange::Bounded(start..(end + 1))),
            ..Default::default()
        };
        let path = Path::from(encode_object_key(key));
        let result = bounded_edge_retry(METADATA_OP_TIMEOUT, || {
            self.store.get_opts(&path, make_opts())
        })
        .await
        .map_err(map_err)?;
        let size = result.meta.size;
        // The ranged GET answers with the object's attributes: the pin of the version read.
        let pin = read_pin(&result.attributes);
        let stream =
            idle_bounded(result.into_stream(), METADATA_OP_TIMEOUT).map_err(std::io::Error::other);
        let reader = tokio_util::io::StreamReader::new(stream);
        Ok((size as u64, pin, Box::pin(reader)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    /// `put_bytes` uploads the caller's buffer as-is and records the pin; `put`
    /// (slice) goes through it, so both read back identically.
    #[tokio::test]
    async fn test_put_bytes_roundtrip_with_pin() {
        let storage = ObjectStorage::in_memory();
        let data = Bytes::from_static(b"package-bytes");
        storage
            .put_bytes("a/b.tgz", data.clone(), "abc")
            .await
            .unwrap();
        storage.put("a/c.tgz", &data, "def").await.unwrap();
        let (got, pin) = storage.get("a/b.tgz").await.unwrap();
        assert_eq!((got, pin.as_deref()), (data.clone(), Some("abc")));
        let (got, pin) = storage.get("a/c.tgz").await.unwrap();
        assert_eq!((got, pin.as_deref()), (data, Some("def")));
    }

    /// A file spanning many multipart parts uploads whole now that the read loop
    /// waits for part capacity instead of queueing every part in RAM.
    #[tokio::test]
    async fn test_put_from_path_multipart_roundtrip() {
        let storage = ObjectStorage::in_memory();
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("big.bin");
        let data: Vec<u8> = (0..23 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&src, &data).await.unwrap();
        storage
            .put_from_path("raw/big.bin", &src, None)
            .await
            .unwrap();
        let (got, _) = storage.get("raw/big.bin").await.unwrap();
        assert_eq!(got.len(), data.len());
        assert!(got == data);
    }

    /// A delete answers as the local backend does: an absent object is NotFound, a present one
    /// goes. An object store answers a delete of an absent object with success, which callers
    /// took for "deleted".
    #[tokio::test]
    async fn a_delete_answers_not_found_for_an_absent_object_as_local_does() {
        let object = ObjectStorage::in_memory();
        let dir = tempfile::tempdir().unwrap();
        let local = crate::storage::LocalStorage::new(dir.path().to_str().unwrap());
        let backends: [&dyn StorageBackend; 2] = [&object, &local];
        for backend in backends {
            let name = backend.backend_name();
            assert!(
                matches!(
                    backend.delete("raw/absent.bin").await,
                    Err(StorageError::NotFound)
                ),
                "{name}: an absent object"
            );
            let data = b"bytes";
            let sha = hex::encode(sha2::Sha256::digest(data));
            backend.put("raw/present.bin", data, &sha).await.unwrap();
            backend.delete("raw/present.bin").await.unwrap();
            assert!(
                backend.stat("raw/present.bin").await.is_none(),
                "{name}: deleted"
            );
            assert!(
                matches!(
                    backend.delete("raw/present.bin").await,
                    Err(StorageError::NotFound)
                ),
                "{name}: a second delete"
            );
        }
    }

    /// R4-P11: a key with `@` is looked up under its `%40` encoding only. The pre-#534 `_at_`
    /// key is not a second name for it (the prod bucket held none, 13.11.2026), so an object
    /// left there is neither read nor deleted through the `@` key.
    #[tokio::test]
    async fn a_key_with_at_is_not_read_under_the_pre_534_encoding() {
        let object = ObjectStorage::in_memory();
        let key = "npm/@scope/pkg/metadata.json";
        let old = Path::from("npm/_at_scope/pkg/metadata.json");
        object
            .store()
            .put(&old, object_store::PutPayload::from_static(b"{}"))
            .await
            .unwrap();
        assert!(object.stat(key).await.is_none(), "stat");
        assert!(object.pin(key).await.is_none(), "pin");
        assert!(matches!(object.get(key).await, Err(StorageError::NotFound)));
        assert!(matches!(
            object.get_reader(key).await,
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            object.get_range(key, 0, 1).await,
            Err(StorageError::NotFound)
        ));
        assert!(matches!(
            object.delete(key).await,
            Err(StorageError::NotFound)
        ));
        assert!(object.store().head(&old).await.is_ok(), "left in place");
    }

    /// R4-P11: a store that does not answer is asked once, not a second time under another
    /// name, which doubled the wait.
    #[tokio::test(start_paused = true)]
    async fn a_store_that_does_not_answer_is_not_asked_again_under_the_legacy_key() {
        use object_store::throttle::{ThrottleConfig, ThrottledStore};
        let stalled = over(ThrottledStore::new(
            object_store::memory::InMemory::new(),
            ThrottleConfig {
                wait_get_per_call: Duration::from_secs(3600),
                ..Default::default()
            },
        ));
        let key = "npm/@scope/pkg/metadata.json";
        let started = tokio::time::Instant::now();
        assert!(stalled.stat(key).await.is_none());
        assert_eq!(started.elapsed(), METADATA_OP_TIMEOUT, "stat: one request");
        let started = tokio::time::Instant::now();
        assert!(stalled.pin(key).await.is_none());
        assert_eq!(started.elapsed(), METADATA_OP_TIMEOUT, "pin: one request");
        // Unanswered is not "no pin" where the caller asks which.
        assert!(stalled.try_pin(key).await.is_err(), "try_pin");
    }

    /// An absent key has no pin: `try_pin` answers it, as `pin` does.
    #[tokio::test]
    async fn try_pin_of_an_absent_key_is_no_pin() {
        let object = ObjectStorage::in_memory();
        assert!(matches!(object.try_pin("raw/none.bin").await, Ok(None)));
        let sha = hex::encode(sha2::Sha256::digest(b"x"));
        object.put("raw/x.bin", b"x", &sha).await.unwrap();
        assert_eq!(object.try_pin("raw/x.bin").await.unwrap(), Some(sha));
    }

    /// #1172: the as-read listing names every object by the key a read finds it under — a
    /// `stat` of the name returns that object — in the current form whatever characters
    /// `object_store` encodes in the key, and in the old `_at_` form on S3 only; and leaves out
    /// of the old form an object of the current form whose key starts the same way.
    #[tokio::test]
    async fn the_as_read_listing_names_each_object_as_a_read_finds_it() {
        let sha = hex::encode(sha2::Sha256::digest(b"current"));
        for (name, object) in [
            ("s3", ObjectStorage::in_memory()),
            (
                "gcs",
                ObjectStorage::over_named(Box::new(object_store::memory::InMemory::new()), "gcs"),
            ),
        ] {
            let put_raw = |path: &str, data: &'static [u8]| {
                let path = Path::from(path);
                let store = object.store();
                async move {
                    store
                        .put(&path, object_store::PutPayload::from_static(data))
                        .await
                        .unwrap();
                }
            };
            // As 0.9.2 wrote `go/example.com/m/@v/...`, and a file of the current form under
            // another key that starts with the same old-form prefix.
            put_raw("go/example.com/m/_at_v/v1.0.0.zip", b"legacy").await;
            put_raw("go/example.com/m/_at_v/list", b"v1.0.0\n").await;
            put_raw("go/example.com/m/_at_v/v~1.zip", b"tilde").await;
            object
                .put("go/example.com/m/@v/v1.1.0.zip", b"current", &sha)
                .await
                .unwrap();
            object
                .put("go/example.com/m/_at_v/@v/v9.zip", b"current", &sha)
                .await
                .unwrap();
            // The current form under every character `object_store` encodes in a key part.
            let mut written = vec!["go/example.com/m/@v/v1.1.0.zip".to_string()];
            for c in "\\{^}%`]\"><[~#|*?".chars() {
                let key = format!("go/example.com/m/@v/v{c}x.zip");
                object.put(&key, b"current", &sha).await.unwrap();
                written.push(key);
            }
            written.sort_unstable();

            let listed = object
                .list_with_meta_as_read("go/example.com/m/@v/")
                .await
                .unwrap();
            let mut current: Vec<_> = listed.current.iter().map(|(k, _)| k.clone()).collect();
            current.sort_unstable();
            assert_eq!(
                current, written,
                "{name}: current names are the keys written"
            );
            let older: Option<Vec<_>> = listed.older.as_ref().map(|older| {
                let mut names: Vec<_> = older.iter().map(|(k, m)| (k.as_str(), m.size)).collect();
                names.sort_unstable();
                names
            });
            // Fork policy R4-P11: no read falls back to the `_at_` form, so none is listed.
            let expected: Option<Vec<(&str, u64)>> = None;
            assert_eq!(older, expected, "{name}: the old form");
            for (key, meta) in listed.current.iter().chain(listed.older.iter().flatten()) {
                let read = object
                    .stat(key)
                    .await
                    .unwrap_or_else(|| panic!("{name}: a read finds {key}"));
                assert_eq!(
                    (read.size, read.modified),
                    (meta.size, meta.modified),
                    "{name}: {key}"
                );
            }
            assert!(object
                .list_with_meta_as_read("go/example.com/plain/")
                .await
                .unwrap()
                .older
                .is_none());
        }
        let dir = tempfile::tempdir().unwrap();
        let local = crate::storage::LocalStorage::new(dir.path().to_str().unwrap());
        assert!(local
            .list_with_meta_as_read("go/example.com/m/@v/")
            .await
            .unwrap()
            .older
            .is_none());
    }

    #[test]
    fn test_backend_name() {
        let storage = ObjectStorage::new(
            "http://localhost:9000",
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        assert_eq!(storage.backend_name(), "s3");
    }

    /// Maestra fork: credentials come from files, rotate in place, a failed re-read
    /// keeps the last good ones, and a dir that never had them is an error.
    #[tokio::test]
    async fn test_dir_credential_provider_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let write = |k: &str, v: &str| std::fs::write(dir.path().join(k), v).unwrap();
        let mut p = DirCredentialProvider::new(dir.path().to_str().unwrap());
        assert!(p.get_credential().await.is_err());

        write("access_key_id", "ak1\n");
        write("secret_access_key", "sk1\n");
        let c = p.get_credential().await.unwrap();
        assert_eq!((c.key_id.as_str(), c.secret_key.as_str()), ("ak1", "sk1"));
        assert_eq!(c.token, None);

        write("access_key_id", "ak2");
        write("session_token", "tok2\n");
        // Within the TTL the cached credential is served.
        assert_eq!(p.get_credential().await.unwrap().key_id, "ak1");
        p.ttl = Duration::ZERO;
        let c = p.get_credential().await.unwrap();
        assert_eq!(c.key_id, "ak2");
        assert_eq!(c.token.as_deref(), Some("tok2"));

        std::fs::remove_file(dir.path().join("secret_access_key")).unwrap();
        assert_eq!(p.get_credential().await.unwrap().key_id, "ak2");

        // An empty key or an unsendable token is a failed re-read, not a new pair.
        write("secret_access_key", "  \n");
        write("access_key_id", "ak3");
        assert_eq!(p.get_credential().await.unwrap().key_id, "ak2");
        write("secret_access_key", "sk3");
        write("session_token", "tok\nsplit");
        assert_eq!(p.get_credential().await.unwrap().key_id, "ak2");

        // A failed re-read restarts the TTL: no re-read until it expires again.
        p.ttl = Duration::from_secs(3600);
        write("session_token", "tok3");
        assert_eq!(p.get_credential().await.unwrap().key_id, "ak2");
        p.ttl = Duration::ZERO;
        assert_eq!(p.get_credential().await.unwrap().key_id, "ak3");

        // Kubernetes Secret volume layout: files are read through `..data`.
        let gen = dir.path().join("..2026_10_11_gen1");
        std::fs::create_dir(&gen).unwrap();
        for (k, v) in [("access_key_id", "ak4"), ("secret_access_key", "sk4")] {
            std::fs::write(gen.join(k), v).unwrap();
        }
        std::os::unix::fs::symlink(&gen, dir.path().join("..data")).unwrap();
        let c = p.get_credential().await.unwrap();
        assert_eq!((c.key_id.as_str(), c.token.as_deref()), ("ak4", None));

        // The builder accepts the provider (no static keys needed).
        let s = ObjectStorage::new_s3(
            "http://127.0.0.1:1",
            "b",
            "auto",
            None,
            None,
            dir.path().to_str(),
            false,
            &[],
        );
        assert_eq!(s.backend_name(), "s3");
    }

    /// `health_check` is a cached signal (#869): false at construction (probes do no
    /// store I/O), and still false after a refresh against an unreachable endpoint.
    /// The true-path is the background refresh loop against a live store.
    #[tokio::test]
    async fn test_health_check_cached_not_live() {
        let storage = ObjectStorage::new("http://127.0.0.1:1", "b", "r", None, None, false, &[]);
        assert!(!storage.health_check().await);
        storage.refresh_reachability().await;
        assert!(!storage.health_check().await);
    }

    /// Reachability costs one request however large the bucket: against a store whose
    /// every listing page says there is another, `refresh_reachability` asks for the first
    /// page only, and that answer makes the store reachable.
    #[tokio::test]
    async fn reachability_is_one_request_on_a_bucket_of_many_pages() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(ENDLESS_LIST_XML, "application/xml"),
            )
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            storage.refresh_reachability(),
        )
        .await
        .expect("one page, not the whole listing");
        assert!(storage.health_check().await);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// A store that does not answer within the tick's deadline is not ready: the refresh cut
    /// there (dropped at its request, as `run_maintenance` drops a cut tick) records the store
    /// unreachable instead of leaving the last verdict up until it expires.
    #[tokio::test]
    async fn a_reachability_request_cut_at_the_deadline_unreadies_the_store() {
        use std::sync::atomic::Ordering::Relaxed;
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(ENDLESS_LIST_XML, "application/xml")
                    .set_delay(std::time::Duration::from_secs(60)),
            )
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        storage.cached_reachable.store(true, Relaxed);
        storage
            .last_refresh_unix
            .store(crate::cache_ttl::now_unix(), Relaxed);
        assert!(storage.health_check().await, "ready before the store hangs");
        let cut = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            storage.refresh_reachability(),
        )
        .await;
        assert!(cut.is_err(), "the request waits on the store");
        assert!(
            !storage.health_check().await,
            "a store that did not answer by the deadline keeps the pod ready"
        );
    }

    /// Counting the size does not decide reachability: a whole listing that fails leaves the
    /// verdict of the last reachability request as it was.
    #[tokio::test]
    async fn a_failed_size_count_leaves_reachability_alone() {
        use std::sync::atomic::Ordering::Relaxed;
        let storage = ObjectStorage::new("http://127.0.0.1:1", "b", "r", None, None, false, &[]);
        storage.cached_reachable.store(true, Relaxed);
        storage
            .last_refresh_unix
            .store(crate::cache_ttl::now_unix(), Relaxed);
        storage.refresh_total_size().await;
        assert!(storage.health_check().await);
    }

    /// Cached reachability self-expires (#872): a `true` verdict whose last refresh is older
    /// than `HEALTH_MAX_STALE_SECS` (a stalled or dead maintenance loop) must NOT keep the pod
    /// ready. Only a recent refresh keeps `health_check` true.
    #[tokio::test]
    async fn test_health_check_expires_when_refresh_stalls() {
        use std::sync::atomic::Ordering::Relaxed;
        let storage = ObjectStorage::new("http://127.0.0.1:1", "b", "r", None, None, false, &[]);
        let now = crate::cache_ttl::now_unix();

        // A since-dead refresh loop: reachable was true, but the last refresh is ancient.
        storage.cached_reachable.store(true, Relaxed);
        storage
            .last_refresh_unix
            .store(now.saturating_sub(10_000), Relaxed);
        assert!(
            !storage.health_check().await,
            "stale reachability must not keep readiness up"
        );

        // A fresh refresh timestamp → reachable again.
        storage.last_refresh_unix.store(now, Relaxed);
        assert!(storage.health_check().await);
    }

    /// #878 unit guard: `decode_object_key` must reverse the DOUBLE-encoded `%2540`
    /// that `object_store::path::Path` produces from our `%40`, the single `%40`
    /// (a non-re-encoding backend), and must NOT touch a literal `_at_`.
    #[test]
    fn decode_reverses_double_encoded_at() {
        assert_eq!(
            decode_object_key("npm/%2540scope/pkg/metadata.json"),
            "npm/@scope/pkg/metadata.json"
        );
        assert_eq!(decode_object_key("npm/%40scope/x"), "npm/@scope/x");
        assert_eq!(
            decode_object_key("cargo/look_at_this/x"),
            "cargo/look_at_this/x"
        );
    }

    /// #878 regression through the REAL scan-regenerate call path (list -> get) against a
    /// live object_store. The `%`-re-encoding lives in `Path`, not the S3 backend, so the
    /// in-memory store reproduces the double-encoding faithfully — no MinIO needed. Before
    /// the `decode_object_key` fix, `list()` returned the `%2540` key, the follow-up `get()`
    /// re-encoded a third time and 404'd, and every scoped npm publish regenerated an empty
    /// packument (`npm install` -> ENOVERSIONS).
    #[tokio::test]
    async fn scoped_key_lists_and_gets_through_path_encoding() {
        let storage = ObjectStorage::in_memory();

        let body = br#"{"version":"1.0.0"}"#;
        let hash = hex::encode(sha2::Sha256::digest(body));
        let key = "npm/@scope/pkg/versions/1.0.0.json";
        storage.put(key, body, &hash).await.unwrap();

        // Control: a non-scoped key (no `@`, no `%`) is unaffected.
        let plain = "npm/plainpkg/versions/1.0.0.json";
        storage.put(plain, body, &hash).await.unwrap();

        // list() must return the ORIGINAL logical key (with `@`), not the `%2540` form.
        let listed = storage.list("npm/@scope/pkg/versions/").await.unwrap();
        assert_eq!(
            listed,
            vec![key.to_string()],
            "list must decode %2540 back to @ so scan-regenerate can read it"
        );

        // The listed key must be directly get-able — the exact scan-regenerate step that
        // silently dropped scoped versions before the fix.
        let (got, pin) = storage
            .get(&listed[0])
            .await
            .expect("get on the listed key must succeed");
        assert_eq!(&got[..], body);
        assert_eq!(pin.as_deref(), Some(hash.as_str()));

        let listed_plain = storage.list("npm/plainpkg/versions/").await.unwrap();
        assert_eq!(listed_plain, vec![plain.to_string()]);
        assert!(storage.get(&listed_plain[0]).await.is_ok());
    }

    #[test]
    fn test_s3_storage_creation_anonymous() {
        let storage = ObjectStorage::new(
            "http://localhost:9000",
            "test-bucket",
            "us-east-1",
            None,
            None,
            false,
            &[],
        );
        assert_eq!(storage.backend_name(), "s3");
    }

    /// GCS construction with no credentials and an emulator base_url — the
    /// builder resolves credentials lazily (no build-time I/O), same contract
    /// as the anonymous S3 construction test above.
    #[test]
    fn test_gcs_storage_creation_emulator() {
        let _lock = crate::test_env::env_lock();
        let storage =
            ObjectStorage::new_gcs("test-bucket", None, Some("http://localhost:4443"), &[]);
        assert_eq!(storage.backend_name(), "gcs");
    }

    /// GCS construction against the real endpoint (no base_url, no explicit
    /// service account) — the ambient-credential ladder must also be lazy.
    #[test]
    fn test_gcs_storage_creation_default_endpoint() {
        let _lock = crate::test_env::env_lock();
        let storage = ObjectStorage::new_gcs("test-bucket", None, None, &[]);
        assert_eq!(storage.backend_name(), "gcs");
    }

    /// A ListObjectsV2 page that always says another follows: a bucket too large to list.
    const ENDLESS_LIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>test-bucket</Name><KeyCount>1</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>true</IsTruncated><NextContinuationToken>more</NextContinuationToken><Contents><Key>a</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>"x"</ETag><Size>1</Size></Contents></ListBucketResult>"#;

    /// Empty ListObjectsV2 body so the reachability request's `list(None)` succeeds against
    /// the mock.
    const EMPTY_LIST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>test-bucket</Name><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#;

    /// Run one `refresh_reachability` (a ListObjectsV2) against a mock server and return the
    /// request path the client actually used. Also covers the cached-reachability true
    /// path (#869): a successful refresh flips `health_check()` to true.
    async fn observed_list_path(virtual_hosted: bool) -> String {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw(EMPTY_LIST_XML, "application/xml"),
            )
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(
            &server.uri(),
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            virtual_hosted,
            &[],
        );
        assert!(!storage.health_check().await);
        storage.refresh_reachability().await;
        assert!(storage.health_check().await);
        let requests = server.received_requests().await.unwrap();
        requests[0].url.path().to_string()
    }

    /// Path-style (default): the bucket is addressed in the URL path.
    #[tokio::test]
    async fn test_path_style_addresses_bucket_in_path() {
        assert_eq!(observed_list_path(false).await, "/test-bucket");
    }

    /// Virtual-hosted: `object_store` uses the configured endpoint VERBATIM — the bucket is
    /// not injected into host or path, so the endpoint itself must carry the bucket host
    /// (e.g. `https://<bucket>.oss-<region>.aliyuncs.com`). This is the contract the docs
    /// describe; if `object_store` ever changes it, this test flags the doc drift.
    #[tokio::test]
    async fn test_virtual_hosted_uses_endpoint_verbatim() {
        assert_eq!(observed_list_path(true).await, "/");
    }

    #[test]
    fn test_s3_total_size_returns_zero_before_init() {
        let storage = ObjectStorage::new(
            "http://localhost:9000",
            "test-bucket",
            "us-east-1",
            Some("access"),
            Some("secret"),
            false,
            &[],
        );
        assert!(!storage
            .size_cache_initialized
            .load(std::sync::atomic::Ordering::Relaxed));
    }

    #[test]
    fn test_error_mapping_not_found() {
        let err = object_store::Error::NotFound {
            path: "test/key".to_string(),
            source: "not found".into(),
        };
        match map_err(err) {
            StorageError::NotFound => {}
            other => panic!("Expected NotFound, got: {:?}", other),
        }
    }

    #[test]
    fn test_error_mapping_network() {
        let err = object_store::Error::Generic {
            store: "S3",
            source: "connection refused".into(),
        };
        match map_err(err) {
            StorageError::Network(msg) => {
                assert!(msg.contains("connection refused"));
            }
            other => panic!("Expected Network, got: {:?}", other),
        }
    }

    #[test]
    fn test_encode_object_key() {
        assert_eq!(encode_object_key("npm/@scope/pkg"), "npm/%40scope/pkg");
        assert_eq!(
            encode_object_key("npm/@babel/core/metadata.json"),
            "npm/%40babel/core/metadata.json"
        );
    }

    #[test]
    fn test_decode_object_key_new_encoding() {
        assert_eq!(decode_object_key("npm/%40scope/pkg"), "npm/@scope/pkg");
        assert_eq!(
            decode_object_key("npm/%40babel/core/metadata.json"),
            "npm/@babel/core/metadata.json"
        );
    }

    #[test]
    fn test_decode_object_key_legacy_not_decoded() {
        // Legacy _at_ keys are NOT decoded by decode_object_key (avoids #534 collision).
        assert_eq!(decode_object_key("npm/_at_scope/pkg"), "npm/_at_scope/pkg");
        assert_eq!(
            decode_object_key("npm/_at_babel/core/metadata.json"),
            "npm/_at_babel/core/metadata.json"
        );
    }

    #[test]
    fn test_encode_decode_roundtrip() {
        let keys = [
            "npm/@scope/pkg",
            "npm/@babel/core/metadata.json",
            "simple/key/no-at",
            "raw/@org/file.txt",
            "cargo/look_at_this/1.0.crate", // #534: was broken with _at_ encoding
            "npm/some_at_pkg/metadata.json", // literal _at_ in name
        ];
        for key in keys {
            assert_eq!(
                decode_object_key(&encode_object_key(key)),
                key,
                "roundtrip failed for: {key}"
            );
        }
    }

    /// Regression test for #534: keys with literal `_at_` must not collide.
    #[test]
    fn test_no_roundtrip_collision_with_literal_at() {
        let key = "cargo/look_at_this/1.0.crate";
        let encoded = encode_object_key(key);
        // Must NOT contain _at_ substitution — key has no @
        assert_eq!(encoded, key);
        assert_eq!(decode_object_key(&encoded), key);
    }

    #[test]
    fn test_encode_no_at() {
        let key = "npm/chalk/metadata.json";
        assert_eq!(encode_object_key(key), key);
    }

    fn over(store: impl ObjectStore) -> ObjectStorage {
        ObjectStorage {
            store: crate::storage::answer::Answering::new(Box::new(store)),
            name: "s3",
            cached_total_size: std::sync::atomic::AtomicU64::new(0),
            size_cache_initialized: std::sync::atomic::AtomicBool::new(false),
            cached_reachable: std::sync::atomic::AtomicBool::new(true),
            last_refresh_unix: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// LIST is bounded per page, not in total: a listing that stops making progress
    /// fails after METADATA_OP_TIMEOUT with a storage error, while a long listing that
    /// keeps delivering entries runs to the end (C15).
    #[tokio::test(start_paused = true)]
    async fn test_list_is_bounded_per_page_not_in_total() {
        use object_store::throttle::{ThrottleConfig, ThrottledStore};
        let inner = || async {
            let store = object_store::memory::InMemory::new();
            for i in 0..5 {
                store
                    .put(
                        &Path::from(format!("raw/{i}")),
                        PutPayload::from_static(b"x"),
                    )
                    .await
                    .unwrap();
            }
            store
        };

        let stalled = over(ThrottledStore::new(
            inner().await,
            ThrottleConfig {
                wait_list_per_call: Duration::from_secs(3600),
                ..Default::default()
            },
        ));
        let started = tokio::time::Instant::now();
        assert!(matches!(
            stalled.list("raw/").await,
            Err(StorageError::Network(_))
        ));
        assert!(matches!(
            stalled.list_with_meta("raw/").await,
            Err(StorageError::Network(_))
        ));
        stalled.refresh_total_size().await;
        assert!(!stalled
            .size_cache_initialized
            .load(std::sync::atomic::Ordering::Relaxed));
        assert!(started.elapsed() < Duration::from_secs(4 * METADATA_OP_TIMEOUT.as_secs()));

        // 5 entries x 20 s = 100 s in total, but never 30 s without progress.
        let slow = over(ThrottledStore::new(
            inner().await,
            ThrottleConfig {
                wait_list_per_entry: Duration::from_secs(20),
                ..Default::default()
            },
        ));
        assert_eq!(slow.list("raw/").await.unwrap().len(), 5);
        assert_eq!(slow.list_with_meta("raw/").await.unwrap().len(), 5);
    }

    /// Every byte `Path` percent-encodes comes back verbatim from a listing, and the
    /// listed key reads back: `list` -> `get` is the GC / backup / retention / UI path
    /// (C20, the #878 bug class beyond `@`).
    #[tokio::test]
    async fn listed_keys_round_trip_the_whole_path_invalid_set() {
        let storage = ObjectStorage::in_memory();
        let mut keys: Vec<String> = "~*?#[]{}^|<>\"%`\\"
            .chars()
            .map(|c| format!("raw/d{c}r/f{c}.txt"))
            .collect();
        keys.push("npm/@scope/a~b/tarballs/a~b-1.0.0.tgz".to_string());
        keys.push("raw/literal_at_/x".to_string());
        for key in &keys {
            storage.put(key, key.as_bytes(), "00").await.unwrap();
        }
        let mut listed = storage.list("raw/").await.unwrap();
        listed.extend(storage.list("npm/").await.unwrap());
        listed.sort();
        let mut expected = keys.clone();
        expected.sort();
        assert_eq!(listed, expected);
        let mut with_meta: Vec<String> = storage
            .list_with_meta("")
            .await
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        with_meta.sort();
        assert_eq!(with_meta, expected);
        for key in &listed {
            let (body, _) = storage.get(key).await.expect(key);
            assert_eq!(&body[..], key.as_bytes());
            assert!(storage.stat(key).await.is_some(), "{key}");
        }
    }

    /// The ETag compare-and-swap: the version read writes once, the same (now stale)
    /// version is refused, a missing object matches no version (audit A033).
    #[tokio::test]
    async fn put_if_version_refuses_a_stale_etag() {
        let storage = ObjectStorage::in_memory();
        let key = "nuget/hosted-meta/a.json";
        let put = |body: &'static [u8], expected: Option<String>| {
            let storage = &storage;
            async move {
                storage
                    .put_if_version(key, Bytes::from_static(body), "aa", expected.as_deref())
                    .await
                    .unwrap()
            }
        };
        assert!(!put(b"none", Some("\"1\"\n".into())).await);
        assert!(put(b"v1", None).await);
        assert!(!put(b"again", None).await);
        let (_, _, v1) = storage.get_versioned(key).await.unwrap();
        assert!(!v1.is_empty());
        assert!(put(b"v2", Some(v1.clone())).await);
        assert!(!put(b"lost update", Some(v1)).await);
        assert_eq!(&storage.get(key).await.unwrap().0[..], b"v2");
    }

    /// A version token carries the ETag and the generation, and reads back as both.
    #[test]
    fn a_version_token_round_trips() {
        let meta = |e_tag: Option<&str>, version: Option<&str>| object_store::ObjectMeta {
            location: Path::from("k"),
            last_modified: Default::default(),
            size: 0,
            e_tag: e_tag.map(str::to_string),
            version: version.map(str::to_string),
        };
        assert_eq!(version_token(&meta(None, None)), "");
        for (e, v) in [
            (Some("\"e\""), None),
            (None, Some("17")),
            (Some("\"e\""), Some("17")),
        ] {
            let back = update_version(&version_token(&meta(e, v)));
            assert_eq!((back.e_tag.as_deref(), back.version.as_deref()), (e, v));
        }
    }

    /// Of two files published under one key, the first is stored with its pin and the
    /// second is refused; no temp object is left.
    #[tokio::test]
    async fn put_from_path_if_absent_creates_exactly_once() {
        let storage = ObjectStorage::in_memory();
        let dir = tempfile::TempDir::new().unwrap();
        let key = "nuget/hosted/a/1.0.0/a.1.0.0.nupkg";
        let (first, second) = (dir.path().join("first"), dir.path().join("second"));
        std::fs::write(&first, b"first").unwrap();
        std::fs::write(&second, b"second").unwrap();
        assert!(storage
            .put_from_path_if_absent(key, &first, "11")
            .await
            .unwrap());
        assert!(!storage
            .put_from_path_if_absent(key, &second, "22")
            .await
            .unwrap());
        assert_eq!(
            storage.get(key).await.unwrap(),
            (Bytes::from_static(b"first"), Some("11".to_string()))
        );
        assert!(storage.list(".nora-uploads/").await.unwrap().is_empty());
    }

    /// A store without conditional writes: the write goes through unconditionally and is
    /// counted, so a push never fails for it.
    #[tokio::test]
    async fn a_store_without_conditional_writes_writes_and_counts() {
        let storage = over(NoConditional(
            object_store::memory::InMemory::new(),
            None,
            false,
        ));
        let count = |op: &str| {
            crate::metrics::STORAGE_CONDITIONAL_FALLBACK
                .with_label_values(&[op])
                .get()
        };
        let (versions, copies) = (count("put_if_version"), count("put_from_path_if_absent"));
        let key = "nuget/hosted-meta/a.json";
        storage.put(key, b"v1", "aa").await.unwrap();
        let (_, _, v1) = storage.get_versioned(key).await.unwrap();
        assert!(storage
            .put_if_version(key, Bytes::from_static(b"v2"), "bb", Some(&v1))
            .await
            .unwrap());
        assert!(storage
            .put_if_version(key, Bytes::from_static(b"v3"), "cc", Some(""))
            .await
            .unwrap());
        assert_eq!(&storage.get(key).await.unwrap().0[..], b"v3");
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"blob").unwrap();
        let blob = "nuget/hosted/a/1.0.0/a.1.0.0.nupkg";
        assert!(storage
            .put_from_path_if_absent(blob, &file, "dd")
            .await
            .unwrap());
        assert_eq!(
            storage.get(blob).await.unwrap(),
            (Bytes::from_static(b"blob"), Some("dd".to_string()))
        );
        assert!(count("put_if_version") >= versions + 2);
        assert!(count("put_from_path_if_absent") > copies);
    }

    /// A store without create-only copies keeps an object another writer published while
    /// the temp upload ran, instead of copying over it.
    /// A HEAD that fails after the upload copies nothing: the error is the answer.
    #[tokio::test]
    async fn a_store_without_conditional_copies_keeps_a_key_published_during_the_upload() {
        let key = "cargo/inflector/1.0.0/inflector-1.0.0.crate";
        for failing_head in [false, true] {
            let storage = over(NoConditional(
                object_store::memory::InMemory::new(),
                Some(Path::from(encode_object_key(key))),
                failing_head,
            ));
            let dir = tempfile::TempDir::new().unwrap();
            let file = dir.path().join("f");
            std::fs::write(&file, b"late").unwrap();
            let wrote = storage.put_from_path_if_absent(key, &file, "dd").await;
            if failing_head {
                assert!(wrote.is_err());
            } else {
                assert!(!wrote.unwrap());
            }
            assert_eq!(&storage.get(key).await.unwrap().0[..], b"published");
            assert!(storage.list(".nora-uploads/").await.unwrap().is_empty());
        }
    }

    const IGNORED_KEY: &str = "pypi/p/p-1.0.tar.gz";

    /// An S3 store that, like AWS S3 or MinIO, ignores R2's copy header and answers 200 to
    /// every CopyObject. The first HEAD of [`IGNORED_KEY`] finds it absent; every later one
    /// answers `later_head` (200: another writer published it during the temp upload).
    async fn header_ignoring_s3(later_head: u16) -> (wiremock::MockServer, ObjectStorage) {
        use wiremock::matchers::{
            header_exists, method, path, query_param, query_param_is_missing,
        };
        use wiremock::{Mock, ResponseTemplate};
        let server = wiremock::MockServer::start().await;
        let key = format!("/b/{IGNORED_KEY}");
        let ok = || ResponseTemplate::new(200);
        Mock::given(method("HEAD"))
            .and(path(key.as_str()))
            .respond_with(ResponseTemplate::new(404))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(key.as_str()))
            .respond_with(
                ResponseTemplate::new(later_head)
                    .insert_header("last-modified", "Tue, 01 Dec 2026 00:00:00 GMT")
                    .insert_header("etag", "\"pub\"")
                    .set_body_bytes(b"published".to_vec()),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param_is_missing("uploadId"))
            .respond_with(ok().set_body_raw(
                "<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>",
                "application/xml",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("uploadId", "u1"))
            .respond_with(ok().insert_header("etag", "\"p1\""))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(query_param("uploadId", "u1"))
            .respond_with(ok().set_body_raw(
                "<CompleteMultipartUploadResult><ETag>\"t\"</ETag></CompleteMultipartUploadResult>",
                "application/xml",
            ))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(header_exists("x-amz-copy-source"))
            .respond_with(ok().set_body_raw(
                "<CopyObjectResult><ETag>\"c\"</ETag></CopyObjectResult>",
                "application/xml",
            ))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let storage = ObjectStorage::new(&server.uri(), "b", "r", Some("a"), Some("s"), false, &[]);
        (server, storage)
    }

    async fn ignored_key_put(storage: &ObjectStorage) -> Result<bool> {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"late").unwrap();
        storage
            .put_from_path_if_absent(IGNORED_KEY, &file, "dd")
            .await
    }

    /// The CopyObject requests that reached the store, with whether each carried R2's
    /// create-only header.
    async fn copies(server: &wiremock::MockServer) -> Vec<bool> {
        let requests = server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|r| r.headers.contains_key("x-amz-copy-source"))
            .map(|r| r.headers.contains_key("cf-copy-destination-if-none-match"))
            .collect()
    }

    /// Audit R63: on an S3 store that ignores R2's copy header, a key another writer
    /// published while the temp upload ran is kept, and nothing is copied over it.
    #[tokio::test]
    async fn a_store_ignoring_the_copy_header_keeps_a_key_published_during_the_upload() {
        let (server, storage) = header_ignoring_s3(200).await;
        assert!(!ignored_key_put(&storage).await.unwrap());
        assert!(copies(&server).await.is_empty(), "copied over the key");
    }

    /// Audit R60: an absent key on such a store goes through the counted fallback, a HEAD
    /// after the temp upload then a plain copy, not through a header the store ignores.
    #[tokio::test]
    async fn a_store_ignoring_the_copy_header_takes_the_counted_fallback() {
        let count = || {
            crate::metrics::STORAGE_CONDITIONAL_FALLBACK
                .with_label_values(&["put_from_path_if_absent"])
                .get()
        };
        let before = count();
        let (server, storage) = header_ignoring_s3(404).await;
        assert!(ignored_key_put(&storage).await.unwrap());
        assert_eq!(copies(&server).await, vec![false]);
        let heads = server.received_requests().await.unwrap();
        let key = format!("/b/{IGNORED_KEY}");
        let heads = heads
            .iter()
            .filter(|r| r.method.as_str() == "HEAD" && r.url.path() == key)
            .count();
        assert_eq!(heads, 2, "one HEAD of the key before the upload, one after");
        assert!(count() > before);
    }

    /// Audit R69: on such a store a HEAD that fails after the upload is the answer, and
    /// nothing is copied (the header-only path reported success over the key).
    #[tokio::test]
    async fn a_store_ignoring_the_copy_header_copies_nothing_when_the_head_fails() {
        let (server, storage) = header_ignoring_s3(403).await;
        assert!(ignored_key_put(&storage).await.is_err());
        assert!(copies(&server).await.is_empty());
    }

    /// Production on R2 keeps its create-only copy header; no other endpoint gets it.
    #[test]
    fn only_an_r2_endpoint_gets_the_r2_copy_header() {
        for r2 in [
            "https://0123abcd.r2.cloudflarestorage.com",
            "https://0123abcd.eu.r2.cloudflarestorage.com/",
            "https://bucket.0123abcd.R2.cloudflarestorage.com",
        ] {
            assert!(
                matches!(copy_if_not_exists_for(r2), Some(S3CopyIfNotExists::Header(k, v))
                    if k == "cf-copy-destination-if-none-match" && v == "*"),
                "{r2}"
            );
        }
        for other in [
            "https://s3.us-east-1.amazonaws.com",
            "http://minio:9000",
            "https://r2.cloudflarestorage.com.example.org",
            "https://example.org/x.r2.cloudflarestorage.com",
            "not a url",
        ] {
            assert!(copy_if_not_exists_for(other).is_none(), "{other}");
        }
    }

    /// The in-memory store answering "not implemented" for conditional updates and
    /// create-only copies, as an S3 store configured without them does. With a key, an
    /// upload under `.nora-uploads/` first publishes that key, as a concurrent writer would,
    /// and with `true` every HEAD of that key fails.
    #[derive(Debug)]
    struct NoConditional(object_store::memory::InMemory, Option<Path>, bool);

    impl NoConditional {
        async fn publish_during(&self, location: &Path) {
            if let Some(key) = self
                .1
                .as_ref()
                .filter(|_| location.as_ref().starts_with(".nora-uploads"))
            {
                self.0
                    .put(key, PutPayload::from_static(b"published"))
                    .await
                    .unwrap();
            }
        }
    }

    impl std::fmt::Display for NoConditional {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "NoConditional")
        }
    }

    fn not_implemented() -> object_store::Error {
        object_store::Error::NotImplemented {
            operation: "conditional".into(),
            implementer: "NoConditional".into(),
        }
    }

    #[async_trait]
    impl ObjectStore for NoConditional {
        async fn put_opts(
            &self,
            location: &Path,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            if matches!(opts.mode, PutMode::Update(_)) {
                return Err(not_implemented());
            }
            self.publish_during(location).await;
            self.0.put_opts(location, payload, opts).await
        }
        async fn put_multipart_opts(
            &self,
            location: &Path,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.publish_during(location).await;
            self.0.put_multipart_opts(location, opts).await
        }
        async fn get_opts(
            &self,
            location: &Path,
            options: GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            if self.2 && options.head && self.1.as_ref() == Some(location) {
                return Err(object_store::Error::Generic {
                    store: "NoConditional",
                    source: "HEAD failed".into(),
                });
            }
            self.0.get_opts(location, options).await
        }
        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<'static, object_store::Result<Path>>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<Path>> {
            self.0.delete_stream(locations)
        }
        fn list(
            &self,
            prefix: Option<&Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.0.list(prefix)
        }
        async fn list_with_delimiter(
            &self,
            prefix: Option<&Path>,
        ) -> object_store::Result<object_store::ListResult> {
            self.0.list_with_delimiter(prefix).await
        }
        async fn copy_opts(
            &self,
            from: &Path,
            to: &Path,
            options: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            if matches!(options.mode, object_store::CopyMode::Create) {
                return Err(not_implemented());
            }
            self.0.copy_opts(from, to, options).await
        }
    }

    /// C53: `put_if_absent` is one conditional PUT: of concurrent writers exactly one
    /// lands, and a later one leaves the stored body and pin untouched.
    #[tokio::test]
    async fn put_if_absent_is_one_conditional_put() {
        let storage = Arc::new(ObjectStorage::in_memory());
        let key = "nuget/flatcontainer/a/1.0.0/a.1.0.0.nupkg";
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let storage = Arc::clone(&storage);
                tokio::spawn(async move {
                    storage
                        .put_if_absent(key, Bytes::from(format!("body-{i}")), &format!("{i}"))
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut created = 0;
        for task in tasks {
            created += usize::from(task.await.unwrap());
        }
        assert_eq!(created, 1);
        let (body, pin) = storage.get(key).await.unwrap();
        let writer = pin.unwrap();
        assert_eq!(&body[..], format!("body-{writer}").as_bytes());

        assert!(!storage
            .put_if_absent(key, Bytes::from_static(b"later"), "x")
            .await
            .unwrap());
        assert_eq!(storage.get(key).await.unwrap(), (body, Some(writer)));
    }

    /// A store call that never answers is cut off at its bound and surfaces as a
    /// storage error, instead of holding the caller for STREAM_ATTEMPT_TIMEOUT.
    #[tokio::test]
    async fn test_bounded_cuts_off_a_hung_request() {
        let hung = std::future::pending::<object_store::Result<()>>();
        let limit = std::time::Duration::from_millis(50);
        let err = bounded(limit, hung).await.unwrap_err();
        assert!(matches!(map_err(err), StorageError::Network(_)));
        assert!(bounded(METADATA_OP_TIMEOUT, async { Ok(1) }).await.is_ok());
    }

    /// The error object_store builds from a 409, with the body R2 answered on 01.11.2026.
    fn conflict(body: &str) -> object_store::Error {
        object_store::Error::AlreadyExists {
            path: "nuget/flatcontainer/x/1.0.0/x.1.0.0.nupkg".into(),
            source: format!(
                "Error performing GET https://r2.example/x.1.0.0.nupkg in 5ms - \
                 Server returned non-2xx status code: 409 Conflict: {body}"
            )
            .into(),
        }
    }

    /// Calls `bounded_edge_retry` over an op that answers `fail` the first `failures`
    /// times and Ok after, and returns the outcome with the number of calls made.
    async fn run_edge_retry(
        failures: usize,
        fail: fn() -> object_store::Error,
    ) -> (object_store::Result<u8>, usize) {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let result = bounded_edge_retry(METADATA_OP_TIMEOUT, || {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n < failures {
                    Err(fail())
                } else {
                    Ok(7)
                }
            }
        })
        .await;
        (result, calls.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[tokio::test(start_paused = true)]
    async fn an_edge_error_is_retried_until_the_store_answers() {
        let (result, calls) = run_edge_retry(2, || conflict("error code: 1001\n")).await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn an_edge_error_that_outlives_the_retries_is_returned() {
        let (result, calls) = run_edge_retry(usize::MAX, || conflict("error code: 1001\n")).await;
        assert!(is_cf_edge_error(&result.unwrap_err()));
        assert_eq!(calls, EDGE_RETRY_BACKOFF.len() + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_real_conflict_is_not_retried() {
        let (result, calls) = run_edge_retry(usize::MAX, || {
            conflict("<Error><Code>OperationAborted</Code></Error>")
        })
        .await;
        let err = result.unwrap_err();
        assert!(matches!(err, object_store::Error::AlreadyExists { .. }));
        assert!(!is_cf_edge_error(&err));
        assert_eq!(calls, 1);
    }

    /// A GET whose body stalls is sent again; NotFound and the last failure are answers.
    #[tokio::test]
    async fn retry_stalled_body_resends_a_failed_get() {
        let stall = || object_store::Error::Generic {
            store: "object_store",
            source: "no progress for 10 s".into(),
        };
        let mut calls = 0;
        let got = retry_stalled_body(|| {
            calls += 1;
            let r = if calls < GET_BODY_ATTEMPTS {
                Err(stall())
            } else {
                Ok(7)
            };
            async move { r }
        })
        .await;
        assert_eq!(got.unwrap(), 7);
        assert_eq!(calls, GET_BODY_ATTEMPTS);

        let mut calls = 0;
        let got: object_store::Result<u8> = retry_stalled_body(|| {
            calls += 1;
            async { Err(stall()) }
        })
        .await;
        assert!(got.is_err());
        assert_eq!(calls, GET_BODY_ATTEMPTS, "gives up after the last attempt");

        let mut calls = 0;
        let got: object_store::Result<u8> = retry_stalled_body(|| {
            calls += 1;
            async {
                Err(object_store::Error::NotFound {
                    path: "k".into(),
                    source: "absent".into(),
                })
            }
        })
        .await;
        assert!(matches!(got, Err(object_store::Error::NotFound { .. })));
        assert_eq!(calls, 1, "NotFound is never retried");
    }

    /// C15: a read body that stops arriving fails after `idle`, but a consumer that
    /// takes longer than `idle` between chunks (a slow download client) does not.
    #[tokio::test(start_paused = true)]
    async fn idle_bounded_body_cuts_off_a_stall_not_a_slow_consumer() {
        use futures::StreamExt;
        let idle = std::time::Duration::from_secs(30);
        let chunks =
            || futures::stream::iter([Ok(Bytes::from_static(b"a")), Ok(Bytes::from_static(b"b"))]);

        let mut slow = idle_bounded(chunks().boxed(), idle);
        assert!(slow.next().await.unwrap().is_ok());
        tokio::time::sleep(idle * 3).await;
        assert!(
            slow.next().await.unwrap().is_ok(),
            "a slow consumer is not a stall"
        );
        assert!(slow.next().await.is_none());

        let mut stalled = idle_bounded(chunks().chain(futures::stream::pending()).boxed(), idle);
        stalled.next().await;
        stalled.next().await;
        let start = tokio::time::Instant::now();
        let err = stalled.next().await.unwrap().unwrap_err();
        assert_eq!(start.elapsed(), idle);
        assert!(matches!(map_err(err), StorageError::Network(_)));
        assert!(stalled.next().await.is_none(), "a cut-off body ends");
    }

    /// An empty object's body (S3/R2 send no chunk at all) read the way `get` reads it:
    /// `collect_bytes` polls the ended stream a second time. Unfused, that panicked
    /// (`Unfold must not be polled after it returned Poll::Ready(None)`), a 500 on every
    /// cached empty file, e.g. a go `@v/list` with no versions.
    #[tokio::test]
    async fn an_empty_body_reads_as_empty() {
        use futures::StreamExt;
        let empty = futures::stream::empty::<object_store::Result<Bytes>>().boxed();
        let body = object_store::collect_bytes(idle_bounded(empty, GET_BODY_IDLE), Some(0))
            .await
            .unwrap();
        assert!(body.is_empty());
    }
}

/// `[tls] ca_cert` reaches the S3 and GCS clients (#1186), over a TLS store whose certificate a
/// private CA signed.
#[cfg(test)]
mod ca_cert_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // Test-only material (tests/fixtures/storage-ca): a private CA, the certificate it signed for
    // 127.0.0.1 and localhost with its key, and a CA unrelated to both.
    const STORE_CA: &str = include_str!("../../tests/fixtures/storage-ca/ca.pem");
    const OTHER_CA: &str = include_str!("../../tests/fixtures/storage-ca/other-ca.pem");
    const STORE_CERT: &str = include_str!("../../tests/fixtures/storage-ca/store.pem");
    const STORE_KEY: &str = include_str!("../../tests/fixtures/storage-ca/store-key.pem");

    /// What the store saw: HTTP requests read after a handshake, and handshakes refused.
    #[derive(Default)]
    struct Seen {
        requests: AtomicUsize,
        refused: AtomicUsize,
    }

    /// A store over TLS with [`STORE_CERT`] that answers every request 404 (`NoSuchKey`), as S3
    /// and GCS answer a key they do not hold. Returns its `https://` address.
    fn private_ca_store() -> (String, Arc<Seen>) {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(STORE_CERT.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(STORE_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!(
            "https://127.0.0.1:{}",
            listener.local_addr().unwrap().port()
        );
        let seen = Arc::new(Seen::default());
        let counts = seen.clone();
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                let (config, counts) = (config.clone(), counts.clone());
                std::thread::spawn(move || {
                    let connection = rustls::ServerConnection::new(config).unwrap();
                    let mut tls = rustls::StreamOwned::new(connection, tcp);
                    loop {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            match tls.read(&mut byte) {
                                Ok(1) => head.push(byte[0]),
                                Ok(_) => return,
                                Err(_) => {
                                    if tls.conn.is_handshaking() {
                                        counts.refused.fetch_add(1, Ordering::SeqCst);
                                    }
                                    return;
                                }
                            }
                        }
                        counts.requests.fetch_add(1, Ordering::SeqCst);
                        let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code><Message>none</Message></Error>";
                        let answer = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if tls
                            .write_all(answer.as_bytes())
                            .and_then(|()| tls.flush())
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (address, seen)
    }

    fn bundle(pems: &[&str]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        for pem in pems {
            writeln!(file, "{pem}").unwrap();
        }
        file
    }

    fn roots_of(pems: &[&str]) -> Vec<object_store::Certificate> {
        let file = bundle(pems);
        root_certificates(Some(file.path().to_str().unwrap())).unwrap()
    }

    /// A GCS key file for a store that takes no token (`disable_oauth`): the client asks for
    /// one on every request, and the fields must be there though nothing reads them.
    fn no_oauth_key() -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        write!(
            file,
            r#"{{"disable_oauth": true, "private_key": "unused", "private_key_id": "unused", "client_email": "nora@test"}}"#
        )
        .unwrap();
        file
    }

    /// What a store said to a key it does not hold.
    #[derive(Debug, PartialEq)]
    enum Answer {
        /// The store's own answer: not found.
        NotFound,
        /// Anything else, including no answer within a few seconds: a client that does not
        /// trust the store retries the handshake for minutes.
        Otherwise(String),
    }

    async fn ask(storage: &ObjectStorage) -> Answer {
        // CANCEL-SAFETY: a read of a key; dropped at the deadline, it leaves nothing behind.
        match tokio::time::timeout(std::time::Duration::from_secs(5), storage.get("absent")).await {
            Ok(Err(StorageError::NotFound)) => Answer::NotFound,
            Ok(other) => Answer::Otherwise(format!("{:?}", other.map(|_| ()))),
            Err(_) => Answer::Otherwise("no answer".into()),
        }
    }

    #[tokio::test]
    async fn an_s3_store_signed_by_a_private_ca_is_trusted_through_ca_cert() {
        let (address, seen) = private_ca_store();
        // The store's CA second in the bundle: every certificate of it is trusted, not the first.
        let roots = roots_of(&[OTHER_CA, STORE_CA]);
        assert_eq!(roots.len(), 2);
        let storage = ObjectStorage::new(&address, "b", "r", None, None, false, &roots);
        assert_eq!(ask(&storage).await, Answer::NotFound);
        assert!(seen.requests.load(Ordering::SeqCst) >= 1);
        assert_eq!(seen.refused.load(Ordering::SeqCst), 0);
    }

    /// The control: the same store without the CA is not trusted, and the store sees the
    /// handshake refused, not a request.
    #[tokio::test]
    async fn an_s3_store_signed_by_a_private_ca_is_refused_without_it() {
        let (address, seen) = private_ca_store();
        for roots in [Vec::new(), roots_of(&[OTHER_CA])] {
            let storage = ObjectStorage::new(&address, "b", "r", None, None, false, &roots);
            assert_ne!(ask(&storage).await, Answer::NotFound);
        }
        assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
        assert!(seen.refused.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn a_gcs_store_signed_by_a_private_ca_is_trusted_through_ca_cert() {
        // The GCS client reads the environment while it is built.
        let _lock = crate::test_env::env_lock();
        let (address, seen) = private_ca_store();
        let key = no_oauth_key();
        let key = key.path().to_str().unwrap();
        let refused = ObjectStorage::new_gcs("b", Some(key), Some(&address), &[]);
        let trusted =
            ObjectStorage::new_gcs("b", Some(key), Some(&address), &roots_of(&[STORE_CA]));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert_ne!(ask(&refused).await, Answer::NotFound);
            assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
            assert_eq!(ask(&trusted).await, Answer::NotFound);
            assert!(seen.requests.load(Ordering::SeqCst) >= 1);
        });
    }

    #[test]
    fn a_bundle_that_cannot_be_trusted_is_refused_with_its_path() {
        assert!(root_certificates(None).unwrap().is_empty());
        let missing = root_certificates(Some("/nonexistent/ca.pem")).unwrap_err();
        assert!(
            matches!(missing, CaBundleError::Unreadable { .. }),
            "{missing}"
        );
        assert!(
            missing.to_string().contains("/nonexistent/ca.pem"),
            "{missing}"
        );

        let text = bundle(&["not a certificate"]);
        let empty = root_certificates(Some(text.path().to_str().unwrap())).unwrap_err();
        assert!(matches!(empty, CaBundleError::Empty { .. }), "{empty}");

        let broken = bundle(&[
            STORE_CA,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        ]);
        let invalid = root_certificates(Some(broken.path().to_str().unwrap())).unwrap_err();
        assert!(matches!(invalid, CaBundleError::Anchor { .. }), "{invalid}");

        // A key is not a certificate: a bundle of the key alone holds none.
        let key = bundle(&[STORE_KEY]);
        let keyonly = root_certificates(Some(key.path().to_str().unwrap())).unwrap_err();
        assert!(matches!(keyonly, CaBundleError::Empty { .. }), "{keyonly}");
    }

    /// The roots are added to the system trust store, not put in its place.
    #[test]
    fn the_system_trust_store_stays() {
        let options = trusting(streaming_client_options(), &roots_of(&[STORE_CA]));
        assert_eq!(
            options
                .get_config_value(&object_store::ClientConfigKey::NoSystemCertificates)
                .as_deref(),
            Some("false")
        );
    }

    /// Without a base URL the GCS client options come from the environment; adding the roots
    /// replaces them, so they are rebuilt as `GoogleCloudStorageBuilder` reads them.
    #[test]
    fn gcs_options_rebuilt_from_the_environment_hold_what_the_builder_reads() {
        use object_store::gcp::{GoogleCloudStorageBuilder, GoogleConfigKey};
        use object_store::ClientConfigKey as K;
        let keys = [
            K::AllowHttp,
            K::AllowInvalidCertificates,
            K::ConnectTimeout,
            K::ProxyUrl,
            K::ProxyExcludes,
            K::Timeout,
            K::UserAgent,
            K::PoolIdleTimeout,
        ];
        let os = |k: &str, v: &str| (std::ffi::OsString::from(k), std::ffi::OsString::from(v));
        for env in [
            vec![
                os("GOOGLE_PROXY_URL", "http://proxy.example:3128"),
                os("GOOGLE_PROXY_EXCLUDES", "metadata.google.internal"),
                os("GOOGLE_CONNECT_TIMEOUT", "2s"),
                os("GOOGLE_TIMEOUT", "7s"),
                os("GOOGLE_BUCKET", "elsewhere"),
                os("AWS_TIMEOUT", "1s"),
                os("PATH", "/bin"),
            ],
            vec![os("GOOGLE_USER_AGENT", "nora-test")],
        ] {
            let ours = gcs_env_client_options(env.clone());
            // What `new_gcs` holds without roots: `from_env` over this environment, plus the
            // streaming timeout when the environment sets none.
            let mut builder = GoogleCloudStorageBuilder::default();
            for (key, value) in &env {
                let key = key.to_str().unwrap();
                if key.starts_with("GOOGLE_") {
                    if let Ok(config_key) = key.to_ascii_lowercase().parse::<GoogleConfigKey>() {
                        builder = builder.with_config(config_key, value.to_str().unwrap());
                    }
                }
            }
            if !env.iter().any(|(k, _)| k == "GOOGLE_TIMEOUT") {
                builder = builder.with_config(
                    GoogleConfigKey::Client(K::Timeout),
                    format!("{}s", STREAM_ATTEMPT_TIMEOUT.as_secs()),
                );
            }
            for key in &keys {
                assert_eq!(
                    ours.get_config_value(key).map(|v| v.replace(' ', "")),
                    builder
                        .get_config_value(&GoogleConfigKey::Client(*key))
                        .map(|v| v.replace(' ', "")),
                    "{key:?} for {env:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// For any key containing @, _, or other ASCII chars, roundtrip must hold (#534).
        #[test]
        fn object_key_roundtrip(key in "[a-z0-9@_./-]{1,100}") {
            prop_assert_eq!(decode_object_key(&encode_object_key(&key)), key);
        }
    }
}
