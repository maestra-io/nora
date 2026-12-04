// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

//! The writes of one cached npm document — its body, its provenance record and its validator
//! sidecar — and the 304 that confirms it (#1295).
//!
//! Two requests for one package write at the same time: a 304 for the copy it read confirms that
//! copy by writing its validators again, and a 200 writes a newer body with its own validators.
//! Whatever the order, the stored body and its validators describe one upstream document, on the
//! local store and on an object store. The writes of one document wait for each other; the writes
//! of two packages do not.
//!
//! Maestra fork: upstream's `meta_writes_tests` (1.4.8, #1319) on the fork's write paths. The fork
//! stores a document in its stored form (tarball links on `PUBLIC_BASE`), confirms a 304 with
//! `validated_at` (C56, no `checked`), takes the lock from the package name the request names
//! ([`package_lock_key`]), and answers a first fetch and a 200 revalidation after their writes
//! (R2-11, R2-16): where upstream's test lets the request answer while its write waits, the fork's
//! request waits with it.

use super::{
    dates_key, npm_release_times, origin_key, origin_of, provenance_record, put_with_origin,
    refetch_metadata, rewrite_upstream_tarball_links, PUBLIC_BASE,
};
use crate::registry::{read_validators, validators_key, write_validators, Validators};
use crate::storage::{FileMeta, Result as StoreResult, Storage, StorageBackend};
use crate::test_helpers::{create_test_context_with_storage_and_config, send, TestContext};
use axum::body::Bytes;
use axum::http::{Method, StatusCode};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "npm/racepkg/upstream/packument.json";
const OTHER: &str = "npm/otherpkg/upstream/packument.json";
/// How long a paused read waits for the write it lets through: far longer than a write to a
/// local directory or to the in-process object store takes.
const WAIT: Duration = Duration::from_secs(1);

/// A store of the test's own, on a directory or in process (the S3 code path).
enum Store {
    Local(tempfile::TempDir),
    Object,
}

impl Store {
    fn both() -> [Store; 2] {
        [Store::Local(tempfile::tempdir().unwrap()), Store::Object]
    }

    fn backend(&self) -> Arc<dyn StorageBackend> {
        match self {
            Store::Local(dir) => Arc::new(crate::storage::LocalStorage::new(
                dir.path().to_str().unwrap(),
            )),
            Store::Object => Arc::new(crate::storage::ObjectStorage::in_memory()),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Store::Local(_) => "local",
            Store::Object => "object",
        }
    }
}

/// What the store does at the next read of [`KEY`]'s validator sidecar or provenance record.
enum Armed {
    /// From now on, until the sidecar is written: the `k`-th such read is answered, then held
    /// until the sidecar is written by another task, or [`WAIT`]; and the next write of [`KEY`]'s
    /// body waits for that read, or [`WAIT`]. Another writer lands right after the `k`-th read of a
    /// 304's check: run for every `k`, it lands after each read the check makes, whichever order
    /// it reads in, and so after the last one, before the write the check decided on.
    Pause(usize),
    /// Store these bytes and their record (the validators untouched) before the read: a writer
    /// that replaces the body and leaves the validators, as a first fetch does.
    Replace(Vec<u8>, String),
}

/// A backend over a real one that interleaves one other writer with the reads of a check.
struct Interleaving {
    inner: Arc<dyn StorageBackend>,
    armed: Mutex<Option<Armed>>,
    /// [`Armed::Pause`] is in force, the read it holds, and the reads it has seen.
    pausing: std::sync::atomic::AtomicBool,
    pause_at: std::sync::atomic::AtomicUsize,
    paused_reads: std::sync::atomic::AtomicUsize,
    sidecar_written: tokio::sync::Notify,
    read_seen: tokio::sync::Notify,
}

impl Interleaving {
    fn new(inner: Arc<dyn StorageBackend>) -> Self {
        Self {
            inner,
            armed: Mutex::new(None),
            pausing: std::sync::atomic::AtomicBool::new(false),
            pause_at: std::sync::atomic::AtomicUsize::new(0),
            paused_reads: std::sync::atomic::AtomicUsize::new(0),
            sidecar_written: tokio::sync::Notify::new(),
            read_seen: tokio::sync::Notify::new(),
        }
    }

    fn arm(&self, armed: Armed) {
        if let Armed::Pause(k) = armed {
            self.paused_reads.store(0, SeqCst);
            self.pause_at.store(k, SeqCst);
            self.pausing.store(true, SeqCst);
        } else {
            *self.armed.lock().unwrap() = Some(armed);
        }
    }

    /// Wait until the held read has run, or [`WAIT`].
    async fn held_read(&self) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let seen = self.read_seen.notified();
            if self.paused_reads.load(SeqCst) >= self.pause_at.load(SeqCst) {
                return;
            }
            // CANCEL-SAFETY: only waits; dropped, it leaves nothing half-done.
            if tokio::time::timeout_at(deadline, seen).await.is_err() {
                return;
            }
        }
    }

    fn sha(data: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(data))
    }
}

#[async_trait::async_trait]
impl StorageBackend for Interleaving {
    async fn put(&self, key: &str, data: &[u8], sha256: &str) -> StoreResult<()> {
        if key == KEY && self.pausing.load(SeqCst) {
            self.held_read().await;
        }
        let put = self.inner.put(key, data, sha256).await;
        if key == validators_key(KEY) && self.pausing.swap(false, SeqCst) {
            self.sidecar_written.notify_waiters();
        }
        put
    }

    async fn get(&self, key: &str) -> StoreResult<(Bytes, Option<String>)> {
        let watched = key == validators_key(KEY) || key == origin_key(KEY);
        let armed = if watched {
            self.armed.lock().unwrap().take()
        } else {
            None
        };
        if watched && self.pausing.load(SeqCst) {
            let written = self.sidecar_written.notified();
            let got = self.inner.get(key).await;
            let n = self.paused_reads.fetch_add(1, SeqCst) + 1;
            self.read_seen.notify_waiters();
            if n == self.pause_at.load(SeqCst) {
                // CANCEL-SAFETY: the wait only delays the answer of a read that already ran;
                // dropped, it leaves nothing half-done.
                let _ = tokio::time::timeout(WAIT, written).await;
            }
            return got;
        }
        match armed {
            None | Some(Armed::Pause(_)) => self.inner.get(key).await,
            Some(Armed::Replace(body, record)) => {
                self.inner.put(KEY, &body, &Self::sha(&body)).await.unwrap();
                let record = record.into_bytes();
                self.inner
                    .put(&origin_key(KEY), &record, &Self::sha(&record))
                    .await
                    .unwrap();
                self.inner.get(key).await
            }
        }
    }

    async fn pin(&self, key: &str) -> Option<String> {
        self.inner.pin(key).await
    }

    async fn delete(&self, key: &str) -> StoreResult<()> {
        self.inner.delete(key).await
    }

    async fn list(&self, prefix: &str) -> StoreResult<Vec<String>> {
        self.inner.list(prefix).await
    }

    async fn stat(&self, key: &str) -> Option<FileMeta> {
        self.inner.stat(key).await
    }

    async fn health_check(&self) -> bool {
        self.inner.health_check().await
    }

    async fn total_size(&self) -> u64 {
        self.inner.total_size().await
    }

    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    async fn put_from_path(&self, key: &str, src: &Path, sha256: Option<&str>) -> StoreResult<()> {
        self.inner.put_from_path(key, src, sha256).await
    }

    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> StoreResult<()> {
        self.inner.copy(src, dst, sha256).await
    }

    async fn get_reader(
        &self,
        key: &str,
    ) -> StoreResult<(
        u64,
        Option<String>,
        Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    )> {
        self.inner.get_reader(key).await
    }
}

/// The upstream's packument of `name` carrying `marker`, so a test can tell the documents apart.
fn document(upstream: &MockServer, name: &str, marker: &str) -> Vec<u8> {
    let uri = upstream.uri();
    format!(
        concat!(
            "{{\"name\":\"{n}\",\"marker\":\"{m}\",\"dist-tags\":{{\"latest\":\"1.0.0\"}},",
            "\"versions\":{{\"1.0.0\":{{\"name\":\"{n}\",\"version\":\"1.0.0\",",
            "\"dist\":{{\"tarball\":\"{u}/{n}/-/{n}-1.0.0.tgz\"}}}}}}}}"
        ),
        n = name,
        m = marker,
        u = uri
    )
    .into_bytes()
}

/// [`document`] as the fork stores it: tarball links on `PUBLIC_BASE`.
fn stored_doc(upstream: &MockServer, name: &str, marker: &str) -> Vec<u8> {
    rewrite_upstream_tarball_links(
        &document(upstream, name, marker),
        &upstream.uri(),
        &format!("{PUBLIC_BASE}/npm"),
    )
}

fn etag(tag: &str) -> Validators {
    Validators {
        etag: Some(format!("\"{tag}\"")),
        last_modified: None,
    }
}

/// A context over `backend` whose npm proxy is `upstream`, with revalidation on.
fn context(upstream: &MockServer, backend: Arc<dyn StorageBackend>) -> TestContext {
    let uri = upstream.uri();
    create_test_context_with_storage_and_config(Storage::from_backend(backend), move |cfg| {
        cfg.npm.proxy = Some(uri);
        cfg.npm.revalidate = true;
    })
}

/// Cache `body` at `key` as a 200 with `validators` did.
async fn seed(ctx: &TestContext, upstream: &MockServer, key: &str, body: &[u8], v: &Validators) {
    let storage = &ctx.state.storage;
    put_with_origin(storage, key, body.to_vec(), &origin_of(&upstream.uri()))
        .await
        .unwrap();
    write_validators(storage, key, v).await;
}

/// Revalidate `key` of package `name`, holding `body` read with `held`.
async fn revalidate(
    ctx: &TestContext,
    name: &str,
    key: &str,
    body: &[u8],
    held: &Validators,
) -> Vec<u8> {
    let body = Bytes::from(body.to_vec());
    refetch_metadata(
        &ctx.state,
        name,
        name,
        key,
        (key, Some(body.clone())),
        false,
        true,
        Some((body, held.clone())),
    )
    .await
    .unwrap()
    .to_vec()
}

/// The lock retention, publish and the rebuild hold for `racepkg`: every writer of its cached
/// documents holds it too (#1295).
fn package_lock(ctx: &TestContext) -> Arc<tokio::sync::Mutex<()>> {
    ctx.state
        .publish_lock(&super::published_packument_key("racepkg"))
}

/// Wait until the upstream has been asked `n` times, or [`WAIT`].
async fn asked(upstream: &MockServer, n: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while upstream.received_requests().await.map_or(0, |r| r.len()) < n
        && tokio::time::Instant::now() < deadline
    {
        // A short sleep, not a yield: a spin would take a worker thread from the tests that
        // measure liveness in the same process.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The marker of the document stored at `key`, and the ETag its sidecar holds.
async fn stored(storage: &Storage, key: &str) -> (String, Option<String>) {
    let body = storage.get(key).await.unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let marker = doc["marker"].as_str().unwrap().to_string();
    let validators = read_validators(storage, key).await.unwrap_or_default();
    (marker, validators.etag)
}

/// A 304 that read the validators of the copy it confirms, and a 200 for a newer document that
/// lands its body, record and validators after a read of the 304's check, before the 304 writes:
/// the 304's write must not put the older copy's validators next to the newer body. Both requests
/// held the same copy. The 200 lands after the first read of the check, then after the second.
#[tokio::test]
async fn a_304_and_a_concurrent_200_leave_the_validators_of_the_stored_body() {
    for (k, store) in [1, 2]
        .into_iter()
        .flat_map(|k| Store::both().map(|s| (k, s)))
    {
        let upstream = MockServer::start().await;
        // The first request is answered 304 for the copy it holds; the document then changes.
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .and(header("if-none-match", "\"v1\""))
            .respond_with(ResponseTemplate::new(304))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"v2\"")
                    .set_body_bytes(document(&upstream, "racepkg", "V2")),
            )
            .mount(&upstream)
            .await;
        let backend = Arc::new(Interleaving::new(store.backend()));
        let ctx = context(&upstream, backend.clone());
        let v1 = stored_doc(&upstream, "racepkg", "V1");
        seed(&ctx, &upstream, KEY, &v1, &etag("v1")).await;

        let first = revalidate(&ctx, "racepkg", KEY, &v1, &etag("v1")).await;
        assert_eq!(
            first,
            v1,
            "{}: the 304 serves the copy it held",
            store.name()
        );
        // The 304's write has not run yet: its check is held until the 200's write lands.
        backend.arm(Armed::Pause(k));
        let second = revalidate(&ctx, "racepkg", KEY, &v1, &etag("v1")).await;
        assert!(
            String::from_utf8_lossy(&second).contains("V2"),
            "{}: the 200 serves the newer document",
            store.name()
        );
        ctx.state.cache_writes.settled().await;

        let (marker, tag) = stored(&ctx.state.storage, KEY).await;
        assert_eq!(
            (marker.as_str(), tag.as_deref()),
            ("V2", Some("\"v2\"")),
            "{} (after read {k}): the stored body and its validators describe two documents",
            store.name()
        );
        let record = ctx.state.storage.get(&origin_key(KEY)).await.unwrap();
        let body = ctx.state.storage.get(KEY).await.unwrap();
        assert_eq!(
            record.as_ref(),
            provenance_record(&origin_of(&upstream.uri()), &body).as_bytes(),
            "{}: the record does not name the stored bytes",
            store.name()
        );
    }
}

/// A 304 whose copy was replaced, after it read it, by a writer that leaves the validators as they
/// were (a first fetch, a prefetch for a tarball): the 304 sees another stored body than the one it
/// confirms, and writes nothing.
#[tokio::test]
async fn a_304_that_sees_another_stored_body_writes_nothing() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .and(header("if-none-match", "\"v1\""))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;
        let backend = Arc::new(Interleaving::new(store.backend()));
        let ctx = context(&upstream, backend.clone());
        let v1 = stored_doc(&upstream, "racepkg", "V1");
        seed(&ctx, &upstream, KEY, &v1, &etag("v1")).await;

        let served = revalidate(&ctx, "racepkg", KEY, &v1, &etag("v1")).await;
        assert_eq!(
            served,
            v1,
            "{}: the 304 serves the copy it held",
            store.name()
        );
        let v3 = stored_doc(&upstream, "racepkg", "V3");
        let record = provenance_record(&origin_of(&upstream.uri()), &v3);
        backend.arm(Armed::Replace(v3.clone(), record.clone()));
        ctx.state.cache_writes.settled().await;

        // Maestra: a confirmation writes `validated_at` (C56) next to the validators.
        let sidecar = ctx.state.storage.get(&validators_key(KEY)).await.unwrap();
        let sidecar: serde_json::Value = serde_json::from_slice(&sidecar).unwrap();
        assert!(
            sidecar.get("validated_at").is_none() && sidecar["etag"] == "\"v1\"",
            "{}: the 304 confirmed a body it did not see",
            store.name()
        );
        assert_eq!(
            ctx.state.storage.get(KEY).await.unwrap().as_ref(),
            v3.as_slice(),
            "{}: the body of the other writer was replaced",
            store.name()
        );
        assert_eq!(
            ctx.state
                .storage
                .get(&origin_key(KEY))
                .await
                .unwrap()
                .as_ref(),
            record.as_bytes(),
            "{}: the record of the other writer was replaced",
            store.name()
        );
    }
}

/// A 200's writes wait for the writes of the same document, and only for those: a write of
/// another package goes on while this one's is held (no lock over the whole cache).
#[tokio::test]
async fn the_writes_of_one_document_wait_for_each_other_and_not_for_another_package() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        for name in ["racepkg", "otherpkg"] {
            Mock::given(method("GET"))
                .and(path(format!("/{name}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("etag", "\"v2\"")
                        .set_body_bytes(document(&upstream, name, "V2")),
                )
                .mount(&upstream)
                .await;
        }
        let ctx = context(&upstream, store.backend());
        for (name, key) in [("racepkg", KEY), ("otherpkg", OTHER)] {
            let v1 = stored_doc(&upstream, name, "V1");
            seed(&ctx, &upstream, key, &v1, &etag("v1")).await;
        }

        // The writes of `racepkg` are held: those of `otherpkg` land.
        let held = package_lock(&ctx);
        let guard = held.lock().await;
        let v1 = stored_doc(&upstream, "otherpkg", "V1");
        revalidate(&ctx, "otherpkg", OTHER, &v1, &etag("v1")).await;
        // The only write in flight is `otherpkg`'s: it ends while `racepkg`'s lock is held.
        // CANCEL-SAFETY: `settled` only observes the writes; dropped at the deadline, they run on.
        let other_landed = tokio::time::timeout(WAIT * 10, ctx.state.cache_writes.settled()).await;
        assert!(
            other_landed.is_ok(),
            "{}: the write of another package waited",
            store.name()
        );
        assert_eq!(
            stored(&ctx.state.storage, OTHER).await,
            ("V2".to_string(), Some("\"v2\"".to_string())),
            "{}: the write of another package did not land",
            store.name()
        );

        // And those of `racepkg` wait until the lock is let go.
        // Maestra (R2-16): the fork's 200 writes in the request, which waits with its write.
        let v1 = stored_doc(&upstream, "racepkg", "V1");
        let v1_tag = etag("v1");
        let held_200 = revalidate(&ctx, "racepkg", KEY, &v1, &v1_tag);
        tokio::pin!(held_200);
        // CANCEL-SAFETY: polled again below; nothing is written while it waits on the lock.
        let answered = tokio::time::timeout(WAIT, &mut held_200).await;
        assert!(
            answered.is_err(),
            "{}: the 200 wrote while the document's writes were held",
            store.name()
        );
        assert_eq!(
            stored(&ctx.state.storage, KEY).await,
            ("V1".to_string(), Some("\"v1\"".to_string())),
            "{}: a write of the held document landed",
            store.name()
        );
        drop(guard);
        held_200.await;
        ctx.state.cache_writes.settled().await;
        assert_eq!(
            stored(&ctx.state.storage, KEY).await,
            ("V2".to_string(), Some("\"v2\"".to_string())),
            "{}: the held write did not land after the lock was let go",
            store.name()
        );
    }
}

/// The writers that bring a body and no validators — a first fetch, and the prefetch of a
/// tarball request — wait for the document's other writes too: none of them lands a body between
/// another writer's body and its validators.
#[tokio::test]
async fn the_writers_without_validators_wait_for_the_document_too() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(document(&upstream, "racepkg", "V2")),
            )
            .mount(&upstream)
            .await;
        let ctx = context(&upstream, store.backend());
        let held = package_lock(&ctx);

        // A first fetch waits for its write. Maestra (R2-11): the fork answers it after the write,
        // so the answer waits with it.
        let guard = held.lock().await;
        let first = send(&ctx.app, Method::GET, "/npm/racepkg", "");
        tokio::pin!(first);
        // CANCEL-SAFETY: polled again below; nothing is written while it waits on the lock.
        let answered = tokio::time::timeout(WAIT, &mut first).await;
        assert!(
            answered.is_err(),
            "{}: the first fetch wrote while the document's writes were held",
            store.name()
        );
        assert!(
            ctx.state.storage.stat(KEY).await.is_none(),
            "{}: the first fetch's body landed under the held lock",
            store.name()
        );
        drop(guard);
        assert_eq!(
            first.await.status(),
            StatusCode::OK,
            "{}: first fetch",
            store.name()
        );
        ctx.state.cache_writes.settled().await;
        assert!(
            ctx.state.storage.stat(KEY).await.is_some(),
            "{}",
            store.name()
        );

        // The prefetch of a tarball request writes in the request: it waits there.
        ctx.state.storage.delete(KEY).await.unwrap();
        // Maestra: the prefetch reads the dates companion first; without it, it fetches.
        ctx.state
            .storage
            .delete(&dates_key("racepkg"))
            .await
            .unwrap();
        let guard = held.lock().await;
        // CANCEL-SAFETY: dropped at the deadline before its write (it waits on the lock), the
        // prefetch leaves nothing half-written.
        let prefetch =
            tokio::time::timeout(WAIT, npm_release_times(&ctx.state, "racepkg", "1.0.0")).await;
        assert!(
            prefetch.is_err() && ctx.state.storage.stat(KEY).await.is_none(),
            "{}: the prefetch wrote while the document's writes were held",
            store.name()
        );
        drop(guard);
        npm_release_times(&ctx.state, "racepkg", "1.0.0").await;
        assert!(
            ctx.state.storage.stat(KEY).await.is_some(),
            "{}",
            store.name()
        );
    }
}

/// A 304 whose copy's record names other bytes empties the sidecar, so that the next request is
/// unconditional (#1064). A 200 that lands its body and validators right after that check's read
/// keeps them: the sidecar is emptied before the 200's write, never over it.
#[tokio::test]
async fn a_304_that_empties_the_sidecar_does_not_empty_a_concurrent_200s() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .and(header("if-none-match", "\"v1\""))
            .respond_with(ResponseTemplate::new(304))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("etag", "\"v2\"")
                    .set_body_bytes(document(&upstream, "racepkg", "V2")),
            )
            .mount(&upstream)
            .await;
        let backend = Arc::new(Interleaving::new(store.backend()));
        let ctx = context(&upstream, backend.clone());
        let v1 = stored_doc(&upstream, "racepkg", "V1");
        seed(&ctx, &upstream, KEY, &v1, &etag("v1")).await;
        // A record of other bytes: a provenance write that was lost.
        let other = provenance_record(&origin_of(&upstream.uri()), b"other bytes");
        ctx.state
            .storage
            .put(&origin_key(KEY), other.as_bytes())
            .await
            .unwrap();

        // This 304 reads the sidecar and the record before it decides, then reads the body again
        // and its emptying write may run meanwhile: the read held is the third, that write's check.
        backend.arm(Armed::Pause(3));
        revalidate(&ctx, "racepkg", KEY, &v1, &etag("v1")).await;
        revalidate(&ctx, "racepkg", KEY, &v1, &etag("v1")).await;
        ctx.state.cache_writes.settled().await;

        assert!(
            backend.paused_reads.load(SeqCst) >= 3,
            "{}: the check of the emptying write was not the read held",
            store.name()
        );
        assert_eq!(
            stored(&ctx.state.storage, KEY).await,
            ("V2".to_string(), Some("\"v2\"".to_string())),
            "{}: the 200's validators were emptied by a 304 about another copy",
            store.name()
        );
    }
}

/// A writer that brings a body and no validators — a first fetch, the prefetch of a tarball
/// request — and lands after another writer stored its body and validators leaves no
/// validators: those it found are the other body's, and a 304 for them would confirm its own.
#[tokio::test]
async fn a_body_without_validators_drops_the_validators_another_body_left() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(document(&upstream, "racepkg", "V3")),
            )
            .mount(&upstream)
            .await;
        let ctx = context(&upstream, store.backend());
        let held = package_lock(&ctx);
        let v2 = stored_doc(&upstream, "racepkg", "V2");

        // First fetch: its write waits; a full 200 lands meanwhile. Maestra (R2-11): the fork
        // answers the first fetch after its write, so the 200 lands while the request waits.
        let guard = held.lock().await;
        let interleave = async {
            asked(&upstream, 1).await;
            seed(&ctx, &upstream, KEY, &v2, &etag("v2")).await;
            drop(guard);
        };
        let (resp, ()) = tokio::join!(send(&ctx.app, Method::GET, "/npm/racepkg", ""), interleave);
        assert_eq!(resp.status(), StatusCode::OK, "{}", store.name());
        ctx.state.cache_writes.settled().await;
        assert_eq!(
            stored(&ctx.state.storage, KEY).await,
            ("V3".to_string(), None),
            "{}: the first fetch kept another body's validators",
            store.name()
        );

        // Prefetch: the same, the full 200 landing after the prefetch asked the upstream.
        ctx.state.storage.delete(KEY).await.unwrap();
        let _ = ctx.state.storage.delete(&validators_key(KEY)).await;
        let _ = ctx.state.storage.delete(&dates_key("racepkg")).await;
        let before = upstream.received_requests().await.map_or(0, |r| r.len());
        let guard = held.lock().await;
        let interleave = async {
            asked(&upstream, before + 1).await;
            seed(&ctx, &upstream, KEY, &v2, &etag("v2")).await;
            drop(guard);
        };
        tokio::join!(
            npm_release_times(&ctx.state, "racepkg", "1.0.0"),
            interleave
        );
        ctx.state.cache_writes.settled().await;
        assert_eq!(
            stored(&ctx.state.storage, KEY).await,
            ("V3".to_string(), None),
            "{}: the prefetch kept another body's validators",
            store.name()
        );
    }
}

/// A 304 whose body is gone clears the sidecar (#867) under the document's lock, and only while
/// the body is still gone: a 200 that stored a body and validators meanwhile keeps them.
#[tokio::test]
async fn a_304_for_a_body_gone_clears_the_sidecar_only_while_it_is_gone() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .and(header("if-none-match", "\"v1\""))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;
        let ctx = context(&upstream, store.backend());
        let v1 = stored_doc(&upstream, "racepkg", "V1");
        let v2 = stored_doc(&upstream, "racepkg", "V2");
        write_validators(&ctx.state.storage, KEY, &etag("v1")).await;
        let held = package_lock(&ctx);
        let guard = held.lock().await;
        let body = Bytes::from(v1.clone());
        let revalidation = refetch_metadata(
            &ctx.state,
            "racepkg",
            "racepkg",
            KEY,
            (KEY, Some(body.clone())),
            false,
            true,
            Some((body, etag("v1"))),
        );
        let interleave = async {
            asked(&upstream, 1).await;
            tokio::time::sleep(WAIT / 2).await;
            let kept = ctx.state.storage.get(&validators_key(KEY)).await.is_ok();
            seed(&ctx, &upstream, KEY, &v2, &etag("v2")).await;
            drop(guard);
            kept
        };
        let (_, kept) = tokio::join!(revalidation, interleave);
        ctx.state.cache_writes.settled().await;
        assert!(
            kept,
            "{}: the sidecar was cleared while the document's writes were held",
            store.name()
        );
        assert_eq!(
            stored(&ctx.state.storage, KEY).await,
            ("V2".to_string(), Some("\"v2\"".to_string())),
            "{}: the 304 for a gone body cleared a later 200's validators",
            store.name()
        );
    }
}

/// A prefetch whose request is dropped while its write waits still writes the whole document,
/// body and record: the write is not the request's to cancel.
#[tokio::test]
async fn a_dropped_prefetch_still_writes_the_whole_document() {
    for store in Store::both() {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/racepkg"))
            .respond_with(
                ResponseTemplate::new(200).set_body_bytes(document(&upstream, "racepkg", "V3")),
            )
            .mount(&upstream)
            .await;
        let ctx = context(&upstream, store.backend());
        let held = package_lock(&ctx);
        let guard = held.lock().await;
        // CANCEL-SAFETY: the point of the test: the prefetch is dropped at the deadline.
        let dropped =
            tokio::time::timeout(WAIT, npm_release_times(&ctx.state, "racepkg", "1.0.0")).await;
        assert!(
            dropped.is_err(),
            "{}: the prefetch did not wait",
            store.name()
        );
        drop(guard);
        ctx.state.cache_writes.settled().await;
        let body = ctx.state.storage.get(KEY).await;
        assert!(
            body.is_ok(),
            "{}: the dropped prefetch wrote nothing",
            store.name()
        );
        let record = ctx.state.storage.get(&origin_key(KEY)).await.unwrap();
        assert_eq!(
            record.as_ref(),
            provenance_record(&origin_of(&upstream.uri()), &body.unwrap()).as_bytes(),
            "{}: the body and its record are not one write",
            store.name()
        );
    }
}
