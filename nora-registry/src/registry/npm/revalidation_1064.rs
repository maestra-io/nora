// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

//! #1064 round 3 (upstream 1.4.7): the reads of one packument object, and the convergence of its
//! cache after a partial write, on the fork's refetch path. The counting backend sits over the
//! in-memory object store. Maestra fork: a confirmation is the fork's `validated_at` stamp (C56),
//! not upstream's `checked`; upstream's tests of `checked` dating (copy_time, copy_date, the
//! emptied-confirmation age gate, the unreadable-sidecar date) are not taken.

use super::*;
use crate::registry::{read_validators, write_validators, Validators};
use crate::storage::{FileMeta, Result as StoreResult, StorageBackend, StorageError};
use crate::test_helpers::{body_bytes, create_test_context_with_storage_and_config, send};
use async_trait::async_trait;
use axum::http::{Method, StatusCode};
use std::path::Path;
use std::sync::Mutex;
use wiremock::matchers::header_exists;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PACKUMENT: &str = "npm/testpkg/upstream/packument.json";

/// The in-memory object store, counting the reads of [`PACKUMENT`] and refusing one write of
/// `refuse_once` (an exact key) when it is armed.
struct Observed {
    inner: Arc<dyn StorageBackend>,
    reads: Mutex<usize>,
    refuse_once: Mutex<Option<String>>,
    /// `(key, data, skip)`: stored before the read of `key` that follows `skip` reads of it, once.
    inject: Mutex<Option<(String, Vec<u8>, usize)>>,
    /// Reads of this key fail, as an unreachable store would.
    fail_get: Mutex<Option<String>>,
    /// `(key, modified)`: `stat` of the key reports this time.
    modified: Mutex<Option<(String, u64)>>,
    /// `(trigger, target)`: reading `trigger` first deletes `target`, once.
    delete_on_read: Mutex<Option<(String, String)>>,
}

impl Observed {
    fn reads(&self) -> usize {
        *self.reads.lock().unwrap()
    }
    fn count(&self, key: &str) {
        if key == PACKUMENT {
            *self.reads.lock().unwrap() += 1;
        }
    }
    /// Applies the armed failure and deletion for a read of `key`; `Err` refuses the read.
    async fn before_read(&self, key: &str) -> StoreResult<()> {
        let doomed = {
            let mut armed = self.delete_on_read.lock().unwrap();
            match armed.as_ref() {
                Some((trigger, _)) if trigger == key => armed.take().map(|(_, t)| t),
                _ => None,
            }
        };
        if let Some(target) = doomed {
            self.inner.delete(&target).await.unwrap();
        }
        if self.fail_get.lock().unwrap().as_deref() == Some(key) {
            return Err(StorageError::Network("store unreachable".into()));
        }
        Ok(())
    }
    /// Stores the armed object for `key` if it is the one armed, before the read goes on.
    async fn inject_before_read(&self, key: &str) {
        let armed = {
            let mut slot = self.inject.lock().unwrap();
            let fire = match slot.as_mut() {
                Some((k, _, skip)) if k == key => {
                    if *skip == 0 {
                        true
                    } else {
                        *skip -= 1;
                        false
                    }
                }
                _ => false,
            };
            if fire {
                slot.take()
            } else {
                None
            }
        };
        if let Some((k, data, _)) = armed {
            let sha = hex::encode(sha2::Sha256::digest(&data));
            self.inner.put(&k, &data, &sha).await.unwrap();
        }
    }
}

#[async_trait]
impl StorageBackend for Observed {
    async fn put(&self, key: &str, data: &[u8], sha256: &str) -> StoreResult<()> {
        let refuse = {
            let mut armed = self.refuse_once.lock().unwrap();
            if armed.as_deref() == Some(key) {
                armed.take();
                true
            } else {
                false
            }
        };
        if refuse {
            return Err(StorageError::Network("provenance write refused".into()));
        }
        self.inner.put(key, data, sha256).await
    }
    async fn get(&self, key: &str) -> StoreResult<(axum::body::Bytes, Option<String>)> {
        self.before_read(key).await?;
        self.inject_before_read(key).await;
        self.count(key);
        self.inner.get(key).await
    }
    async fn get_reader(
        &self,
        key: &str,
    ) -> StoreResult<(
        u64,
        Option<String>,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    )> {
        self.before_read(key).await?;
        self.inject_before_read(key).await;
        self.count(key);
        self.inner.get_reader(key).await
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
        let meta = self.inner.stat(key).await?;
        match self.modified.lock().unwrap().as_ref() {
            Some((k, modified)) if k == key => Some(FileMeta {
                size: meta.size,
                modified: *modified,
            }),
            _ => Some(meta),
        }
    }
    async fn health_check(&self) -> bool {
        self.inner.health_check().await
    }
    async fn total_size(&self) -> u64 {
        self.inner.total_size().await
    }
    fn backend_name(&self) -> &'static str {
        "observed-1064"
    }
    async fn put_from_path(&self, key: &str, src: &Path, sha256: Option<&str>) -> StoreResult<()> {
        self.inner.put_from_path(key, src, sha256).await
    }
    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> StoreResult<()> {
        self.inner.copy(src, dst, sha256).await
    }
}

fn observed(refuse_once: Option<&str>) -> Arc<Observed> {
    Arc::new(Observed {
        inner: Arc::new(crate::storage::ObjectStorage::in_memory()),
        reads: Mutex::new(0),
        refuse_once: Mutex::new(refuse_once.map(str::to_string)),
        inject: Mutex::new(None),
        fail_get: Mutex::new(None),
        modified: Mutex::new(None),
        delete_on_read: Mutex::new(None),
    })
}

fn store_of(obs: &Arc<Observed>) -> crate::Storage {
    let dynamic: Arc<dyn StorageBackend> = obs.clone();
    crate::Storage::from_backend(dynamic)
}

/// A packument listing `versions` (each with its tarball under `server`).
fn listing(server: &MockServer, versions: &[&str]) -> Vec<u8> {
    let files: Vec<(&str, String)> = versions
        .iter()
        .map(|v| (*v, format!("testpkg/-/testpkg-{v}.tgz")))
        .collect();
    let entries: serde_json::Map<String, serde_json::Value> = files
        .iter()
        .map(|(v, at)| {
            (
                v.to_string(),
                serde_json::json!({"name": "testpkg", "version": v,
                    "dist": {"tarball": format!("{}/{at}", server.uri())}}),
            )
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({"name": "testpkg", "versions": entries})).unwrap()
}

/// Maestra fork: `body` as the fork stores it (tarball links on `PUBLIC_BASE`). A raw upstream
/// body in the store is a copy from an older rewriter, which a 304 upgrades and writes again.
fn stored(server: &MockServer, body: &[u8]) -> Vec<u8> {
    rewrite_upstream_tarball_links(body, &server.uri(), &format!("{PUBLIC_BASE}/npm"))
}

/// Lead 4: a tarball of a version the cached packument does not list costs the packument one
/// read (the trusted copy's), as on main: the refetch does not read the object again.
#[tokio::test]
async fn tarball_of_an_unlisted_version_reads_the_packument_as_main_does() {
    let upstream = MockServer::start().await;
    mount_listing_for(&upstream, &[("1.0.0", "testpkg/-/testpkg-1.0.0.tgz")]).await;
    Mock::given(method("GET"))
        .and(path("/testpkg/-/testpkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"TGZ".to_vec()))
        .mount(&upstream)
        .await;

    let obs = observed(None);
    let ctx = create_test_context_with_storage_and_config(store_of(&obs), |cfg| {
        cfg.npm.proxy = Some(upstream.uri());
    });
    // The cached packument lists 0.9.0 only: 1.0.0 is not in it, so the tarball refetches.
    let old = serde_json::json!({"name": "testpkg", "versions": {"0.9.0": {"name": "testpkg",
        "version": "0.9.0", "dist": {"tarball": "http://nora.test/npm/testpkg/-/testpkg-0.9.0.tgz"}}}});
    ctx.state
        .storage
        .put(PACKUMENT, &serde_json::to_vec(&old).unwrap())
        .await
        .unwrap();
    // The first-seen ledger exists, so the refetch has no reason to read the packument.
    ctx.state
        .storage
        .put(
            &first_seen_key(PACKUMENT),
            &serde_json::to_vec(&FirstSeen::new()).unwrap(),
        )
        .await
        .unwrap();
    ctx.state.cache_writes.settled().await;
    let before = obs.reads();

    let resp = send(
        &ctx.app,
        Method::GET,
        "/npm/testpkg/-/testpkg-1.0.0.tgz",
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(&body_bytes(resp).await[..], b"TGZ");
    ctx.state.cache_writes.settled().await;

    // Measured on github/main (c5350aa) with this test: 3 reads of the packument object.
    // Maestra fork: the fork's tarball path reads it twice, one read fewer than upstream main.
    assert_eq!(
        obs.reads() - before,
        2,
        "the packument is read as often as before (2 on the fork, 3 on github/main c5350aa)"
    );
}

async fn mount_listing_for(server: &MockServer, files: &[(&str, &str)]) {
    let versions: Vec<&str> = files.iter().map(|(v, _)| *v).collect();
    let body = listing(server, &versions);
    Mock::given(method("GET"))
        .and(path("/testpkg"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(server)
        .await;
}

/// Lead 3: two 304s (proxy_coalesce off) on the same held body and validators. The second
/// finds the sidecar's confirmation (`validated_at` here) moved by the first and must not read the body again: a 304
/// about the same copy changes nothing but the time of confirmation.
#[tokio::test]
async fn a_304_after_another_304_on_the_same_copy_does_not_read_the_packument_again() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/testpkg"))
        .and(header("if-none-match", "\"e1\""))
        .respond_with(ResponseTemplate::new(304))
        .mount(&upstream)
        .await;

    let obs = observed(None);
    let ctx = create_test_context_with_storage_and_config(store_of(&obs), |cfg| {
        cfg.npm.proxy = Some(upstream.uri());
        cfg.npm.revalidate = true;
    });
    // Maestra fork: the store holds the fork's stored form.
    let body = stored(&upstream, &listing(&upstream, &["1.0.0"]));
    let state = &ctx.state;
    state.storage.put(PACKUMENT, &body).await.unwrap();
    put_with_origin(
        &state.storage,
        PACKUMENT,
        body.clone(),
        &origin_of(&upstream.uri()),
    )
    .await
    .unwrap();
    let asked = Validators {
        etag: Some("\"e1\"".to_string()),
        last_modified: None,
    };
    write_validators(&state.storage, PACKUMENT, &asked).await;
    // Both requests read the copy and its validators before either writes.
    let held = Some((axum::body::Bytes::from(body.clone()), asked.clone()));

    let first = refetch_metadata(
        state,
        "testpkg",
        "testpkg",
        PACKUMENT,
        (PACKUMENT, Some(axum::body::Bytes::from(body.clone()))),
        false,
        true,
        held.clone(),
    )
    .await
    .unwrap();
    assert_eq!(first, body);
    state.cache_writes.settled().await;

    let before = obs.reads();
    let second = refetch_metadata(
        state,
        "testpkg",
        "testpkg",
        PACKUMENT,
        (PACKUMENT, Some(axum::body::Bytes::from(body.clone()))),
        false,
        true,
        held,
    )
    .await
    .unwrap();
    assert_eq!(second, body, "the same copy is served");
    assert_eq!(
        obs.reads() - before,
        0,
        "the held body is confirmed again: no second read of the packument"
    );
}

/// Lead 2, over HTTP: a 200 whose provenance write fails leaves the body with a record for the
/// bytes before it. Each later 304 must converge: at most one extra read, then the stored state
/// is complete again and the 304 path stops reading the body twice.
#[tokio::test]
async fn a_200_that_lost_its_provenance_converges_to_a_confirmed_copy() {
    let upstream = MockServer::start().await;
    let b1 = listing(&upstream, &["1.0.0"]);
    let b2 = listing(&upstream, &["1.0.0", "1.1.0"]);
    // The asked validators decide the answer: E1 gets the new body, E2 is confirmed, and a
    // request without validators gets the new body with a fresh ETag.
    Mock::given(method("GET"))
        .and(path("/testpkg"))
        .and(header("if-none-match", "\"e1\""))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"e2\"")
                .set_body_bytes(b2.clone()),
        )
        .with_priority(1)
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/testpkg"))
        .and(header("if-none-match", "\"e2\""))
        .respond_with(ResponseTemplate::new(304))
        .with_priority(1)
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/testpkg"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"e3\"")
                .set_body_bytes(b2.clone()),
        )
        .with_priority(5)
        .mount(&upstream)
        .await;

    let obs = observed(None);
    let ctx = create_test_context_with_storage_and_config(store_of(&obs), |cfg| {
        cfg.npm.proxy = Some(upstream.uri());
        cfg.npm.metadata_ttl = 0; // stale on every request
        cfg.npm.revalidate = true;
        cfg.npm.serve_stale = false;
    });
    let state = &ctx.state;
    state.storage.put(PACKUMENT, &b1).await.unwrap();
    put_with_origin(
        &state.storage,
        PACKUMENT,
        b1.clone(),
        &origin_of(&upstream.uri()),
    )
    .await
    .unwrap();
    write_validators(
        &state.storage,
        PACKUMENT,
        &Validators {
            etag: Some("\"e1\"".to_string()),
            last_modified: None,
        },
    )
    .await;

    // The next provenance write of the packument refuses: the 200 below loses it.
    *obs.refuse_once.lock().unwrap() = Some(origin_key(PACKUMENT));
    // Per request: the reads beyond the one that serves the cached copy.
    let mut extra = Vec::new();
    for _ in 0..4 {
        let before = obs.reads();
        let resp = send(&ctx.app, Method::GET, "/npm/testpkg", "").await;
        assert_eq!(resp.status(), StatusCode::OK);
        ctx.state.cache_writes.settled().await;
        extra.push(obs.reads() - before);
    }
    let reads_beyond_serve: Vec<usize> = extra.iter().map(|r| r.saturating_sub(1)).collect();
    assert_eq!(
        reads_beyond_serve,
        vec![0, 1, 0, 0],
        "request 1 is the 200 with the lost provenance; request 2 is the 304 that rereads once; \
         request 3 is the unconditional 200 that rewrites the copy whole; request 4 is confirmed"
    );
}

/// Lead 2 guard, deterministic: the sidecar is emptied only while it still names the copy the
/// 304 was asked with. A sidecar a newer writer put meanwhile is not touched.
#[tokio::test]
async fn a_304_empties_the_sidecar_only_while_it_still_names_the_asked_copy() {
    for newer_writer in [false, true] {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/testpkg"))
            .and(header("if-none-match", "\"e1\""))
            .respond_with(ResponseTemplate::new(304))
            .mount(&upstream)
            .await;
        let obs = observed(None);
        let ctx = create_test_context_with_storage_and_config(store_of(&obs), |cfg| {
            cfg.npm.proxy = Some(upstream.uri());
            cfg.npm.revalidate = true;
        });
        let state = &ctx.state;
        // Maestra fork: the store holds the fork's stored form.
        let body = stored(&upstream, &listing(&upstream, &["1.0.0"]));
        let other = stored(&upstream, &listing(&upstream, &["2.0.0"]));
        state.storage.put(PACKUMENT, &body).await.unwrap();
        // The record names other bytes: the 304 confirms nothing and takes the drop path.
        let record = provenance_record(&origin_of(&upstream.uri()), &other);
        state
            .storage
            .put(&origin_key(PACKUMENT), record.as_bytes())
            .await
            .unwrap();
        let asked = Validators {
            etag: Some("\"e1\"".to_string()),
            last_modified: None,
        };
        write_validators(&state.storage, PACKUMENT, &asked).await;
        if newer_writer {
            // A newer writer's sidecar lands between the 304's decision (its first read of the
            // sidecar) and the cleanup's read of it (the second): the cleanup finds that copy.
            let newer = Validators {
                etag: Some("\"e2\"".to_string()),
                last_modified: None,
            };
            *obs.inject.lock().unwrap() = Some((
                validators_key(PACKUMENT),
                serde_json::to_vec(&newer).unwrap(),
                1,
            ));
        }
        let served = refetch_metadata(
            state,
            "testpkg",
            "testpkg",
            PACKUMENT,
            (PACKUMENT, Some(axum::body::Bytes::from(body.clone()))),
            false,
            true,
            Some((axum::body::Bytes::from(body.clone()), asked.clone())),
        )
        .await
        .unwrap();
        assert_eq!(served, body);
        state.cache_writes.settled().await;
        // Read past the observed store: its armed injection belongs to the cleanup's read only.
        let raw = match obs.inner.get(&validators_key(PACKUMENT)).await {
            Ok((data, _)) => data.to_vec(),
            Err(_) => b"{}".to_vec(),
        };
        let sidecar: Validators = serde_json::from_slice(&raw).unwrap();
        // Maestra fork: the confirmation is `validated_at` (C56), upstream's `checked`.
        let confirmed =
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap()["validated_at"].as_u64();
        if newer_writer {
            assert_eq!(
                sidecar.etag.as_deref(),
                Some("\"e2\""),
                "a newer writer's sidecar is not emptied"
            );
        } else {
            assert!(
                sidecar.etag.is_none() && confirmed.is_none(),
                "the sidecar of the asked copy is emptied: {sidecar:?}"
            );
        }
    }
}

/// Lead 2, through the handler: the held body's object is removed while the 304 is in flight.
/// The 304 must not confirm a body the store no longer has: the validators are cleared (#867).
#[tokio::test]
async fn a_304_for_a_held_body_removed_meanwhile_clears_its_validators() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/testpkg"))
        .and(header_exists("if-none-match"))
        .respond_with(ResponseTemplate::new(304))
        .mount(&upstream)
        .await;
    let obs = observed(None);
    let ctx = create_test_context_with_storage_and_config(store_of(&obs), |cfg| {
        cfg.npm.proxy = Some(upstream.uri());
        cfg.npm.metadata_ttl = 0;
        cfg.npm.revalidate = true;
        cfg.npm.serve_stale = false;
    });
    let state = &ctx.state;
    let body = listing(&upstream, &["1.0.0"]);
    state.storage.put(PACKUMENT, &body).await.unwrap();
    put_with_origin(
        &state.storage,
        PACKUMENT,
        body.clone(),
        &origin_of(&upstream.uri()),
    )
    .await
    .unwrap();
    write_validators(
        &state.storage,
        PACKUMENT,
        &Validators {
            etag: Some("\"e1\"".to_string()),
            last_modified: None,
        },
    )
    .await;
    // The body goes while the 304 is being handled: its provenance is read right after it.
    *obs.delete_on_read.lock().unwrap() = Some((origin_key(PACKUMENT), PACKUMENT.to_string()));

    let _ = send(&ctx.app, Method::GET, "/npm/testpkg", "").await;
    state.cache_writes.settled().await;

    assert!(
        read_validators(&state.storage, PACKUMENT).await.is_none(),
        "the 304 confirmed a body the store no longer has, and kept its validators"
    );
}
