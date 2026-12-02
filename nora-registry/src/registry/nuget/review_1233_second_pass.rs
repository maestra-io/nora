// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

use crate::storage::{FileMeta, Storage, StorageBackend, StorageError};
use crate::test_helpers::{create_test_context_with_storage_and_config, send};
use axum::http::{Method, StatusCode};
use std::path::Path;
use std::sync::Arc;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A storage whose listing of hosted records fails; every other operation is the real one.
struct HostedListingFails {
    inner: Storage,
}

#[async_trait::async_trait]
impl StorageBackend for HostedListingFails {
    async fn put(&self, key: &str, data: &[u8], _sha256: &str) -> crate::storage::Result<()> {
        self.inner.put(key, data).await
    }
    async fn get(&self, key: &str) -> crate::storage::Result<(axum::body::Bytes, Option<String>)> {
        Ok((self.inner.get(key).await?, None))
    }
    async fn pin(&self, key: &str) -> Option<String> {
        self.inner.pin(key).await
    }
    async fn delete(&self, key: &str) -> crate::storage::Result<()> {
        self.inner.delete(key).await
    }
    async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
        if prefix.starts_with("nuget/hosted/") {
            return Err(StorageError::Network("hosted listing unavailable".into()));
        }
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
        "hosted-listing-fails"
    }
    async fn put_from_path(
        &self,
        key: &str,
        src: &Path,
        sha256: Option<&str>,
    ) -> crate::storage::Result<()> {
        self.inner.put_from_path(key, src, sha256).await
    }
    async fn copy(&self, src: &str, dst: &str, sha256: Option<&str>) -> crate::storage::Result<()> {
        self.inner.copy(src, dst, sha256).await
    }
    async fn get_reader(
        &self,
        key: &str,
    ) -> crate::storage::Result<(
        u64,
        Option<String>,
        std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    )> {
        self.inner.get_reader(key).await
    }
}

fn leaf_body(upstream: &str, id: &str, version: &str) -> serde_json::Value {
    serde_json::json!({
        "@id": format!("{upstream}/v3/registration5-gz-semver2/{id}/{version}.json"),
        "listed": true,
        "packageContent": format!("{upstream}/v3-flatcontainer/{id}/{version}/{id}.{version}.nupkg"),
        "registration": format!("{upstream}/v3/registration5-gz-semver2/{id}/index.json"),
    })
}

/// Finding 2: hosted records that cannot be listed give 503 for the leaf, and the upstream is
/// not asked — a foreign package must not be served as this one.
#[tokio::test]
async fn s2_f2_leaf_with_unlistable_hosted_records_is_503_without_upstream() {
    let upstream = MockServer::builder().start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(leaf_body(
            &upstream.uri(),
            "testpkg",
            "1.0.0",
        )))
        .mount(&upstream)
        .await;
    let dir = tempfile::TempDir::new().unwrap();
    let storage = Storage::from_backend(Arc::new(HostedListingFails {
        inner: Storage::new_local(dir.path().to_str().unwrap()),
    }));
    let uri = upstream.uri();
    let ctx = create_test_context_with_storage_and_config(storage, move |cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = Some(uri);
    });
    let resp = send(
        &ctx.app,
        Method::GET,
        "/nuget/v3/registration/testpkg/1.0.0.json",
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        upstream.received_requests().await.unwrap_or_default().len(),
        0
    );
}
