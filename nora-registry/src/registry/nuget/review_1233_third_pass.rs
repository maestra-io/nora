// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
use axum::http::{Method, StatusCode};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A stored registration index with one version inline in a page, as the upstream writes it.
fn stored_registration(version: &str, listed: bool) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "count": 1,
        "items": [{
            "@id": "https://api.nuget.org/v3/registration5-gz-semver2/testpkg/index.json#page",
            "count": 1,
            "lower": version,
            "upper": version,
            "items": [{
                "@id": format!("https://api.nuget.org/v3/registration5-gz-semver2/testpkg/{version}.json"),
                "catalogEntry": {
                    "@id": "https://api.nuget.org/v3/catalog0/data/x.json",
                    "id": "testpkg",
                    "version": version,
                    "listed": listed
                },
                "packageContent": format!("https://api.nuget.org/v3-flatcontainer/testpkg/{version}/testpkg.{version}.nupkg"),
                "registration": "https://api.nuget.org/v3/registration5-gz-semver2/testpkg/index.json"
            }]
        }]
    }))
    .unwrap()
}

async fn put_flatcontainer(ctx: &crate::test_helpers::TestContext, id: &str, versions: &[&str]) {
    let index = serde_json::json!({ "versions": versions });
    ctx.state
        .storage
        .put(
            &format!("nuget/flatcontainer/{id}/index.json"),
            serde_json::to_vec(&index).unwrap().as_slice(),
        )
        .await
        .unwrap();
    for ver in versions {
        ctx.state
            .storage
            .put(
                &format!("nuget/flatcontainer/{id}/{ver}/{id}.{ver}.nupkg"),
                b"fake-nupkg",
            )
            .await
            .unwrap();
    }
    ctx.state.repo_index.invalidate("nuget");
}

async fn put_stored_registration(
    ctx: &crate::test_helpers::TestContext,
    version: &str,
    listed: bool,
) {
    ctx.state
        .storage
        .put(
            "nuget/registration/testpkg/index.json",
            &stored_registration(version, listed),
        )
        .await
        .unwrap();
}

async fn leaf(
    ctx: &crate::test_helpers::TestContext,
    version: &str,
) -> (StatusCode, serde_json::Value) {
    let resp = send(
        &ctx.app,
        Method::GET,
        &format!("/nuget/v3/registration/testpkg/{version}.json"),
        "",
    )
    .await;
    let status = resp.status();
    let json = serde_json::from_slice(&body_bytes(resp).await).unwrap_or(serde_json::Value::Null);
    (status, json)
}

/// Finding 1, stored registration: the flatcontainer index is warm and the stored registration
/// says 1.0.0 is unlisted — the leaf says so, and the upstream is not asked.
#[tokio::test]
async fn t3_f1_stored_unlisted_version_is_not_listed() {
    let upstream = MockServer::builder().start().await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = Some(uri);
        cfg.server.public_url = Some("http://nora.example".to_string());
    });
    put_flatcontainer(&ctx, "testpkg", &["1.0.0"]).await;
    put_stored_registration(&ctx, "1.0.0", false).await;
    let (status, json) = leaf(&ctx, "1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["listed"], false, "{json}");
    assert_eq!(
        upstream.received_requests().await.unwrap_or_default().len(),
        0
    );
}

/// Finding 1, upstream leaf: the flatcontainer index is warm but nothing is stored; the leaf is
/// the upstream's, so an unlisted version stays unlisted.
#[tokio::test]
async fn t3_f1_upstream_unlisted_version_after_warm_flatcontainer() {
    let upstream = MockServer::builder().start().await;
    let up = upstream.uri();
    Mock::given(method("GET"))
        .and(path("/v3/registration5-gz-semver2/testpkg/1.0.0.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "@id": format!("{up}/v3/registration5-gz-semver2/testpkg/1.0.0.json"),
            "listed": false,
            "packageContent": format!("{up}/v3-flatcontainer/testpkg/1.0.0/testpkg.1.0.0.nupkg"),
            "registration": format!("{up}/v3/registration5-gz-semver2/testpkg/index.json"),
        })))
        .mount(&upstream)
        .await;
    let uri = up.clone();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = Some(uri);
        cfg.server.public_url = Some("http://nora.example".to_string());
    });
    put_flatcontainer(&ctx, "testpkg", &["1.0.0"]).await;
    let (status, json) = leaf(&ctx, "1.0.0").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["listed"], false, "{json}");
    assert_eq!(
        upstream.received_requests().await.unwrap_or_default().len(),
        1
    );
}

/// Finding 2: a stored registration with no flatcontainer index and no proxy serves its leaf.
#[tokio::test]
async fn t3_f2_stored_registration_serves_leaf_without_flatcontainer_or_proxy() {
    let ctx = create_test_context_with_config(|cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = None;
        cfg.server.public_url = Some("http://nora.example".to_string());
    });
    put_stored_registration(&ctx, "1.0.0", true).await;
    let (status, json) = leaf(&ctx, "1.0.0").await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["listed"], true);
    assert_eq!(
        json["@id"],
        "http://nora.example/nuget/v3/registration/testpkg/1.0.0.json"
    );
}

/// A stored registration (index, or the page the index names for the version) that cannot
/// be read decides nothing: the leaf is a 503, not a 404 that tells the client the version
/// does not exist.
#[tokio::test]
async fn a_stored_registration_that_cannot_be_read_is_not_a_missing_leaf() {
    use crate::test_helpers::{create_test_context_with_storage_and_config, outage_storage};

    let paged = serde_json::to_vec(&serde_json::json!({
        "count": 1,
        "items": [{
            "@id": "https://api.nuget.org/v3/registration5-gz-semver2/testpkg/page/1.0.0/2.0.0.json",
            "lower": "1.0.0",
            "upper": "2.0.0",
            "count": 2,
        }],
    }))
    .unwrap();
    let page = stored_registration("1.0.0", true);
    for (failing, index) in [
        (
            "nuget/registration/testpkg/index.json",
            stored_registration("1.0.0", true),
        ),
        ("nuget/registration/testpkg/page/1.0.0/2.0.0.json", paged),
    ] {
        let (storage, outage) = outage_storage();
        let ctx = create_test_context_with_storage_and_config(storage, |cfg| {
            cfg.nuget.enabled = true;
            cfg.nuget.proxy = None;
            cfg.curation.internal_namespaces = vec!["testpkg*".to_string()];
        });
        for (key, doc) in [
            ("nuget/registration/testpkg/index.json", &index),
            ("nuget/registration/testpkg/page/1.0.0/2.0.0.json", &page),
        ] {
            ctx.state.storage.put(key, doc).await.unwrap();
        }
        let (status, json) = leaf(&ctx, "1.0.0").await;
        assert_eq!(status, StatusCode::OK, "{failing} readable: {json}");
        outage.fail_reads_of(failing);
        let (status, _) = leaf(&ctx, "1.0.0").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{failing}");
    }
}

/// Finding 2 for an internal package: the stored registration serves the leaf, the upstream
/// is never asked.
#[tokio::test]
async fn t3_f2_internal_stored_registration_serves_leaf_without_upstream() {
    let upstream = MockServer::builder().start().await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = Some(uri);
        cfg.curation.internal_namespaces = vec!["testpkg*".to_string()];
        cfg.server.public_url = Some("http://nora.example".to_string());
    });
    put_stored_registration(&ctx, "1.0.0", true).await;
    let (status, json) = leaf(&ctx, "1.0.0").await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["listed"], true);
    assert_eq!(
        upstream.received_requests().await.unwrap_or_default().len(),
        0
    );
}
