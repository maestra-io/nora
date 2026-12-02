// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

use crate::test_helpers::{body_bytes, create_test_context_with_config, send_with_headers};
use axum::http::{header, Method, StatusCode};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const INSTALL_V1: &str = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*";

fn manifest(base: &str) -> serde_json::Value {
    serde_json::json!({
        "name": "pnpm",
        "version": "10.17.1",
        "bin": { "pnpm": "bin/pnpm.cjs" },
        "dist": {
            "integrity": "sha512-AAAA",
            "shasum": "0000000000000000000000000000000000000000",
            "tarball": format!("{base}/pnpm/-/pnpm-10.17.1.tgz")
        }
    })
}

async fn upstream() -> MockServer {
    let server = MockServer::start().await;
    for spec in ["latest", "10.17.1"] {
        Mock::given(method("GET"))
            .and(path(format!("/pnpm/{spec}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(manifest(&server.uri())))
            .mount(&server)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/pnpm"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "pnpm",
            "dist-tags": { "latest": "10.17.1" },
            "readme": "dropped from the abbreviated form",
            "versions": { "10.17.1": manifest(&server.uri()) }
        })))
        .mount(&server)
        .await;
    server
}

async fn get(ctx: &crate::test_helpers::TestContext, uri: &str) -> (String, serde_json::Value) {
    let resp =
        send_with_headers(&ctx.app, Method::GET, uri, vec![("accept", INSTALL_V1)], "").await;
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let doc = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    (content_type, doc)
}

fn assert_full_manifest(uri: &str, content_type: &str, doc: &serde_json::Value) {
    assert_eq!(doc["version"], "10.17.1", "{uri}: {doc}");
    assert_eq!(doc["dist"]["integrity"], "sha512-AAAA", "{uri}: {doc}");
    assert!(doc["dist"]["tarball"].is_string(), "{uri}: {doc}");
    assert!(
        doc.get("versions").is_none(),
        "{uri}: not a packument: {doc}"
    );
    assert_eq!(content_type, "application/json", "{uri}");
}

#[tokio::test]
async fn an_upstream_version_manifest_is_full_cold_and_cached() {
    let server = upstream().await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.npm.proxy = Some(uri);
        cfg.npm.metadata_ttl = 3600;
    });
    for spec in ["latest", "10.17.1"] {
        let uri = format!("/npm/pnpm/{spec}");
        // Cold: fetched from the upstream.
        let (content_type, doc) = get(&ctx, &uri).await;
        assert_full_manifest(&uri, &content_type, &doc);
        // Warm: served from the cache once it is written.
        let key = format!("npm/pnpm/upstream/manifests/{spec}.json");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while ctx.state.storage.stat(&key).await.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{key} never written"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let (content_type, doc) = get(&ctx, &uri).await;
        assert_full_manifest(&uri, &content_type, &doc);
    }
    // The packument of the same package is still the abbreviated form (#957).
    let (content_type, doc) = get(&ctx, "/npm/pnpm").await;
    assert_eq!(content_type, "application/vnd.npm.install-v1+json");
    assert!(doc.get("readme").is_none(), "{doc}");
    assert_eq!(
        doc["versions"]["10.17.1"]["dist"]["integrity"], "sha512-AAAA",
        "{doc}"
    );
}

/// The stale copy served while the upstream is down is the full manifest too.
#[tokio::test]
async fn a_stale_version_manifest_is_full() {
    let server = upstream().await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.npm.proxy = Some(uri);
        cfg.npm.metadata_ttl = 0;
        cfg.npm.serve_stale = true;
    });
    let (content_type, doc) = get(&ctx, "/npm/pnpm/latest").await;
    assert_full_manifest("/npm/pnpm/latest", &content_type, &doc);
    let key = "npm/pnpm/upstream/manifests/latest.json";
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while ctx.state.storage.stat(key).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{key} never written"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let resp = send_with_headers(
        &ctx.app,
        Method::GET,
        "/npm/pnpm/latest",
        vec![("accept", INSTALL_V1)],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-nora-stale")
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "served from the stale copy"
    );
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let doc = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_full_manifest("/npm/pnpm/latest (stale)", &content_type, &doc);
}

/// Endpoints answered by the upstream uncached — the dist-tags of a package NORA has not
/// published, and search — have no abbreviated form either: the upstream's document as it is.
#[tokio::test]
async fn uncached_endpoints_are_served_as_the_upstream_sends_them() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/-/package/pnpm/dist-tags"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "latest": "10.17.1", "next-10": "10.18.0" })),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/-/v1/search"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "objects": [{ "package": { "name": "pnpm", "version": "10.17.1" } }],
            "total": 1
        })))
        .mount(&server)
        .await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |cfg| cfg.npm.proxy = Some(uri));

    // Fork policy: `-/package/<name>/dist-tags` answers a published package's tags only and
    // never asks an upstream (404 here), so only the search is the upstream's answer.
    let resp = send_with_headers(
        &ctx.app,
        Method::GET,
        "/npm/-/package/pnpm/dist-tags",
        vec![("accept", INSTALL_V1)],
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let (content_type, found) = get(&ctx, "/npm/-/v1/search?text=pnpm").await;
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["objects"][0]["package"]["name"], "pnpm", "{found}");
    assert_eq!(content_type, "application/json");
}
