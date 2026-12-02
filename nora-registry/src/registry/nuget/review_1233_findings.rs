// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
use axum::http::{Method, StatusCode};

async fn seed(ctx: &crate::test_helpers::TestContext, id: &str, versions: &[&str]) {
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

/// The stored registration of `testpkg` listing `versions` as listed leaves: the state a
/// registration index leaves behind, which the leaf reads its `listed` from.
async fn store_registration(ctx: &crate::test_helpers::TestContext, versions: &[&str]) {
    let items: Vec<_> = versions
        .iter()
        .map(|v| serde_json::json!({ "catalogEntry": { "version": v, "listed": true } }))
        .collect();
    let doc = serde_json::json!({ "count": items.len(), "items": items });
    ctx.state
        .storage
        .put(
            "nuget/registration/testpkg/index.json",
            serde_json::to_vec(&doc).unwrap().as_slice(),
        )
        .await
        .unwrap();
}

/// F3: `?id=` on the autocomplete resource enumerates the versions of that package.
#[tokio::test]
async fn f3_autocomplete_by_id_enumerates_versions() {
    let ctx = create_test_context_with_config(|cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = None;
    });
    seed(&ctx, "testpkg", &["1.0.0", "2.0.0"]).await;
    seed(&ctx, "otherpkg", &["3.0.0"]).await;
    let resp = send(
        &ctx.app,
        Method::GET,
        "/nuget/v3/autocomplete?id=testpkg&prerelease=true",
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(
        json["data"],
        serde_json::json!(["1.0.0", "2.0.0"]),
        "{json}"
    );
}

/// F4: the `@id` a search result gives for a version answers.
#[tokio::test]
async fn f4_search_version_id_resolves() {
    let ctx = create_test_context_with_config(|cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = None;
        cfg.server.public_url = Some("http://nora.example".to_string());
    });
    seed(&ctx, "testpkg", &["1.0.0", "2.0.0"]).await;
    store_registration(&ctx, &["1.0.0", "2.0.0"]).await;
    let resp = send(&ctx.app, Method::GET, "/nuget/v3/query?q=testpkg", "").await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    let id = json["data"][0]["versions"][0]["@id"]
        .as_str()
        .unwrap()
        .to_string();
    let path = id.strip_prefix("http://nora.example").unwrap().to_string();
    let resp = send(&ctx.app, Method::GET, &path, "").await;
    assert_eq!(resp.status(), StatusCode::OK, "{id}");
}

/// F3 shape: the versions form is `{"data": [...]}` only, and a pre-release is listed only
/// when `prerelease=true` asks for it.
#[tokio::test]
async fn f3_autocomplete_versions_shape_and_prerelease_filter() {
    let ctx = create_test_context_with_config(|cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = None;
    });
    seed(&ctx, "testpkg", &["1.0.0", "2.0.0-beta"]).await;
    let resp = send(
        &ctx.app,
        Method::GET,
        "/nuget/v3/autocomplete?id=testpkg",
        "",
    )
    .await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(json, serde_json::json!({ "data": ["1.0.0"] }));
    let resp = send(
        &ctx.app,
        Method::GET,
        "/nuget/v3/autocomplete?id=testpkg&prerelease=true",
        "",
    )
    .await;
    let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(json, serde_json::json!({ "data": ["1.0.0", "2.0.0-beta"] }));
}

/// F4 negative: a leaf for a version NORA does not have is not found (no upstream here), and
/// a leaf for a version it has carries the RegistrationLeaf fields with URLs that resolve.
#[tokio::test]
async fn f4_registration_leaf_known_and_unknown_versions() {
    let ctx = create_test_context_with_config(|cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = None;
        cfg.server.public_url = Some("http://nora.example".to_string());
    });
    seed(&ctx, "testpkg", &["1.0.0"]).await;
    store_registration(&ctx, &["1.0.0"]).await;
    let resp = send(
        &ctx.app,
        Method::GET,
        "/nuget/v3/registration/testpkg/9.9.9.json",
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    let resp = send(
        &ctx.app,
        Method::GET,
        "/nuget/v3/registration/testpkg/1.0.0.json",
        "",
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
    assert_eq!(
        json["@id"],
        "http://nora.example/nuget/v3/registration/testpkg/1.0.0.json"
    );
    assert_eq!(json["listed"], true);
    assert!(json.get("catalogEntry").is_none(), "{json}");
    let content = json["packageContent"].as_str().unwrap().to_string();
    let path = content
        .strip_prefix("http://nora.example")
        .unwrap()
        .to_string();
    let resp = send(&ctx.app, Method::GET, &path, "").await;
    assert_eq!(resp.status(), StatusCode::OK, "{content}");
}
