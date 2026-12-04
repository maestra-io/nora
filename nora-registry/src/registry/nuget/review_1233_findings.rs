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
