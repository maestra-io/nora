// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

//! A name or version holding a byte the upstream URL drops or cuts at (`%09`, `%0A`, `%0D`,
//! `%3F`, `%23`) is refused by this handler with a 400 before curation, storage or the upstream
//! sees it, and the upstream is never asked. Legitimate names of the format still reach it.
use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};

fn maven_proxy(cfg: &mut crate::config::Config, up: &str) {
    cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(up.to_string())];
}

#[tokio::test]
async fn coordinate_with_a_smuggled_byte_is_refused() {
    let mut uris = Vec::new();
    for s in SMUGGLED {
        uris.push(format!("/maven2/com/ev{s}il/x/1.0/x-1.0.jar"));
        uris.push(format!("/maven2/com/evil/x{s}/1.0/x-1.0.jar"));
    }
    uris.push("/maven2/com/evil/x/1.0%091/x-1.0%091.jar".to_string());
    assert_refused("maven", &uris, maven_proxy).await;
}

/// Maven's version rule bans `\\ / : " < > | ? *` and no other byte
/// (`DefaultModelValidator`), so `~` is a legitimate version byte, and the URL parser keeps it.
#[tokio::test]
async fn legitimate_tilde_version_reaches_upstream_and_deploys() {
    assert_served_upstream(
        "maven",
        "/maven2/org/example/my-lib/1.0~rc1/my-lib-1.0~rc1.jar",
        maven_proxy,
    )
    .await;
    let ctx = crate::test_helpers::create_test_context();
    let resp = crate::test_helpers::send_with_headers(
        &ctx.app,
        axum::http::Method::PUT,
        "/maven2/org/example/my-lib/1.0~rc1/my-lib-1.0~rc1.jar",
        vec![("content-type", "application/octet-stream")],
        b"x".to_vec(),
    )
    .await;
    assert_eq!(
        resp.status(),
        axum::http::StatusCode::CREATED,
        "tilde deploy refused"
    );
}

#[tokio::test]
async fn legitimate_coordinate_still_reaches_upstream() {
    assert_served_upstream(
        "maven",
        "/maven2/org/example/my-lib_2/1.0.0-SNAPSHOT/my-lib_2-1.0.0-SNAPSHOT.pom",
        maven_proxy,
    )
    .await;
}

/// Every artifact path in the measured Maven layout corpus (`maven-resolver` 1.9.27,
/// `testdata/maven/layout.tsv`) is a path a client requests: none may be refused.
#[test]
fn every_corpus_layout_path_is_accepted() {
    let corpus = include_str!("../../../testdata/maven/layout.tsv");
    let refused: Vec<&str> = corpus
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .filter_map(|line| line.split('\t').nth(7))
        .filter(|path| !super::is_maven_path(path))
        .collect();
    assert!(refused.is_empty(), "legitimate paths refused: {refused:?}");
}

/// A deploy (PUT) to a coordinate with a byte the upstream URL drops or cuts at is refused with a
/// 400 before anything is stored; the same deploy of a legitimate coordinate is stored (201).
#[tokio::test]
async fn deploy_with_a_smuggled_byte_is_refused_and_a_legitimate_one_stored() {
    for s in SMUGGLED {
        let ctx = crate::test_helpers::create_test_context();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            axum::http::Method::PUT,
            &format!("/maven2/com/ev{s}il/x/1.0/x-1.0.jar"),
            vec![("content-type", "application/octet-stream")],
            b"x".to_vec(),
        )
        .await;
        assert_eq!(
            resp.status(),
            axum::http::StatusCode::BAD_REQUEST,
            "deploy ev{s}il"
        );
    }
    let ctx = crate::test_helpers::create_test_context();
    let resp = crate::test_helpers::send_with_headers(
        &ctx.app,
        axum::http::Method::PUT,
        "/maven2/com/evil/x/1.0/x-1.0.jar",
        vec![("content-type", "application/octet-stream")],
        b"x".to_vec(),
    )
    .await;
    assert_eq!(
        resp.status(),
        axum::http::StatusCode::CREATED,
        "legitimate deploy refused"
    );
}
