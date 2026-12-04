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

/// A version with a byte Maven allows and the upstream URL keeps (`1.0@vendor`, `1.0!b`) is
/// deployed, served back from storage, and asked of the upstream as written. The fork accepted
/// these before the allowlist; refusing them made stored artifacts unreadable.
#[tokio::test]
async fn a_version_with_any_maven_byte_deploys_downloads_and_reaches_upstream() {
    for v in ["1.0@vendor", "1.0!b", "1.0(x),y=z", "1.0[a]^{b}$'&`"] {
        let path = format!("/maven2/org/example/lib/{v}/lib-{v}.jar");
        let uri = path
            .replace('[', "%5B")
            .replace(']', "%5D")
            .replace('^', "%5E")
            .replace('{', "%7B")
            .replace('}', "%7D")
            .replace('`', "%60");
        let ctx = crate::test_helpers::create_test_context();
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            axum::http::Method::PUT,
            &uri,
            vec![("content-type", "application/octet-stream")],
            b"jar".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), axum::http::StatusCode::CREATED, "deploy {v}");
        let resp = crate::test_helpers::send(&ctx.app, axum::http::Method::GET, &uri, "").await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK, "download {v}");
        assert_eq!(&crate::test_helpers::body_bytes(resp).await[..], b"jar");

        let up = crate::test_helpers::answering_upstream().await;
        let ctx =
            crate::test_helpers::create_test_context_with_config(|cfg| maven_proxy(cfg, &up.uri()));
        let resp = crate::test_helpers::send(&ctx.app, axum::http::Method::GET, &uri, "").await;
        assert_eq!(resp.status(), axum::http::StatusCode::OK, "proxy {v}");
        let asked: Vec<String> = crate::test_helpers::upstream_paths(&up)
            .await
            .iter()
            .map(|p| {
                percent_encoding::percent_decode_str(p)
                    .decode_utf8_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(
            asked,
            vec![path.trim_start_matches("/maven2").to_string()],
            "upstream asked for another path"
        );
    }
}

/// The bytes the upstream reads as another coordinate stay refused, unasked: `%` (decoded
/// again: `%2e%2e` is `..`), `\` (a `/`), `;` (a path parameter), space, and the Maven-illegal
/// `:` `*` `|` `"` `<` `>`.
#[tokio::test]
async fn bytes_the_upstream_reads_as_another_coordinate_stay_refused() {
    let uris: Vec<String> = [
        "%252e%252e",
        "%25",
        "%5C",
        "%3B",
        ";x",
        "%20",
        "%3A",
        "*",
        "%7C",
        "%22",
        "%3C",
        "%3E",
    ]
    .iter()
    .map(|s| format!("/maven2/com/evil/x{s}/1.0/x-1.0.jar"))
    .collect();
    assert_refused("maven", &uris, maven_proxy).await;
}
