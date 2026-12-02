// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

//! A name or version holding a byte the upstream URL drops or cuts at (`%09`, `%0A`, `%0D`,
//! `%3F`, `%23`) is refused by this handler with a 400 before curation, storage or the upstream
//! sees it, and the upstream is never asked. Legitimate names of the format still reach it.
use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};

fn npm_proxy(cfg: &mut crate::config::Config, up: &str) {
    cfg.npm.proxy = Some(up.to_string());
}

#[tokio::test]
async fn name_with_a_smuggled_byte_is_refused() {
    let mut uris = Vec::new();
    for s in SMUGGLED {
        uris.push(format!("/npm/ev{s}il"));
        uris.push(format!("/npm/@sc{s}ope/pkg"));
        uris.push(format!("/npm/ev{s}il/-/evil-1.0.0.tgz"));
        uris.push(format!("/npm/evil/-/evil-1.0.0{s}.tgz"));
    }
    assert_refused("npm", &uris, npm_proxy).await;
}

/// A dist-tag may hold any character `encodeURIComponent` leaves alone (npm-package-arg
/// `lib/npa.js`: `encodeURIComponent(spec) !== spec` is the refusal): `! * ' ( )` among them.
#[tokio::test]
async fn legitimate_dist_tag_characters_reach_upstream() {
    for uri in [
        "/npm/pkg/canary!test",
        "/npm/pkg/canary*test",
        "/npm/pkg/canary'test",
        "/npm/pkg/canary(test)",
    ] {
        assert_served_upstream("npm", uri, npm_proxy).await;
    }
}

#[tokio::test]
async fn legitimate_name_still_reaches_upstream() {
    assert_served_upstream("npm", "/npm/@scope/my.pkg-name_2", npm_proxy).await;
}

/// Every version the measured npm corpus (`semver.clean`, `testdata/npm/versions/clean.tsv`)
/// yields for a valid input is a version a client puts in a tarball name: none may be refused.
#[test]
fn every_corpus_cleaned_version_is_accepted() {
    let corpus = include_str!("../../../testdata/npm/versions/clean.tsv");
    let refused: Vec<String> = corpus
        .lines()
        .filter(|line| !line.starts_with('#') && !line.contains("INVALID"))
        .filter_map(|line| line.split('\t').nth(1))
        .map(|version| format!("pkg/-/pkg-{version}.tgz"))
        .filter(|path| !super::is_npm_path(path))
        .collect();
    assert!(
        refused.is_empty(),
        "legitimate versions refused: {refused:?}"
    );
}
