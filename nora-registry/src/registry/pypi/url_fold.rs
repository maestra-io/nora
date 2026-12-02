// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

//! A name or version holding a byte the upstream URL drops or cuts at (`%09`, `%0A`, `%0D`,
//! `%3F`, `%23`) is refused by this handler with a 400 before curation, storage or the upstream
//! sees it, and the upstream is never asked. Legitimate names of the format still reach it.
use crate::test_helpers::{assert_refused, assert_served_upstream, SMUGGLED};
use axum::http::StatusCode;

fn pypi_proxy(cfg: &mut crate::config::Config, up: &str) {
    cfg.pypi.proxies = serde_json::from_value(serde_json::json!([up])).unwrap();
}

#[tokio::test]
async fn project_name_with_a_smuggled_byte_is_refused() {
    let mut uris = Vec::new();
    for s in SMUGGLED {
        uris.push(format!("/simple/ev{s}il/"));
        uris.push(format!("/simple/ev{s}il/ev{s}il-1.0.tar.gz"));
    }
    assert_refused("pypi", &uris, pypi_proxy).await;
}

#[tokio::test]
async fn file_name_with_a_smuggled_byte_is_refused() {
    // A file name with a byte the URL parser drops or cuts at is a bad name: 400, before storage
    // or the upstream. The project name here is clean, so the file name is what refuses.
    let files: Vec<String> = SMUGGLED
        .iter()
        .map(|s| format!("/simple/evil/ev{s}il-1.0.tar.gz"))
        .collect();
    assert_refused("pypi file", &files, pypi_proxy).await;
}

#[tokio::test]
async fn legitimate_name_still_reaches_upstream() {
    assert_served_upstream("pypi", "/simple/My_Pkg.name/", pypi_proxy).await;
}

/// Every file name the measured pip corpus (`packaging` 26.2, `testdata/pypi/file-versions.tsv`)
/// takes as a candidate, case, or egg, and that is ASCII, has the characters a file name holds:
/// none may be refused.
/// (The extension gate, `served_extension`, is older than this check and is not measured here.)
#[test]
fn every_corpus_accepted_file_name_is_accepted() {
    let corpus = include_str!("../../../testdata/pypi/file-versions.tsv");
    let refused: Vec<&str> = corpus
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|cols| {
            matches!(
                cols.get(2),
                Some(&"candidate") | Some(&"case") | Some(&"egg")
            )
        })
        .filter_map(|cols| cols.get(1).copied())
        // Names with Unicode lookalikes (a Cyrillic `К` in `FlasK`) are fuzz inputs: PyPI
        // file names are ASCII, and `validate_storage_key` refuses non-ASCII keys anyway.
        .filter(|file| file.is_ascii())
        .filter(|file| !super::has_pypi_filename_chars(file))
        .collect();
    assert!(
        refused.is_empty(),
        "legitimate file names refused: {refused:?}"
    );
}

/// A multipart upload form (`:action`, `name`, `version`, `content`) as `twine` posts it.
fn upload_form(name: &str) -> (String, Vec<u8>) {
    let b = "NORA-URL-FOLD-BOUNDARY";
    let head = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\":action\"\r\n\r\nfile_upload\r\n\
--{b}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\n{name}\r\n\
--{b}\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n1.0.0\r\n\
--{b}\r\nContent-Disposition: form-data; name=\"content\"; filename=\"evil-1.0.0.tar.gz\"\r\n\
Content-Type: application/octet-stream\r\n\r\n"
    );
    // Fork: an upload is checked to be the archive its name says.
    let mut form = head.into_bytes();
    form.extend(crate::test_helpers::pypi_dist("evil-1.0.0.tar.gz", b"x"));
    form.extend(format!("\r\n--{b}--\r\n").into_bytes());
    (format!("multipart/form-data; boundary={b}"), form)
}

/// An upload whose project name holds a byte the upstream URL drops or cuts at is refused
/// with a 400 before anything is stored (the storage key would hold that byte).
#[tokio::test]
async fn upload_name_with_a_smuggled_byte_is_refused() {
    for s in SMUGGLED {
        let ctx = crate::test_helpers::create_test_context();
        let (ctype, body) = upload_form(&format!("ev{s}il"));
        let resp = crate::test_helpers::send_with_headers(
            &ctx.app,
            axum::http::Method::POST,
            "/simple/",
            vec![("content-type", ctype.as_str())],
            body,
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "upload name ev{s}il"
        );
    }
}

#[tokio::test]
async fn upload_legitimate_name_is_accepted() {
    // Fork policy: PyPI hosts only names under `curation.internal_namespaces` (409 otherwise).
    let ctx = crate::test_helpers::create_test_context_with_config(|cfg| {
        cfg.curation.internal_namespaces = vec!["evil".to_string()];
    });
    let (ctype, body) = upload_form("evil");
    let resp = crate::test_helpers::send_with_headers(
        &ctx.app,
        axum::http::Method::POST,
        "/simple/",
        vec![("content-type", ctype.as_str())],
        body,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "legitimate upload refused");
}
