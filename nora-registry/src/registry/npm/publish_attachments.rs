// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT
#![cfg(test)]

use crate::test_helpers::{create_test_context, send, TestContext};
use axum::body::Body;
use axum::http::{Method, StatusCode};
use base64::Engine;
use sha2::Digest;
use std::collections::BTreeMap;

/// PUT a publish of `name` carrying `versions` and `attachments` (file name, bytes).
async fn publish(
    ctx: &TestContext,
    name: &str,
    versions: &[&str],
    attachments: &[(&str, &[u8])],
) -> StatusCode {
    let versions: serde_json::Map<String, serde_json::Value> = versions
        .iter()
        .map(|v| {
            (
                v.to_string(),
                serde_json::json!({ "name": name, "version": v, "dist": {} }),
            )
        })
        .collect();
    let attachments: serde_json::Map<String, serde_json::Value> = attachments
        .iter()
        .map(|(file, data)| {
            (
                file.to_string(),
                serde_json::json!({
                    "data": base64::engine::general_purpose::STANDARD.encode(data)
                }),
            )
        })
        .collect();
    let payload = serde_json::json!({
        "name": name,
        "versions": versions,
        "_attachments": attachments,
    });
    send(
        &ctx.app,
        Method::PUT,
        &format!("/npm/{name}"),
        Body::from(serde_json::to_vec(&payload).unwrap()),
    )
    .await
    .status()
}

/// Every object stored for `name`, and its bytes.
async fn stored(ctx: &TestContext, name: &str) -> BTreeMap<String, Vec<u8>> {
    let mut objects = BTreeMap::new();
    for key in ctx
        .state
        .storage
        .list(&format!("npm/{name}/"))
        .await
        .unwrap()
    {
        let data = ctx.state.storage.get(&key).await.unwrap();
        objects.insert(key, data.to_vec());
    }
    objects
}

#[tokio::test]
async fn a_publish_cannot_replace_a_published_tarball_or_its_pin() {
    let ctx = create_test_context();
    assert_eq!(
        publish(&ctx, "foo", &["1.0.0"], &[("foo-1.0.0.tgz", b"good")]).await,
        StatusCode::CREATED
    );
    let before = stored(&ctx, "foo").await;
    assert_eq!(before["npm/foo/tarballs/foo-1.0.0.tgz"], b"good");
    let evil_pin = hex::encode(sha2::Sha256::digest(b"evil"));
    let refused: [&[(&str, &[u8])]; 6] = [
        // The tarball of a version already published, beside the one being published.
        &[("foo-1.0.1.tgz", b"next"), ("foo-1.0.0.tgz", b"evil")],
        // The pin beside a published tarball.
        &[
            ("foo-1.0.1.tgz", b"next"),
            ("foo-1.0.0.tgz.sha256", evil_pin.as_bytes()),
        ],
        // Another package's tarball.
        &[("foo-1.0.1.tgz", b"next"), ("bar-1.0.1.tgz", b"bar")],
        // A key beside the tarball being published.
        &[("foo-1.0.1.tgz", b"next"), ("foo-1.0.1.tgz.sha256", b"pin")],
        // Only a published version's tarball.
        &[("foo-1.0.0.tgz", b"evil")],
        // A version's tarball under another name.
        &[("foo-1.0.1.tar.gz", b"next")],
    ];
    for attachments in refused {
        let names: Vec<&str> = attachments.iter().map(|(file, _)| *file).collect();
        assert_eq!(
            publish(&ctx, "foo", &["1.0.1"], attachments).await,
            StatusCode::BAD_REQUEST,
            "{names:?}"
        );
        assert_eq!(
            stored(&ctx, "foo").await,
            before,
            "a refused publish stored something: {names:?}"
        );
    }
    // An attachment that does not decode refuses the publish before its other tarballs are
    // stored.
    let payload = serde_json::json!({
        "name": "foo",
        "versions": {
            "1.0.1": { "name": "foo", "version": "1.0.1", "dist": {} },
            "1.0.2": { "name": "foo", "version": "1.0.2", "dist": {} },
        },
        "_attachments": {
            "foo-1.0.1.tgz": { "data": base64::engine::general_purpose::STANDARD.encode(b"next") },
            "foo-1.0.2.tgz": { "data": "not base64!" },
        },
    });
    let resp = send(
        &ctx.app,
        Method::PUT,
        "/npm/foo",
        Body::from(serde_json::to_vec(&payload).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(stored(&ctx, "foo").await, before);
    // The tarball of the version it publishes is all a publish needs.
    assert_eq!(
        publish(&ctx, "foo", &["1.0.1"], &[("foo-1.0.1.tgz", b"next")]).await,
        StatusCode::CREATED
    );
    let after = stored(&ctx, "foo").await;
    assert_eq!(after["npm/foo/tarballs/foo-1.0.0.tgz"], b"good");
    assert_eq!(after["npm/foo/tarballs/foo-1.0.1.tgz"], b"next");
}

/// Which attachments a publish stores, each case with its bytes and without them: only the
/// tarball (`<name>-<version>.tgz`, the name with its scope or without it) of a version the
/// payload publishes. Anything else refuses the whole publish, whether or not it carries
/// bytes, and beside a tarball that would be stored.
#[test]
fn an_attachment_is_stored_only_as_a_tarball_of_this_publish() {
    use super::publish_tarballs;
    let encoded = base64::engine::general_purpose::STANDARD.encode(b"bytes");
    let cases: [(&str, &str, Option<&str>); 24] = [
        (
            "foo",
            "foo-1.0.1.tgz",
            Some("npm/foo/tarballs/foo-1.0.1.tgz"),
        ),
        (
            "@s/pkg",
            "@s/pkg-1.0.1.tgz",
            Some("npm/@s/pkg/tarballs/pkg-1.0.1.tgz"),
        ),
        (
            "@s/pkg",
            "pkg-1.0.1.tgz",
            Some("npm/@s/pkg/tarballs/pkg-1.0.1.tgz"),
        ),
        // Another version's tarball, or a key beside a tarball.
        ("foo", "foo-1.0.0.tgz", None),
        ("foo", "foo-1.0.1.tgz.sha256", None),
        ("foo", "foo-1.0.0.tgz.sha256", None),
        ("foo", "foo-1.0.1.tar.gz", None),
        // Another package's tarball, under any scope or path.
        ("foo", "bar-1.0.1.tgz", None),
        ("foo", "@s/foo-1.0.1.tgz", None),
        ("foo", "x/foo-1.0.1.tgz", None),
        ("foo", "../foo-1.0.1.tgz", None),
        ("foo", "FOO-1.0.1.tgz", None),
        ("foo", "", None),
        ("@s/pkg", "@other/pkg-1.0.1.tgz", None),
        ("@s/pkg", "x/pkg-1.0.1.tgz", None),
        ("@s/pkg", "s/pkg-1.0.1.tgz", None),
        ("@s/pkg", "@s/x/pkg-1.0.1.tgz", None),
        ("@s/pkg", "@s/@s/pkg-1.0.1.tgz", None),
        ("@s/pkg", "@s/../pkg-1.0.1.tgz", None),
        ("@s/pkg", "@spkg-1.0.1.tgz", None),
        ("@s/pkg", "@s-pkg-1.0.1.tgz", None),
        ("@s/pkg", "@s/pkg-1.0.0.tgz", None),
        ("@s/pkg", "@s/pkg-1.0.1.tgz.sha256", None),
        ("@s/pkg", "other-1.0.1.tgz", None),
    ];
    let versions: serde_json::Map<String, serde_json::Value> =
        [("1.0.1".to_string(), serde_json::json!({}))]
            .into_iter()
            .collect();
    let attachments = |entries: &[(&str, serde_json::Value)]| {
        entries
            .iter()
            .map(|(file, attachment)| (file.to_string(), attachment.clone()))
            .collect::<serde_json::Map<String, serde_json::Value>>()
    };
    let with_data = serde_json::json!({ "data": encoded });
    let without_data = serde_json::json!({ "length": 5 });
    for (package, file, stored_as) in cases {
        let own = format!("{}-1.0.1.tgz", package.rsplit('/').next().unwrap());
        for attachment in [&with_data, &without_data] {
            let alone = publish_tarballs(
                package,
                &attachments(&[(file, attachment.clone())]),
                &versions,
            );
            let beside_own = publish_tarballs(
                package,
                &attachments(&[(&own, with_data.clone()), (file, attachment.clone())]),
                &versions,
            );
            let has_data = attachment.get("data").is_some();
            match stored_as {
                Some(key) => {
                    let expected: Vec<(String, Vec<u8>)> = if has_data {
                        vec![(key.to_string(), b"bytes".to_vec())]
                    } else {
                        Vec::new()
                    };
                    assert_eq!(alone.unwrap(), expected, "{package}: {file:?}");
                    assert!(beside_own.is_ok(), "{package}: {file:?} beside its own");
                }
                None => {
                    assert!(alone.is_err(), "{package}: {file:?}, data: {has_data}");
                    assert!(
                        beside_own.is_err(),
                        "{package}: {file:?} beside its own, data: {has_data}"
                    );
                }
            }
        }
    }
}

/// Through the endpoint: a scoped publish carrying another scope's tarball, or a refused
/// attachment without bytes, is refused and stores nothing.
#[tokio::test]
async fn a_publish_with_a_foreign_attachment_stores_nothing() {
    let ctx = create_test_context();
    for file in [
        "@other/pkg-1.0.0.tgz",
        "x/pkg-1.0.0.tgz",
        "@s/x/pkg-1.0.0.tgz",
    ] {
        assert_eq!(
            publish(&ctx, "@s/pkg", &["1.0.0"], &[(file, b"evil")]).await,
            StatusCode::BAD_REQUEST,
            "{file}"
        );
        assert!(stored(&ctx, "@s/pkg").await.is_empty(), "{file} stored");
    }
    let payload = serde_json::json!({
        "name": "foo",
        "versions": { "1.0.1": { "name": "foo", "version": "1.0.1", "dist": {} } },
        "_attachments": {
            "foo-1.0.1.tgz": { "data": base64::engine::general_purpose::STANDARD.encode(b"next") },
            "foo-1.0.0.tgz.sha256": { "length": 64 },
        },
    });
    let resp = send(
        &ctx.app,
        Method::PUT,
        "/npm/foo",
        Body::from(serde_json::to_vec(&payload).unwrap()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(stored(&ctx, "foo").await.is_empty());
}

#[tokio::test]
async fn a_scoped_publish_carries_its_own_tarball_only() {
    let ctx = create_test_context();
    assert_eq!(
        publish(&ctx, "@s/pkg", &["1.0.0"], &[("@s/pkg-1.0.0.tgz", b"good")]).await,
        StatusCode::CREATED
    );
    let before = stored(&ctx, "@s/pkg").await;
    assert_eq!(
        publish(
            &ctx,
            "@s/pkg",
            &["1.0.1"],
            &[("@s/pkg-1.0.1.tgz", b"next"), ("@s/pkg-1.0.0.tgz", b"evil")]
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(stored(&ctx, "@s/pkg").await, before);
    // The attachment may name the package with its scope or without it.
    assert_eq!(
        publish(&ctx, "@s/pkg", &["1.0.1"], &[("pkg-1.0.1.tgz", b"next")]).await,
        StatusCode::CREATED
    );
    assert_eq!(
        stored(&ctx, "@s/pkg").await["npm/@s/pkg/tarballs/pkg-1.0.1.tgz"],
        b"next"
    );
}

/// PUT a publish of `name@version` whose version document carries `filler` bytes and whose
/// package fields carry a `readme` of `readme` bytes.
async fn publish_sized(
    ctx: &TestContext,
    name: &str,
    version: &str,
    filler: usize,
    readme: usize,
) -> StatusCode {
    let payload = serde_json::json!({
        "name": name,
        "readme": "r".repeat(readme),
        "versions": { version: {
            "name": name, "version": version, "dist": {}, "filler": "f".repeat(filler)
        } },
        "_attachments": { format!("{name}-{version}.tgz"): {
            "data": base64::engine::general_purpose::STANDARD.encode(version.as_bytes())
        } },
    });
    let body = Body::from(serde_json::to_vec(&payload).unwrap());
    send(&ctx.app, Method::PUT, &format!("/npm/{name}"), body)
        .await
        .status()
}

/// `npm deprecate` of `name@version` with a message of `len` bytes.
async fn deprecate(ctx: &TestContext, name: &str, version: &str, len: usize) -> StatusCode {
    let payload = serde_json::json!({
        "name": name,
        "versions": { version: { "name": name, "version": version, "deprecated": "d".repeat(len) } },
    });
    let body = Body::from(serde_json::to_vec(&payload).unwrap());
    send(&ctx.app, Method::PUT, &format!("/npm/{name}"), body)
        .await
        .status()
}

fn limited(document_kb: u64, packument_mb: u64) -> TestContext {
    crate::test_helpers::create_test_context_with_config(move |cfg| {
        cfg.npm.max_document_kb = document_kb;
        cfg.npm.max_packument_mb = packument_mb;
    })
}

/// A092: a publish stores no version document, package fields or deprecation message over
/// `npm.max_document_kb`, and assembles no packument over `npm.max_packument_mb`; the
/// refused publish leaves the package as it was. 0 turns either limit off.
#[tokio::test]
async fn a_publish_stores_no_document_or_packument_over_its_limit() {
    const KIB: usize = 1024;
    let ctx = limited(64, 1);
    // (a) An oversized version document; (b) an oversized readme.
    assert_eq!(
        publish_sized(&ctx, "big", "1.0.0", 65 * KIB, 0).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        publish_sized(&ctx, "big", "1.0.0", 0, 65 * KIB).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert!(stored(&ctx, "big").await.is_empty());

    // (c) Versions under the document limit publish until the packument would pass 1 MiB.
    let mut published = Vec::new();
    let refused = loop {
        let version = format!("1.0.{}", published.len());
        let before = stored(&ctx, "big").await;
        match publish_sized(&ctx, "big", &version, 60 * KIB, 0).await {
            StatusCode::CREATED => published.push(version),
            status => break (status, before, version),
        }
        assert!(published.len() < 40, "the packument limit never applied");
    };
    let (status, before, version) = refused;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{version}");
    assert!(published.len() >= 10, "{published:?}");
    assert_eq!(
        stored(&ctx, "big").await,
        before,
        "{version} was rolled back"
    );
    let resp = send(&ctx.app, Method::GET, "/npm/big", "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let doc: serde_json::Value =
        serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
    let mut listed: Vec<String> = doc["versions"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    listed.sort();
    published.sort();
    assert_eq!(listed, published);

    // (d) An oversized deprecation message.
    assert_eq!(
        deprecate(&ctx, "big", "1.0.0", 65 * KIB).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(deprecate(&ctx, "big", "1.0.0", 10).await, StatusCode::OK);

    // (e) With both limits off the same documents are stored.
    let off = limited(0, 0);
    assert_eq!(
        publish_sized(&off, "big", "1.0.0", 65 * KIB, 65 * KIB).await,
        StatusCode::CREATED
    );
    for i in 1..20 {
        let version = format!("1.0.{i}");
        assert_eq!(
            publish_sized(&off, "big", &version, 60 * KIB, 0).await,
            StatusCode::CREATED,
            "{version}"
        );
    }
    assert_eq!(
        deprecate(&off, "big", "1.0.0", 65 * KIB).await,
        StatusCode::OK
    );
}

/// Review R29: `npm deprecate` keeps both A092 bounds. A message under the document limit is
/// refused when the version document it lands in would pass `npm.max_document_kb`, and a
/// deprecate whose messages would grow the packument past `npm.max_packument_mb` is refused
/// with every version document put back. Clearing the messages is always let through.
#[tokio::test]
async fn a_deprecate_stores_no_document_or_packument_over_its_limit() {
    const KIB: usize = 1024;
    let ctx = limited(64, 1);
    let versions: Vec<String> = (0..20).map(|i| format!("1.0.{i}")).collect();
    for version in &versions {
        assert_eq!(
            publish_sized(&ctx, "dep", version, 40 * KIB, 0).await,
            StatusCode::CREATED,
            "{version}"
        );
    }
    let before = stored(&ctx, "dep").await;
    let deprecate_all = |len: usize| {
        let versions: serde_json::Map<String, serde_json::Value> = versions
            .iter()
            .map(|v| {
                let message = if len == 0 {
                    String::new()
                } else {
                    "d".repeat(len)
                };
                (v.clone(), serde_json::json!({ "deprecated": message }))
            })
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({ "name": "dep", "versions": versions }))
            .unwrap();
        let app = ctx.app.clone();
        async move {
            send(&app, Method::PUT, "/npm/dep", Body::from(body))
                .await
                .status()
        }
    };

    // (a) A 30 KiB message is under the limit, the 70 KiB version document is not.
    assert_eq!(
        deprecate(&ctx, "dep", "1.0.0", 30 * KIB).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(stored(&ctx, "dep").await, before);

    // (b) 20 KiB on each of 20 versions: every document is under 64 KiB, the packument
    // would be past 1 MiB.
    assert_eq!(deprecate_all(20 * KIB).await, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(stored(&ctx, "dep").await, before);

    // (c) The same message on one version fits, and clearing it is let through.
    assert_eq!(
        deprecate(&ctx, "dep", "1.0.0", 20 * KIB).await,
        StatusCode::OK
    );
    assert_ne!(stored(&ctx, "dep").await, before);
    assert_eq!(deprecate_all(0).await, StatusCode::OK);
    let resp = send(&ctx.app, Method::GET, "/npm/dep", "").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let doc: serde_json::Value =
        serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
    assert!(
        doc["versions"]["1.0.0"].get("deprecated").is_none(),
        "{}",
        doc["versions"]["1.0.0"]
    );
}

/// Review R29: a deprecate that fails on storage puts every version document back, so a
/// retry starts from what was committed and its packument bound sees the whole growth.
#[tokio::test]
async fn a_failed_deprecate_puts_its_version_documents_back() {
    let (storage, ops) = crate::test_helpers::op_counting_storage();
    let ctx = crate::test_helpers::create_test_context_with_storage(storage);
    for version in ["1.0.0", "1.0.1"] {
        assert_eq!(
            publish_sized(&ctx, "dep", version, 0, 0).await,
            StatusCode::CREATED
        );
    }
    let before = stored(&ctx, "dep").await;
    let deprecate_both = || {
        let body = serde_json::to_vec(&serde_json::json!({
            "name": "dep",
            "versions": {
                "1.0.0": { "deprecated": "use 2" },
                "1.0.1": { "deprecated": "use 2" },
            },
        }))
        .unwrap();
        send(&ctx.app, Method::PUT, "/npm/dep", Body::from(body))
    };
    // A failed version document put, then a failed packument put.
    for failing in ["1.0.1.json", "metadata.json"] {
        ops.fail_puts_ending(Some(failing));
        assert_eq!(
            deprecate_both().await.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{failing}"
        );
        assert_eq!(stored(&ctx, "dep").await, before, "{failing}");
    }
    ops.fail_puts_ending(None);
    assert_eq!(deprecate_both().await.status(), StatusCode::OK);
    let resp = send(&ctx.app, Method::GET, "/npm/dep", "").await;
    let doc: serde_json::Value =
        serde_json::from_slice(&crate::test_helpers::body_bytes(resp).await).unwrap();
    for version in ["1.0.0", "1.0.1"] {
        assert_eq!(doc["versions"][version]["deprecated"], "use 2", "{doc}");
    }
}

/// Review R29: under a lowered `npm.max_document_kb`, a deprecate that shortens the message of
/// an oversized version document goes through, also when the message alone is over the limit;
/// one that lengthens it is still refused.
#[tokio::test]
async fn a_deprecate_may_shrink_a_document_over_a_lowered_limit() {
    const KIB: usize = 1024;
    let (storage, _) = crate::test_helpers::op_counting_storage();
    let at = |document_kb: u64| {
        crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            move |cfg| cfg.npm.max_document_kb = document_kb,
        )
    };
    let wide = at(128);
    assert_eq!(
        publish_sized(&wide, "dep", "1.0.0", 10 * KIB, 0).await,
        StatusCode::CREATED
    );
    assert_eq!(
        deprecate(&wide, "dep", "1.0.0", 90 * KIB).await,
        StatusCode::OK
    );
    let narrow = at(64);
    assert_eq!(
        deprecate(&narrow, "dep", "1.0.0", 91 * KIB).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        deprecate(&narrow, "dep", "1.0.0", 70 * KIB).await,
        StatusCode::OK
    );
}

/// Review R29: a version document another writer changes while a deprecate runs is neither
/// overwritten nor rolled back by it: the deprecate answers 409 and leaves that write.
#[tokio::test]
async fn a_deprecate_never_overwrites_a_concurrent_write() {
    let (storage, ops) = crate::test_helpers::op_counting_storage();
    let ctx = crate::test_helpers::create_test_context_with_storage(storage);
    for version in ["1.0.0", "1.0.1"] {
        assert_eq!(
            publish_sized(&ctx, "dep", version, 0, 0).await,
            StatusCode::CREATED
        );
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "name": "dep",
        "versions": {
            "1.0.0": { "deprecated": "use 2" },
            "1.0.1": { "deprecated": "use 2" },
        },
    }))
    .unwrap();
    let (first, second) = ("npm/dep/versions/1.0.0.json", "npm/dep/versions/1.0.1.json");
    // The deprecate has written 1.0.0 and waits to write 1.0.1 when the other writer stores
    // both documents.
    ops.hold_next_put(second);
    let app = ctx.app.clone();
    let answer = tokio::spawn(async move {
        send(&app, Method::PUT, "/npm/dep", Body::from(body))
            .await
            .status()
    });
    ops.put_parked().await;
    let theirs = br#"{"name":"dep","version":"1.0.0","dist":{},"deprecated":"theirs"}"#;
    for key in [first, second] {
        ctx.state.storage.put(key, theirs).await.unwrap();
    }
    ops.release_put();
    assert_eq!(answer.await.unwrap(), StatusCode::CONFLICT);
    for key in [first, second] {
        assert_eq!(
            &ctx.state.storage.get(key).await.unwrap()[..],
            theirs,
            "{key}"
        );
    }
}

/// Review R29: a packument over a lowered `npm.max_packument_mb` is stored again only by a
/// deprecate that shrinks it. One that changes nothing (a retry of a deprecate whose rollback
/// could not complete) is refused.
#[tokio::test]
async fn a_deprecate_over_the_packument_limit_must_shrink_it() {
    const KIB: usize = 1024;
    let (storage, _) = crate::test_helpers::op_counting_storage();
    let at = |packument_mb: u64| {
        crate::test_helpers::create_test_context_with_storage_and_config(
            storage.clone(),
            move |cfg| {
                cfg.npm.max_document_kb = 64;
                cfg.npm.max_packument_mb = packument_mb;
            },
        )
    };
    let versions: Vec<String> = (0..20).map(|i| format!("1.0.{i}")).collect();
    let wide = at(2);
    for version in &versions {
        assert_eq!(
            publish_sized(&wide, "dep", version, 40 * KIB, 0).await,
            StatusCode::CREATED
        );
    }
    let deprecate_all = |ctx: &TestContext, len: usize| {
        let messages: serde_json::Map<String, serde_json::Value> = versions
            .iter()
            .map(|v| {
                (
                    v.clone(),
                    serde_json::json!({ "deprecated": "d".repeat(len) }),
                )
            })
            .collect();
        let body = serde_json::to_vec(&serde_json::json!({ "name": "dep", "versions": messages }))
            .unwrap();
        let app = ctx.app.clone();
        async move {
            send(&app, Method::PUT, "/npm/dep", Body::from(body))
                .await
                .status()
        }
    };
    assert_eq!(deprecate_all(&wide, 20 * KIB).await, StatusCode::OK);
    let narrow = at(1);
    assert_eq!(
        deprecate_all(&narrow, 20 * KIB).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(deprecate_all(&narrow, 10 * KIB).await, StatusCode::OK);
}
