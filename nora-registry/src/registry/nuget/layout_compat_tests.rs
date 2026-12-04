// Copyright (c) 2026 The Nora Authors
// SPDX-License-Identifier: MIT

//! Maestra (upstream sync 1.4.10, #1210): the NuGet keys production holds, in the fork's layout,
//! give the same answers on this code as before the merge. Upstream 1.4.10 moves `nora import`
//! under `nuget/hosted/<id>/<version>/`, which is the pushed feed's blob dir here; the fork keeps
//! its own layout (`nuget/hosted/<id>/<version>/` = pushed blobs owned by
//! `nuget/hosted-meta/<id>.json`; imports under the flat-container keys with
//! `nuget/hosted/<id>/<version>.json` records and the `imported` marker; the proxy cache under
//! `nuget/flatcontainer/`). The expected transcript was taken on the tree before the merge
//! (b8450239) and differs only where marked #1210, the one change taken from upstream: the exact
//! id of an imported package is answered from its records and not sent to a search host.

use super::hosted::test_support::{multipart, nupkg};
use crate::test_helpers::{body_bytes, create_test_context_with_config, send, send_with_headers};
use axum::http::Method;
use serde_json::Value;
use sha2::Digest;
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, ResponseTemplate};

fn nuspec(id: &str, version: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>{id}</id><version>{version}</version><authors>t</authors><description>d</description></metadata></package>"#
    )
}

fn sha(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What a client sees of a response: the status and the part of the body that is the answer
/// (versions, ids, a digest of a package), never the base URL.
async fn answer(app: &axum::Router, uri: &str) -> String {
    let resp = send(app, Method::GET, uri, "").await;
    let status = resp.status().as_u16();
    let raw = body_bytes(resp).await.to_vec();
    let gz = raw.starts_with(&[0x1f, 0x8b]);
    let raw = if gz {
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&raw[..]), &mut out).unwrap();
        out
    } else {
        raw
    };
    let body = match serde_json::from_slice::<Value>(&raw) {
        Ok(doc) if doc.get("versions").is_some() => doc["versions"].to_string(),
        Ok(doc) if doc.get("items").is_some() => {
            let mut versions: Vec<String> = doc["items"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|page| page["items"].as_array().cloned().unwrap_or_default())
                .filter_map(|leaf| leaf["catalogEntry"]["version"].as_str().map(str::to_string))
                .collect();
            versions.sort();
            format!("registration {versions:?}")
        }
        Ok(doc) if doc.get("data").is_some() => {
            let data: Vec<String> = doc["data"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| match e.as_str() {
                    Some(s) => s.to_string(),
                    None => format!("{}@{}", e["id"].as_str().unwrap_or(""), e["version"]),
                })
                .collect();
            format!("data {data:?}")
        }
        Ok(doc) if doc.get("catalogEntry").is_some() => {
            format!("leaf listed={}", doc["catalogEntry"]["listed"])
        }
        Ok(doc) if doc.get("resources").is_some() => "service index".to_string(),
        _ if raw.starts_with(b"PK") => format!("nupkg {}", sha(&raw)),
        _ if raw.starts_with(b"<?xml") => format!("nuspec {}", sha(&raw)),
        _ => format!("{} bytes", raw.len()),
    };
    format!("{status} {uri} -> {body}")
}

async fn push(app: &axum::Router, pkg: &[u8]) -> String {
    let (ct, body) = multipart(pkg);
    let status = send_with_headers(
        app,
        Method::PUT,
        "/nuget/v3/package/",
        vec![("content-type", ct.as_str())],
        body,
    )
    .await
    .status();
    format!("{} push", status.as_u16())
}

#[tokio::test]
async fn the_fork_layout_answers_as_before() {
    let upstream = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(404))
        .mount(&upstream)
        .await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.nuget.enabled = true;
        cfg.nuget.proxy = Some(uri.clone());
        cfg.nuget.search_service = format!("{uri}/query");
        cfg.nuget.autocomplete = format!("{uri}/autocomplete");
    });
    let storage = &ctx.state.storage;
    let put = |key: String, data: Vec<u8>| async move { storage.put(&key, &data).await.unwrap() };

    // The pushed feed: blobs under nuget/hosted/<id>/<version>/, the state document in
    // nuget/hosted-meta/, as `store` writes them.
    let pushed_100 = nupkg("Maestra.Pushed", "1.0.0", "");
    let mut doc_versions = Vec::new();
    for (version, listed) in [("1.0.0", true), ("1.1.0", false)] {
        let pkg = nupkg("Maestra.Pushed", version, "");
        let dir = format!("nuget/hosted/maestra.pushed/{version}");
        doc_versions.push(serde_json::json!({
            "version": version, "listed": listed, "published": "2026-01-01T00:00:00Z",
            "semver2": false, "packageSize": pkg.len(), "authors": "t", "description": "d"
        }));
        put(format!("{dir}/maestra.pushed.{version}.nupkg"), pkg).await;
        put(
            format!("{dir}/maestra.pushed.nuspec"),
            nuspec("Maestra.Pushed", version).into_bytes(),
        )
        .await;
    }
    put(
        "nuget/hosted-meta/maestra.pushed.json".into(),
        serde_json::to_vec(&serde_json::json!({"id": "Maestra.Pushed", "versions": doc_versions}))
            .unwrap(),
    )
    .await;

    // `nora import` (before 1.4.10 and in the fork): the flat-container keys, a record per
    // version beside the marker.
    let imported = nupkg("Corp.Imported", "2.0.0", "");
    put(
        "nuget/flatcontainer/corp.imported/2.0.0/corp.imported.2.0.0.nupkg".into(),
        imported.clone(),
    )
    .await;
    put(
        "nuget/flatcontainer/corp.imported/2.0.0/corp.imported.nuspec".into(),
        nuspec("Corp.Imported", "2.0.0").into_bytes(),
    )
    .await;
    put("nuget/hosted/corp.imported/imported".into(), Vec::new()).await;
    put(
        "nuget/hosted/corp.imported/2.0.0.json".into(),
        br#"{"id":"Corp.Imported","version":"2.0.0","authors":"t","description":"d"}"#.to_vec(),
    )
    .await;

    // The proxy cache.
    let proxied = nupkg("Public.Lib", "3.0.0", "");
    put(
        "nuget/flatcontainer/public.lib/3.0.0/public.lib.3.0.0.nupkg".into(),
        proxied.clone(),
    )
    .await;
    ctx.state.repo_index.invalidate("nuget");

    let app = &ctx.app;
    let mut got = Vec::new();
    for path in [
        "/nuget/v3/index.json",
        "/nuget/v3/flatcontainer/maestra.pushed/index.json",
        "/nuget/v3/flatcontainer/maestra.pushed/1.0.0/maestra.pushed.1.0.0.nupkg",
        "/nuget/v3/flatcontainer/maestra.pushed/1.1.0/maestra.pushed.nuspec",
        "/nuget/v3/registration/maestra.pushed/index.json",
        "/nuget/v3/registration/maestra.pushed/1.1.0.json",
        "/nuget/v3/flatcontainer/corp.imported/index.json",
        "/nuget/v3/flatcontainer/corp.imported/2.0.0/corp.imported.2.0.0.nupkg",
        "/nuget/v3/flatcontainer/corp.imported/2.0.0/corp.imported.nuspec",
        "/nuget/v3/flatcontainer/corp.imported/9.9.9/corp.imported.9.9.9.nupkg",
        "/nuget/v3/registration/corp.imported/index.json",
        "/nuget/v3/flatcontainer/public.lib/3.0.0/public.lib.3.0.0.nupkg",
        "/nuget/v3/query?q=maestra.pushed",
        "/nuget/v3/autocomplete?id=maestra.pushed",
        "/nuget/v3/query?q=corp.imported",
        "/nuget/v3/autocomplete?id=corp.imported",
    ] {
        got.push(answer(app, path).await);
    }
    // Pushes onto the same keys: an identical re-push, other bytes under a taken version, a new
    // version, and the first push of the imported id (its imported version is carried over).
    got.push(push(app, &pushed_100).await);
    got.push(
        push(
            app,
            &nupkg("Maestra.Pushed", "1.0.0", "<title>other</title>"),
        )
        .await,
    );
    got.push(push(app, &nupkg("Maestra.Pushed", "1.2.0", "")).await);
    got.push(push(app, &nupkg("Corp.Imported", "3.0.0", "")).await);
    for path in [
        "/nuget/v3/flatcontainer/maestra.pushed/index.json",
        "/nuget/v3/flatcontainer/corp.imported/index.json",
        "/nuget/v3/registration/corp.imported/index.json",
        "/nuget/v3/flatcontainer/corp.imported/2.0.0/corp.imported.2.0.0.nupkg",
    ] {
        got.push(answer(app, path).await);
    }

    let digest = |b: &[u8]| sha(b);
    let want = vec![
        "200 /nuget/v3/index.json -> service index".to_string(),
        r#"200 /nuget/v3/flatcontainer/maestra.pushed/index.json -> ["1.0.0","1.1.0"]"#.into(),
        format!(
            "200 /nuget/v3/flatcontainer/maestra.pushed/1.0.0/maestra.pushed.1.0.0.nupkg -> nupkg {}",
            digest(&pushed_100)
        ),
        format!(
            "200 /nuget/v3/flatcontainer/maestra.pushed/1.1.0/maestra.pushed.nuspec -> nuspec {}",
            digest(nuspec("Maestra.Pushed", "1.1.0").as_bytes())
        ),
        r#"200 /nuget/v3/registration/maestra.pushed/index.json -> registration ["1.0.0", "1.1.0"]"#
            .into(),
        "200 /nuget/v3/registration/maestra.pushed/1.1.0.json -> leaf listed=false".into(),
        r#"200 /nuget/v3/flatcontainer/corp.imported/index.json -> ["2.0.0"]"#.into(),
        format!(
            "200 /nuget/v3/flatcontainer/corp.imported/2.0.0/corp.imported.2.0.0.nupkg -> nupkg {}",
            digest(&imported)
        ),
        format!(
            "200 /nuget/v3/flatcontainer/corp.imported/2.0.0/corp.imported.nuspec -> nuspec {}",
            digest(nuspec("Corp.Imported", "2.0.0").as_bytes())
        ),
        "404 /nuget/v3/flatcontainer/corp.imported/9.9.9/corp.imported.9.9.9.nupkg -> 0 bytes"
            .into(),
        r#"200 /nuget/v3/registration/corp.imported/index.json -> registration ["2.0.0"]"#.into(),
        format!(
            "200 /nuget/v3/flatcontainer/public.lib/3.0.0/public.lib.3.0.0.nupkg -> nupkg {}",
            digest(&proxied)
        ),
        r#"200 /nuget/v3/query?q=maestra.pushed -> data ["Maestra.Pushed@\"1.0.0\""]"#.into(),
        r#"200 /nuget/v3/autocomplete?id=maestra.pushed -> data ["1.0.0"]"#.into(),
        // The same answer as before; #1210: the search host is no longer asked (below).
        r#"200 /nuget/v3/query?q=corp.imported -> data []"#.into(),
        // #1210: the imported versions from its records (before: the search host's answer,
        // here none).
        r#"200 /nuget/v3/autocomplete?id=corp.imported -> data ["2.0.0"]"#.into(),
        "200 push".into(),
        "409 push".into(),
        "201 push".into(),
        "201 push".into(),
        r#"200 /nuget/v3/flatcontainer/maestra.pushed/index.json -> ["1.0.0","1.1.0","1.2.0"]"#
            .into(),
        r#"200 /nuget/v3/flatcontainer/corp.imported/index.json -> ["2.0.0","3.0.0"]"#.into(),
        r#"200 /nuget/v3/registration/corp.imported/index.json -> registration ["2.0.0", "3.0.0"]"#
            .into(),
        format!(
            "200 /nuget/v3/flatcontainer/corp.imported/2.0.0/corp.imported.2.0.0.nupkg -> nupkg {}",
            digest(&imported)
        ),
    ];
    assert_eq!(got, want);

    // Nothing in upstream 1.4.10's import layout was written, and no id NORA holds was asked of
    // the upstream.
    let records: Vec<String> = storage
        .list("nuget/hosted/")
        .await
        .unwrap()
        .into_iter()
        .filter(|k| k.ends_with("/record.json"))
        .collect();
    assert!(records.is_empty(), "{records:?}");
    let asked: Vec<String> = upstream
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.to_string().to_lowercase())
        .filter(|u| u.contains("maestra.pushed") || u.contains("corp.imported"))
        .collect();
    assert!(asked.is_empty(), "{asked:?}");
}

/// The keys are told apart by shape alone, never by guessing: a `<version>.json` beside the
/// `imported` marker is an import record, a `<version>/` dir is the pushed feed's (owned by its
/// state document), and nothing in either is a record of upstream 1.4.10's layout.
#[test]
fn a_pushed_blob_dir_is_no_import_record() {
    let v = super::imported::Versions::from_listing([
        "1.0.0/maestra.pushed.1.0.0.nupkg",
        "1.0.0/maestra.pushed.nuspec",
        "1.0.0/record.json",
    ]);
    assert!(!v.hosted());
    let v = super::imported::Versions::from_listing(["imported", "2.0.0.json"]);
    assert!(v.hosted());
    assert_eq!(v.listed(), ["2.0.0".to_string()]);
}
