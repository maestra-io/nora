//! #1356: with files of its own to answer with, `/simple/<name>/` and the download of a cached
//! file answer within one proxy_timeout however the upstreams behave; uv gives up after 30 s.
use crate::test_helpers::{body_bytes, create_test_context_with_config, send_with_headers};
use axum::http::{Method, StatusCode};
use std::time::{Duration, Instant};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CACHED: &str = "six-1.16.0-py2.py3-none-any.whl";

async fn silent() -> MockServer {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&s)
        .await;
    s
}

/// Fork (R2-27, `UpstreamIndex::Failed`): a proxied project's index answers from its stored
/// upstream copy, never from the local files alone (a 5xx without one). A proxy fill stores the
/// copy with the file; here it is past `metadata_ttl = 0`, so every request asks the upstream.
async fn seed_index_copy(ctx: &crate::test_helpers::TestContext) {
    let copy = vec![nora_registry::pypi_files::FileEntry {
        filename: CACHED.to_string(),
        url: Some(format!("https://files.invalid/{CACHED}")),
        ..Default::default()
    }];
    ctx.state
        .storage
        .put(
            &format!("pypi/six/{}", super::UPSTREAM_INDEX_FILE),
            &serde_json::to_vec(&copy).unwrap(),
        )
        .await
        .unwrap();
}

async fn cache_proxied(ctx: &crate::test_helpers::TestContext) {
    ctx.state
        .storage
        .put(&format!("pypi/six/{CACHED}"), b"wheel")
        .await
        .unwrap();
}

#[tokio::test]
async fn a_cached_index_answers_within_one_timeout_when_the_upstream_is_silent() {
    let up = silent().await;
    let uri = up.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.pypi.proxy = Some(uri);
        cfg.pypi.proxy_timeout = 2;
        cfg.pypi.metadata_ttl = 0;
    });
    cache_proxied(&ctx).await;
    seed_index_copy(&ctx).await;
    for accept in ["text/html", "application/vnd.pypi.simple.v1+json"] {
        let start = Instant::now();
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/simple/six/",
            vec![("accept", accept)],
            Vec::new(),
        )
        .await;
        let took = start.elapsed();
        assert_eq!(resp.status(), StatusCode::OK, "{accept}");
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(body.contains(CACHED), "{accept}: {body}");
        assert!(
            took < Duration::from_secs(3),
            "{accept}: answered after {took:?}"
        );
    }
}

/// `cached_index_wait` bounds the wait, not `proxy_timeout`: the default 30 s timeout equals
/// uv's own, so waiting for it would still fail the client.
#[tokio::test]
async fn the_cached_wait_bounds_the_answer_below_proxy_timeout() {
    let up = silent().await;
    let uri = up.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.pypi.proxy = Some(uri);
        cfg.pypi.proxy_timeout = 30;
        cfg.pypi.cached_index_wait = 1;
        cfg.pypi.metadata_ttl = 0;
    });
    cache_proxied(&ctx).await;
    seed_index_copy(&ctx).await;
    let start = Instant::now();
    let resp = send_with_headers(
        &ctx.app,
        Method::GET,
        "/simple/six/",
        vec![("accept", "text/html")],
        Vec::new(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "answered after {:?}",
        start.elapsed()
    );
}

#[test]
fn the_cached_wait_defaults_to_ten_seconds() {
    assert_eq!(crate::config::PypiConfig::default().cached_index_wait, 10);
}

#[tokio::test]
async fn a_silent_mirror_does_not_hold_back_one_that_answers() {
    let a = silent().await;
    let b = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/six/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<html><body><a href=\"https://b.invalid/six-1.17.0-py2.py3-none-any.whl\">six-1.17.0-py2.py3-none-any.whl</a></body></html>",
        ))
        .mount(&b)
        .await;
    let (ua, ub) = (a.uri(), b.uri());
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.pypi.proxies = serde_json::from_value(serde_json::json!([ua, ub])).unwrap();
        cfg.pypi.proxy_timeout = 2;
    });
    cache_proxied(&ctx).await;
    let start = Instant::now();
    let resp = send_with_headers(
        &ctx.app,
        Method::GET,
        "/simple/six/",
        vec![("accept", "text/html")],
        Vec::new(),
    )
    .await;
    let took = start.elapsed();
    let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
    assert!(
        body.contains("six-1.17.0-py2.py3-none-any.whl"),
        "the answering mirror is merged: {body}"
    );
    assert!(took < Duration::from_secs(3), "answered after {took:?}");
}

#[tokio::test]
async fn a_cached_file_with_trusted_dates_downloads_within_one_timeout() {
    let up = silent().await;
    let uri = up.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.pypi.proxy = Some(uri);
        cfg.pypi.proxy_timeout = 2;
        cfg.server.trust_upstream_dates = true;
    });
    cache_proxied(&ctx).await;
    let start = Instant::now();
    let resp = send_with_headers(
        &ctx.app,
        Method::GET,
        &format!("/simple/six/{CACHED}"),
        vec![],
        Vec::new(),
    )
    .await;
    let took = start.elapsed();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(took < Duration::from_secs(3), "downloaded after {took:?}");
}
