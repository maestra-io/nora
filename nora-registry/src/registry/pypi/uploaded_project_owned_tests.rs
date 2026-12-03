//! An upload makes the project NORA's own (variant A): from it on, the index, the dates and the
//! downloads of the name come from the uploaded files only, and a proxy-cache write that was
//! already on its way does not replace an uploaded file.
//!
//! Fork (A101): an upload of a name an upstream lists is a 409, so in these tests the upstream
//! lists the name only after the upload, or no longer by the time of it (`metadata_ttl = 0` and
//! the listing withdrawn once the download asked for the file); B11: an uploaded file is a real
//! archive.
use super::local_index_cost_tests::{upload_body, BOUNDARY};
use crate::test_helpers::{body_bytes, create_test_context_with_config, send_with_headers};
use axum::http::{Method, StatusCode};
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const OPERATOR_WHEEL: &str = "corp_lib-1.0.0-py3-none-any.whl";
const UPSTREAM_WHEEL: &str = "corp_lib-2.0.0-py3-none-any.whl";

/// The operator's wheel: a real archive (B11), built once so every use is the same bytes.
fn operator_wheel() -> &'static [u8] {
    static WHEEL: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    WHEEL.get_or_init(|| {
        super::integration_tests::wheel(
            "corp_lib-1.0.0.dist-info",
            "Metadata-Version: 2.1\nName: corp-lib\nVersion: 1.0.0\n",
        )
    })
}

async fn upload(app: &axum::Router, filename: &str) -> StatusCode {
    let content_type = format!("multipart/form-data; boundary={BOUNDARY}");
    let body = upload_body("corp-lib", "1.0.0", filename, operator_wheel());
    send_with_headers(
        app,
        Method::POST,
        "/simple/",
        vec![("content-type", content_type.as_str())],
        body,
    )
    .await
    .status()
}

/// Wait until the upstream has been asked for `file`: the download has then decided the file
/// is proxied and waits for its bytes (no timing guess).
async fn file_asked(upstream: &MockServer, file: &str) {
    for _ in 0..200 {
        let asked = upstream.received_requests().await.unwrap_or_default();
        if asked.iter().any(|r| r.url.path().ends_with(file)) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the download never asked the upstream for {file}");
}

/// Fork (A101): the upstream stops listing the name, so an upload may claim it.
async fn withdraw_listing(upstream: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/corp-lib/"))
        .respond_with(ResponseTemplate::new(404))
        .with_priority(1)
        .mount(upstream)
        .await;
}

async fn name_requests(upstream: &MockServer) -> usize {
    upstream
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path().contains("corp"))
        .count()
}

/// The measured path (1.4.7-1.4.10): an operator's 1.0.0 and the upstream's 2.0.0 under one
/// name were both listed, and pip installed the upstream's 2.0.0.
#[tokio::test]
async fn an_upload_makes_the_name_own_and_the_upstream_is_no_longer_asked() {
    let upstream = MockServer::start().await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| cfg.pypi.proxy = Some(uri));

    assert_eq!(upload(&ctx.app, OPERATOR_WHEEL).await, StatusCode::OK);
    // Fork (A101): the upstream registers the name after the upload claimed it.
    Mock::given(method("GET"))
        .and(path("/corp-lib/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "<html><body><a href=\"{}/files/{UPSTREAM_WHEEL}\">{UPSTREAM_WHEEL}</a></body></html>",
            "https://upstream.invalid"
        )))
        .mount(&upstream)
        .await;
    let before = name_requests(&upstream).await;

    for accept in ["text/html", "application/vnd.pypi.simple.v1+json"] {
        let resp = send_with_headers(
            &ctx.app,
            Method::GET,
            "/simple/corp-lib/",
            vec![("accept", accept)],
            Vec::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{accept}");
        let body = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(
            body.contains(OPERATOR_WHEEL),
            "{accept}: the uploaded file is listed: {body}"
        );
        assert!(
            !body.contains(UPSTREAM_WHEEL),
            "{accept}: the upstream's file of the same name must not be listed: {body}"
        );
    }
    assert_eq!(
        name_requests(&upstream).await,
        before,
        "after the upload the upstream is not asked for the name"
    );
}

/// A proxy-cache write of another file that started before the upload writes nothing into the
/// project once it is hosted (the cache re-reads ownership under the lock).
#[tokio::test]
async fn a_cache_write_in_flight_writes_nothing_into_a_project_an_upload_claimed() {
    let other = "corp_lib-0.9.0-py3-none-any.whl";
    let upstream = MockServer::start().await;
    let file_url = format!("{}/files/{other}", upstream.uri());
    Mock::given(method("GET"))
        .and(path("/corp-lib/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "<html><body><a href=\"{file_url}\">{other}</a></body></html>"
        )))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/files/{other}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(b"upstream".to_vec())
                .set_delay(Duration::from_millis(800)),
        )
        .mount(&upstream)
        .await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.pypi.proxy = Some(uri);
        cfg.pypi.metadata_ttl = 0;
    });

    let app = ctx.app.clone();
    let get = tokio::spawn(async move {
        send_with_headers(
            &app,
            Method::GET,
            &format!("/simple/corp-lib/{other}"),
            vec![],
            Vec::new(),
        )
        .await
        .status()
    });
    file_asked(&upstream, other).await;
    withdraw_listing(&upstream).await;
    assert_eq!(upload(&ctx.app, OPERATOR_WHEEL).await, StatusCode::OK);
    let _ = get.await.unwrap();
    ctx.state.cache_writes.finish(Duration::from_secs(5)).await;

    assert!(
        ctx.state
            .storage
            .stat(&format!("pypi/corp-lib/{other}"))
            .await
            .is_none(),
        "the cache wrote an upstream file into a project the upload made hosted"
    );
}

/// A proxy-cache write that started before the upload must not land on the uploaded file.
#[tokio::test]
async fn a_cache_write_in_flight_does_not_replace_an_uploaded_file() {
    let upstream = MockServer::start().await;
    let file_url = format!("{}/files/{OPERATOR_WHEEL}", upstream.uri());
    Mock::given(method("GET"))
        .and(path("/corp-lib/"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "<html><body><a href=\"{file_url}\">{OPERATOR_WHEEL}</a></body></html>"
        )))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/files/{OPERATOR_WHEEL}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(b"upstream".to_vec())
                .set_delay(Duration::from_millis(800)),
        )
        .mount(&upstream)
        .await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.pypi.proxy = Some(uri);
        cfg.pypi.metadata_ttl = 0;
    });

    let app = ctx.app.clone();
    let get = tokio::spawn(async move {
        send_with_headers(
            &app,
            Method::GET,
            &format!("/simple/corp-lib/{OPERATOR_WHEEL}"),
            vec![],
            Vec::new(),
        )
        .await
        .status()
    });
    // The download has decided the file is proxied and waits for the upstream's bytes.
    file_asked(&upstream, OPERATOR_WHEEL).await;
    withdraw_listing(&upstream).await;
    assert_eq!(upload(&ctx.app, OPERATOR_WHEEL).await, StatusCode::OK);
    let _ = get.await.unwrap();
    ctx.state.cache_writes.finish(Duration::from_secs(5)).await;

    let stored = ctx
        .state
        .storage
        .get(&format!("pypi/corp-lib/{OPERATOR_WHEEL}"))
        .await
        .unwrap();
    assert_eq!(
        &stored[..],
        operator_wheel(),
        "the late proxy-cache write replaced the uploaded file"
    );
}
