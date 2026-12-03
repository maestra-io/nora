//! A stored artifact whose bytes no longer match their pin is answered fail-closed: it is not a
//! cache miss, no upstream is asked, and the stored copy is not replaced by upstream bytes.
use crate::test_helpers::{create_test_context_with_config, send};
use axum::body::Body;
use axum::http::{Method, StatusCode};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

const PATH: &str = "com/corp/app/1.0/app-1.0.jar";

#[tokio::test]
async fn a_stored_artifact_that_fails_its_pin_is_not_replaced_by_the_upstream() {
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"upstream".to_vec()))
        .mount(&upstream)
        .await;
    let uri = upstream.uri();
    let ctx = create_test_context_with_config(move |cfg| {
        cfg.maven.proxies = vec![crate::config::MavenProxyEntry::Simple(uri)];
    });
    let put = send(
        &ctx.app,
        Method::PUT,
        &format!("/maven2/{PATH}"),
        Body::from("operator"),
    )
    .await;
    assert!(put.status().is_success(), "upload: {}", put.status());

    let file = std::path::Path::new(&ctx.state.config.storage.path).join(format!("maven/{PATH}"));
    std::fs::write(&file, b"tampered").unwrap();

    let resp = send(
        &ctx.app,
        Method::GET,
        &format!("/maven2/{PATH}"),
        Body::empty(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    ctx.state
        .cache_writes
        .finish(std::time::Duration::from_secs(5))
        .await;
    assert_eq!(
        upstream.received_requests().await.unwrap_or_default().len(),
        0,
        "no upstream is asked for an artifact whose stored copy fails its pin"
    );
    assert_eq!(
        std::fs::read(&file).unwrap(),
        b"tampered",
        "the stored copy is not replaced"
    );
}
