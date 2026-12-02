// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Audit A099: the cold-miss go zip, cargo crate, gem file, ansible tarball and terraform
//! provider and module archives (review R61: and the deb and rpm pull-through package) go
//! through the spool under single-flight, as Maven's artifacts do: a body over `stream_threshold_mb` is spooled, served whole and still held by the
//! quarantine by its digest.

use crate::config::{Config, RepoProxyEntry};
use crate::digest_quarantine::QuarantineMode;
use crate::test_helpers::{body_bytes, create_test_context_with_config, send};
use axum::http::{Method, StatusCode};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Over the 1 MiB spool threshold the tests set. Opens as gzip: a terraform
/// module source must look like an archive. No two neighbouring bytes are equal, so a range
/// served from the wrong offset shows.
fn big() -> Vec<u8> {
    let mut body: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    body[..2].copy_from_slice(&[0x1f, 0x8b]);
    body
}

/// An upstream serving `body` at `at` only.
async fn upstream(at: &str, body: Vec<u8>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;
    server
}

/// One format's cold miss: where the upstream has the artifact, the NORA request for it, the
/// key it is cached at, the config pointing the format at upstream `uri`, and a storage entry
/// naming that URL.
struct Case {
    upstream: &'static str,
    request: &'static str,
    key: &'static str,
    configure: fn(&mut Config, String),
    seed: Option<(&'static str, fn(&str) -> String)>,
    /// A cache hit answers a `Range` request with a 206.
    ranged: bool,
}

const CASES: &[Case] = &[
    Case {
        upstream: "/example.com/big/@v/v1.0.0.zip",
        request: "/go/example.com/big/@v/v1.0.0.zip",
        key: "go/example.com/big/@v/v1.0.0.zip",
        configure: |c, uri| c.go.proxy = Some(uri),
        seed: None,
        ranged: true,
    },
    Case {
        upstream: "/api/v1/crates/big/1.0.0/download",
        request: "/cargo/api/v1/crates/big/1.0.0/download",
        key: "cargo/big/1.0.0/big-1.0.0.crate",
        configure: |c, uri| c.cargo.proxy = Some(uri),
        seed: None,
        ranged: true,
    },
    Case {
        upstream: "/gems/big-1.0.0.gem",
        request: "/gems/gems/big-1.0.0.gem",
        key: "gems/gems/big-1.0.0.gem",
        configure: |c, uri| {
            c.gems.enabled = true;
            c.gems.proxy = Some(uri);
        },
        seed: None,
        ranged: true,
    },
    Case {
        upstream: "/download/acme-big-1.0.0.tar.gz",
        request: "/ansible/download/acme-big-1.0.0.tar.gz",
        key: "ansible/download/acme-big-1.0.0.tar.gz",
        configure: |c, uri| {
            c.ansible.enabled = true;
            c.ansible.proxy = Some(uri);
        },
        seed: None,
        ranged: true,
    },
    Case {
        // Named as requested: a provider file is fetched only under the name its metadata gives (#1248).
        upstream: "/big/terraform-provider-big_1.0.0_linux_amd64.zip",
        request:
            "/terraform/v1/providers/download/acme/big/1.0.0/terraform-provider-big_1.0.0_linux_amd64.zip",
        key: "terraform/download/acme/big/1.0.0/terraform-provider-big_1.0.0_linux_amd64.zip",
        configure: |c, uri| {
            c.terraform.enabled = true;
            c.terraform.proxy = Some(uri);
        },
        seed: Some((
            "terraform/providers/acme/big/1.0.0/linux_amd64.json",
            |uri| serde_json::json!({ "_nora_upstream_url": format!("{uri}/big/terraform-provider-big_1.0.0_linux_amd64.zip") }).to_string(),
        )),
        ranged: true,
    },
    Case {
        upstream: "/m.tar.gz",
        request: "/terraform/v1/modules/download/acme/big/aws/1.0.0/source",
        key: "terraform/modules/acme/big/aws/1.0.0/source.tar.gz",
        configure: |c, uri| {
            c.terraform.enabled = true;
            c.terraform.proxy = Some(uri);
        },
        seed: Some((
            "terraform/modules/acme/big/aws/1.0.0/_source_url",
            |uri| format!("{uri}/m.tar.gz"),
        )),
        ranged: true,
    },
    #[cfg(feature = "deb")]
    DEB,
    #[cfg(feature = "rpm")]
    Case {
        upstream: "/Packages/b/big-1.0-1.x86_64.rpm",
        request: "/rpm/fedora/Packages/b/big-1.0-1.x86_64.rpm",
        key: "rpm/fedora/Packages/b/big-1.0-1.x86_64.rpm",
        configure: |c, uri| {
            c.rpm.enabled = true;
            c.rpm.proxies.insert("fedora".into(), RepoProxyEntry::Simple(uri));
        },
        seed: None,
        ranged: false,
    },
];

/// A pool file of a per-repo deb pull-through proxy.
#[cfg(feature = "deb")]
const DEB: Case = Case {
    upstream: "/pool/main/b/big/big_1.0_amd64.deb",
    request: "/deb/debian/pool/main/b/big/big_1.0_amd64.deb",
    key: "deb/debian/pool/main/b/big/big_1.0_amd64.deb",
    configure: |c, uri| {
        c.deb.enabled = true;
        c.deb
            .proxies
            .insert("debian".into(), RepoProxyEntry::Simple(uri));
    },
    seed: None,
    ranged: false,
};

/// Every format: an artifact over the spool threshold is spooled, served whole with its length
/// and cached under quarantine `off`, and held by its digest under `enforce`. Before, it was
/// read whole into memory and never reached the spool.
#[tokio::test]
async fn artifacts_over_the_threshold_are_spooled_and_still_quarantined() {
    let big = big();
    for case in CASES {
        let server = upstream(case.upstream, big.clone()).await;
        for (mode, want) in [
            (QuarantineMode::Off, StatusCode::OK),
            (QuarantineMode::Enforce, StatusCode::FORBIDDEN),
        ] {
            let (uri, configure) = (server.uri(), case.configure);
            let ctx = create_test_context_with_config(move |c| {
                c.server.stream_threshold_mb = 1;
                c.curation.quarantine = Some(mode);
                c.curation.quarantine_ttl = Some("3d".to_string());
                configure(c, uri);
            });
            if let Some((key, value)) = case.seed {
                let value = value(&server.uri());
                ctx.state.storage.put(key, value.as_bytes()).await.unwrap();
            }
            let holders = ctx.state.storage.holders();
            let resp = send(&ctx.app, Method::GET, case.request, "").await;
            assert_eq!(resp.status(), want, "{} {want}", case.request);
            if want == StatusCode::OK {
                let len = resp.headers().get("content-length").cloned();
                assert_eq!(len, Some(big.len().into()), "{}", case.request);
                assert!(body_bytes(resp).await[..] == big[..], "{}", case.request);
                crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
                let cached = ctx.state.storage.get(case.key).await.unwrap();
                assert!(cached[..] == big[..], "{} cached", case.request);
            }
            let spool = ctx.state.spool.dir(crate::registry::PROXY_SPOOL_SUBDIR);
            assert!(spool.is_dir(), "{} went through the spool", case.request);
        }
    }
}

/// Concurrent cold misses of one go zip make one upstream request, and each gets the whole body.
#[tokio::test]
async fn concurrent_misses_of_a_go_zip_share_one_upstream_fetch() {
    let big = big();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/example.com/big/@v/v1.0.0.zip"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(big.clone())
                .set_delay(std::time::Duration::from_millis(300)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |c| {
        c.server.stream_threshold_mb = 1;
        c.go.proxy = Some(uri);
    });
    let get = || {
        send(
            &ctx.app,
            Method::GET,
            "/go/example.com/big/@v/v1.0.0.zip",
            "",
        )
    };
    let answers = futures::future::join_all([get(), get(), get()]).await;
    for resp in answers {
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_bytes(resp).await[..] == big[..]);
    }
    server.verify().await;
}

/// review R61: concurrent cold misses of one deb pool file make one upstream request, and each
/// gets the whole body.
#[cfg(feature = "deb")]
#[tokio::test]
async fn concurrent_misses_of_a_deb_pool_file_share_one_upstream_fetch() {
    let big = big();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(DEB.upstream))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(big.clone())
                .set_delay(std::time::Duration::from_millis(300)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |c| {
        c.server.stream_threshold_mb = 1;
        (DEB.configure)(c, uri);
    });
    let get = || send(&ctx.app, Method::GET, DEB.request, "");
    let answers = futures::future::join_all([get(), get(), get()]).await;
    for resp in answers {
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(body_bytes(resp).await[..] == big[..]);
    }
    server.verify().await;
}

/// A context for `case` over `storage` (a fresh one when `None`), its upstream at `uri`, with
/// 1 MiB as both the stream threshold and the buffer cap and the quarantine in `mode`.
fn context(
    case: &Case,
    uri: String,
    storage: Option<crate::storage::Storage>,
    mode: QuarantineMode,
) -> crate::test_helpers::TestContext {
    let configure = case.configure;
    let config = move |c: &mut Config| {
        c.server.stream_threshold_mb = 1;
        c.server.proxy_max_buffered_mb = 1;
        c.curation.quarantine = Some(mode);
        c.curation.quarantine_ttl = Some("3d".to_string());
        configure(c, uri);
    };
    match storage {
        Some(storage) => {
            crate::test_helpers::create_test_context_with_storage_and_config(storage, config)
        }
        None => create_test_context_with_config(config),
    }
}

/// `case`'s artifact (`big()`) fetched once through a fresh context and cached.
async fn cached(case: &Case, server: &MockServer) -> crate::test_helpers::TestContext {
    let ctx = context(case, server.uri(), None, QuarantineMode::Off);
    if let Some((key, value)) = case.seed {
        let value = value(&server.uri());
        ctx.state.storage.put(key, value.as_bytes()).await.unwrap();
    }
    let holders = ctx.state.storage.holders();
    let resp = send(&ctx.app, Method::GET, case.request, "").await;
    assert_eq!(resp.status(), StatusCode::OK, "{}", case.request);
    assert!(body_bytes(resp).await[..] == big()[..], "{}", case.request);
    crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
    ctx
}

/// Review R71, every format: an artifact over `proxy_max_buffered_mb` is cached, and a cache hit
/// over `stream_threshold_mb` is served from an open reader, never read whole: its body has no
/// exact size until it is read, it carries its length, and the upstream is asked once. The
/// quarantine still judges the hit by its digest. Before, a hit read the copy whole (so a copy
/// over the buffer cap was never cached and was fetched again on every miss).
#[tokio::test]
async fn cache_hits_over_the_threshold_are_streamed_and_still_quarantined() {
    use axum::body::HttpBody as _;
    let big = big();
    for case in CASES {
        let server = upstream(case.upstream, big.clone()).await;
        let ctx = cached(case, &server).await;
        let resp = send(&ctx.app, Method::GET, case.request, "").await;
        assert_eq!(resp.status(), StatusCode::OK, "{} hit", case.request);
        assert_eq!(
            resp.body().size_hint().exact(),
            None,
            "{} streamed",
            case.request
        );
        let len = resp.headers().get("content-length").cloned();
        assert_eq!(len, Some(big.len().into()), "{}", case.request);
        assert!(
            body_bytes(resp).await[..] == big[..],
            "{} hit",
            case.request
        );

        let enforce = context(
            case,
            server.uri(),
            Some(ctx.state.storage.clone()),
            QuarantineMode::Enforce,
        );
        let resp = send(&enforce.app, Method::GET, case.request, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "{} held",
            case.request
        );
        // Both answers came from the cache: the held one too was a hit, not a refetch.
        let asked = server.received_requests().await.unwrap();
        let fetches = asked.iter().filter(|r| r.url.path() == case.upstream);
        assert_eq!(fetches.count(), 1, "{}: no refetch", case.request);
    }
}

/// Review R71: a `Range` request on a streamed cache hit is a 206 of those bytes, for every
/// format whose cache hit resumes.
#[tokio::test]
async fn a_range_on_a_streamed_cache_hit_is_served() {
    let big = big();
    for case in CASES.iter().filter(|case| case.ranged) {
        let server = upstream(case.upstream, big.clone()).await;
        let ctx = cached(case, &server).await;
        let range = vec![("range", "bytes=2000000-2000009")];
        let resp =
            crate::test_helpers::send_with_headers(&ctx.app, Method::GET, case.request, range, "")
                .await;
        assert_eq!(
            resp.status(),
            StatusCode::PARTIAL_CONTENT,
            "{}",
            case.request
        );
        let content_range = format!("bytes 2000000-2000009/{}", big.len());
        assert_eq!(
            resp.headers().get("content-range").unwrap(),
            content_range.as_str(),
            "{}",
            case.request
        );
        assert!(
            body_bytes(resp).await[..] == big[2_000_000..2_000_010],
            "{}",
            case.request
        );
    }
}

/// Review R71: a streamed cache hit whose stored bytes no longer match the pin is cut off before
/// its end, never served whole. A deb or rpm copy (a pull-through repository holds nothing
/// else) is dropped, so the next request fetches it again; any other copy is kept for an
/// operator to restore.
#[tokio::test]
async fn a_streamed_cache_hit_failing_its_pin_is_cut_off() {
    for case in CASES {
        let server = upstream(case.upstream, big()).await;
        let ctx = cached(case, &server).await;
        let mut rotten = big();
        rotten[2_000_000] ^= 0xff;
        let stored = std::path::Path::new(&ctx.state.config.storage.path).join(case.key);
        std::fs::write(stored, &rotten).unwrap();
        let holders = ctx.state.storage.holders();
        let resp = send(&ctx.app, Method::GET, case.request, "").await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{}: headers go out first",
            case.request
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
        assert!(body.is_err(), "{}: cut off", case.request);
        crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
        let pull_through = case.key.starts_with("deb/") || case.key.starts_with("rpm/");
        let kept = ctx.state.storage.stat(case.key).await.is_some();
        assert_eq!(kept, !pull_through, "{}: dropped or kept", case.request);
    }
}

/// Review R71: a `Range` of the whole of a streamed hit is answered with the 200 checked
/// against the pin, so a copy failing it is cut off there too.
#[tokio::test]
async fn a_whole_range_of_a_streamed_hit_is_checked_against_the_pin() {
    let case = &CASES[0];
    let server = upstream(case.upstream, big()).await;
    let ctx = cached(case, &server).await;
    let whole = || vec![("range", "bytes=0-")];
    let resp =
        crate::test_helpers::send_with_headers(&ctx.app, Method::GET, case.request, whole(), "")
            .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_bytes(resp).await[..] == big()[..]);

    let mut rotten = big();
    rotten[2_000_000] ^= 0xff;
    let stored = std::path::Path::new(&ctx.state.config.storage.path).join(case.key);
    std::fs::write(stored, &rotten).unwrap();
    let resp =
        crate::test_helpers::send_with_headers(&ctx.app, Method::GET, case.request, whole(), "")
            .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
    assert!(body.is_err(), "cut off");
}

/// Cold misses of one crate under two spellings do not share a flight: the upstream answers
/// `Inflector` and refuses `inflector`, and `Inflector` is served, within a bound, while the
/// refused spelling's fetch is still in flight. Sharing that flight, it would wait for it and
/// get its 404.
#[tokio::test]
async fn crate_spellings_do_not_share_an_upstream_fetch() {
    let server = MockServer::start().await;
    // Signals once the refused spelling's fetch reached the upstream, then holds its answer.
    let asked = std::sync::Arc::new(tokio::sync::Notify::new());
    let signal = std::sync::Arc::clone(&asked);
    Mock::given(method("GET"))
        .and(path("/api/v1/crates/inflector/1.0.0/download"))
        .respond_with(move |_: &wiremock::Request| {
            signal.notify_one();
            ResponseTemplate::new(404).set_delay(std::time::Duration::from_secs(5))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/crates/Inflector/1.0.0/download"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"crate".to_vec()))
        .mount(&server)
        .await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |c| {
        c.cargo.proxy = Some(uri);
        // Outlasts the held 404, so the refused fetch ends in it rather than a timeout.
        c.cargo.proxy_timeout = 30;
    });
    let app = ctx.app.clone();
    let lower = tokio::spawn(async move {
        send(
            &app,
            Method::GET,
            "/cargo/api/v1/crates/inflector/1.0.0/download",
            "",
        )
        .await
        .status()
    });
    // Started only once the `inflector` fetch is in flight, so a shared flight would join it.
    tokio::time::timeout(std::time::Duration::from_secs(10), asked.notified())
        .await
        .expect("the inflector fetch reached the upstream");
    let upper = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send(
            &ctx.app,
            Method::GET,
            "/cargo/api/v1/crates/Inflector/1.0.0/download",
            "",
        ),
    )
    .await
    .expect("Inflector did not wait for the inflector fetch");
    assert!(!lower.is_finished(), "the two fetches overlapped");
    assert_eq!(upper.status(), StatusCode::OK);
    assert_eq!(&body_bytes(upper).await[..], b"crate");
    assert_eq!(lower.await.unwrap(), StatusCode::NOT_FOUND);
}

/// A Terraform provider file whose download URL changed while a fetch of the old one is in
/// flight is fetched from the new URL: the two requests do not share a flight, so the old
/// URL's answer is neither served for the new one nor cached as it.
#[tokio::test]
async fn terraform_downloads_of_another_url_do_not_share_an_upstream_fetch() {
    let server = MockServer::start().await;
    let asked = std::sync::Arc::new(tokio::sync::Notify::new());
    let signal = std::sync::Arc::clone(&asked);
    Mock::given(method("GET"))
        .and(path("/old/terraform-provider-big_1.0.0_linux_amd64.zip"))
        .respond_with(move |_: &wiremock::Request| {
            signal.notify_one();
            ResponseTemplate::new(404).set_delay(std::time::Duration::from_secs(5))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/new/terraform-provider-big_1.0.0_linux_amd64.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"new".to_vec()))
        .mount(&server)
        .await;
    let uri = server.uri();
    let ctx = create_test_context_with_config(move |c| {
        c.terraform.enabled = true;
        c.terraform.proxy = Some(uri);
        // Outlasts the held 404, so the old URL's fetch ends in it rather than a timeout.
        c.terraform.proxy_timeout_dl = 30;
    });
    let meta = "terraform/providers/acme/big/1.0.0/linux_amd64.json";
    let seed = |file: &str| {
        serde_json::json!({ "_nora_upstream_url": format!("{}/{file}", server.uri()) }).to_string()
    };
    let request =
        "/terraform/v1/providers/download/acme/big/1.0.0/terraform-provider-big_1.0.0_linux_amd64.zip";
    ctx.state
        .storage
        .put(
            meta,
            seed("old/terraform-provider-big_1.0.0_linux_amd64.zip").as_bytes(),
        )
        .await
        .unwrap();
    let app = ctx.app.clone();
    let old = tokio::spawn(async move { send(&app, Method::GET, request, "").await.status() });
    tokio::time::timeout(std::time::Duration::from_secs(10), asked.notified())
        .await
        .expect("the old URL's fetch reached the upstream");
    ctx.state
        .storage
        .put(
            meta,
            seed("new/terraform-provider-big_1.0.0_linux_amd64.zip").as_bytes(),
        )
        .await
        .unwrap();
    let new = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send(&ctx.app, Method::GET, request, ""),
    )
    .await
    .expect("the new URL did not wait for the old one's fetch");
    assert!(!old.is_finished(), "the two fetches overlapped");
    assert_eq!(new.status(), StatusCode::OK);
    assert_eq!(&body_bytes(new).await[..], b"new");
    assert_eq!(old.await.unwrap(), StatusCode::NOT_FOUND);
}

/// An upstream that answers a zip with `Content-Length: declared` and never sends the body.
async fn stalled_zip_upstream(declared: u64) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let uri = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = [0u8; 4096];
                let _ = conn.read(&mut request).await;
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n");
                let _ = conn.write_all(head.as_bytes()).await;
                // The body never comes; the connection stays open.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    uri
}

/// A go zip declared over `go.max_zip_size` is the 413 its limit is, refused on its
/// Content-Length before any of the body is read (the upstream here never sends it, so a
/// handler that reads first only times out into 502), also when NORA's own artifact cap is
/// lower. A zip declared over NORA's cap only is that cap's 507.
#[tokio::test]
async fn a_go_zip_over_max_zip_size_is_413_before_it_is_read() {
    const MIB: u64 = 1024 * 1024;
    for (declared, max_zip_size, artifact_cap_mb, want) in [
        (16 * MIB, 4096, 2048, StatusCode::PAYLOAD_TOO_LARGE),
        (16 * MIB, 2 * MIB, 1, StatusCode::PAYLOAD_TOO_LARGE),
        (MIB + MIB / 2, 2 * MIB, 1, StatusCode::INSUFFICIENT_STORAGE),
    ] {
        let uri = stalled_zip_upstream(declared).await;
        let ctx = create_test_context_with_config(move |c| {
            c.server.proxy_max_artifact_mb = artifact_cap_mb;
            c.go.max_zip_size = max_zip_size;
            c.go.proxy_timeout_zip = 2;
            c.go.proxy = Some(uri);
        });
        let resp = send(
            &ctx.app,
            Method::GET,
            "/go/example.com/big/@v/v1.0.0.zip",
            "",
        )
        .await;
        assert_eq!(resp.status(), want, "declared {declared}");
        let spool = ctx.state.spool.dir(crate::registry::PROXY_SPOOL_SUBDIR);
        assert!(!spool.exists(), "nothing of it was spooled");
    }
}

/// Review R71: a deb pool file read whole on a hit (below the stream threshold) that fails its
/// pin is dropped before the refetch, so the refetched bytes are cached again instead of the
/// rotten copy being read, missed and refetched on every request.
#[cfg(feature = "deb")]
#[tokio::test]
async fn a_rotten_buffered_deb_copy_is_dropped_and_cached_again() {
    let server = upstream(DEB.upstream, b"package".to_vec()).await;
    let ctx = context(&DEB, server.uri(), None, QuarantineMode::Off);
    let holders = ctx.state.storage.holders();
    let resp = send(&ctx.app, Method::GET, DEB.request, "").await;
    assert_eq!(&body_bytes(resp).await[..], b"package");
    crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
    let stored = std::path::Path::new(&ctx.state.config.storage.path).join(DEB.key);
    std::fs::write(&stored, b"rotten!").unwrap();

    let resp = send(&ctx.app, Method::GET, DEB.request, "").await;
    assert_eq!(&body_bytes(resp).await[..], b"package", "refetched");
    crate::test_helpers::background_writes_done(&ctx.state.storage, holders).await;
    let cached = ctx.state.storage.get(DEB.key).await.unwrap();
    assert_eq!(&cached[..], b"package", "cached again");
}
