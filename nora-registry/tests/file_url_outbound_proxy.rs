// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! A file URL an upstream's index names goes through the outbound proxy NORA is given, as the
//! index itself does (review R35). `nora serve` runs as a process, so the proxy variables are
//! its own and no other test sees them. No test here reaches the network: the proxy answers
//! every host itself.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// An HTTP proxy on a thread of its own: the index of `pkg` names its sdist on another host,
/// that host's file is served, anything else is 404. Each request line is kept.
fn proxy() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            let line = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            log.lock().unwrap().push(line.clone());
            let (status, body) = if line.starts_with("GET http://files.example.test/") {
                ("200 OK", "sdist bytes".to_string())
            } else if line.starts_with("GET http://pypi.example.test/simple/pkg/ ") {
                (
                    "200 OK",
                    r#"<a href="http://files.example.test/packages/pkg-1.0.tar.gz">pkg-1.0.tar.gz</a>"#
                        .to_string(),
                )
            } else {
                ("404 Not Found", String::new())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (port, seen)
}

fn status_of(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response.lines().next().unwrap_or("").to_string()
}

/// With an outbound proxy and the registry's private-host switch off (the default), the file
/// the index names is fetched through the proxy, not directly.
#[test]
fn a_file_the_index_names_is_fetched_through_the_outbound_proxy() {
    let (port, seen) = proxy();
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let proxy_url = format!("http://127.0.0.1:{port}");
    let started = common::start(
        dir.path(),
        &[
            ("NORA_STORAGE_PATH", data.to_str().unwrap()),
            ("NORA_PYPI_PROXY", "http://pypi.example.test/simple/"),
            ("HTTP_PROXY", &proxy_url),
            ("http_proxy", &proxy_url),
            ("NO_PROXY", ""),
            ("no_proxy", ""),
        ],
    );
    let nora = match started {
        common::Started::Serving(nora) => nora,
        common::Started::Exited(code, stderr) => panic!("nora exited ({code:?}): {stderr}"),
    };
    let status = status_of(nora.port, "/simple/pkg/pkg-1.0.tar.gz");
    let asked = seen.lock().unwrap().clone();
    assert!(
        status.contains(" 200 "),
        "{status}: {asked:?}\n{}",
        nora.log()
    );
    assert!(
        asked
            .iter()
            .any(|l| l.starts_with("GET http://files.example.test/packages/pkg-1.0.tar.gz ")),
        "the file did not go through the proxy: {asked:?}"
    );
}
