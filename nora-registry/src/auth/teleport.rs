// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Maestra fork: web UI identity from Teleport application access.
//!
//! A Teleport app agent adds `Teleport-Jwt-Assertion` (a JWT signed by the
//! cluster's JWT CA) to every request it proxies. On UI paths, from a peer in
//! `auth.teleport.trusted_proxies`, nora verifies it against the proxy JWKS and
//! takes `teleport:<username>` as the identity; `roles` ∩ `write_roles` decides
//! write vs read. The prefix keeps Teleport users out of the owner names other
//! sources give tokens (htpasswd, admin mints): see [`TELEPORT_OWNER_PREFIX`].
//! Registry paths never look at the header: they keep token / OIDC auth.
//!
//! The agent is served on its own listener (`server.teleport_port`), which never
//! trusts forwarding headers: `mark_teleport_listener` drops X-Forwarded-For and
//! X-Real-IP there, so the client address (limiter key, logged client_ip) is the
//! agent's TCP peer, never a value a Teleport user sent.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, HeaderMap, Request, StatusCode},
    response::{IntoResponse, Response},
};
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use parking_lot::RwLock;
use reqwest::Client;
use serde::Deserialize;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::config::TeleportConfig;
use crate::tokens::Role;

const HEADER: &str = "teleport-jwt-assertion";
/// Prefix of every Teleport identity, and so of every token owner it mints.
/// No other source can produce it: htpasswd names cannot hold ':', and the
/// admin mint route refuses an owner that starts with it.
pub(crate) const TELEPORT_OWNER_PREFIX: &str = "teleport:";
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// On an unknown `kid`, refetch the JWKS if the cached set is older than this.
const KID_MISS_REFETCH: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq)]
pub struct TeleportIdentity {
    pub username: String,
    pub role: Role,
}

#[derive(Deserialize)]
struct Claims {
    #[serde(default)]
    username: String,
    #[serde(default)]
    roles: Vec<String>,
}

/// Request extension: the request arrived on `server.teleport_port`.
#[derive(Debug, Clone, Copy)]
pub struct TeleportListener;

/// Outermost layer of the Teleport listener: drop the forwarding headers (the
/// client address falls back to the TCP peer) and mark the request.
pub async fn mark_teleport_listener(mut request: Request<Body>) -> Request<Body> {
    let headers = request.headers_mut();
    headers.remove("x-forwarded-for");
    headers.remove("x-real-ip");
    request.extensions_mut().insert(TeleportListener);
    request
}

pub struct TeleportValidator {
    config: TeleportConfig,
    http: Client,
    jwks: RwLock<Option<(JwkSet, Instant)>>,
}

impl TeleportValidator {
    pub fn new(config: TeleportConfig, http: Client) -> Result<Self, String> {
        let missing: Vec<&str> = [
            ("jwks_url", config.jwks_url.is_empty()),
            ("issuer", config.issuer.is_empty()),
            ("audience", config.audience.is_empty()),
            ("trusted_proxies", config.trusted_proxies.is_empty()),
        ]
        .into_iter()
        .filter_map(|(k, empty)| empty.then_some(k))
        .collect();
        if !missing.is_empty() {
            return Err(format!(
                "auth.teleport is enabled but {} not set",
                missing.join(", ")
            ));
        }
        Ok(Self {
            config,
            http,
            jwks: RwLock::new(None),
        })
    }

    pub fn require_for_ui(&self) -> bool {
        self.config.require_for_ui
    }

    /// `auth.teleport.max_token_ttl_days` in seconds, when set.
    pub fn mint_ceiling_secs(&self) -> Option<u64> {
        self.config.mint_ceiling_secs()
    }

    /// The verified identity behind a `trusted_header`, or `None` (logged).
    pub async fn identify(&self, jwt: &str) -> Option<TeleportIdentity> {
        match self.validate(jwt).await {
            Ok(identity) => Some(identity),
            Err(reason) => {
                tracing::warn!(reason = %reason, "Teleport JWT rejected");
                None
            }
        }
    }

    /// The `Teleport-Jwt-Assertion` value, when a trusted peer sent one on the
    /// Teleport listener (or on any port while `accept_on_main_port`).
    /// Returned owned: `Request<Body>` is not `Sync`, so it cannot be held
    /// across the verification await.
    pub fn trusted_header(&self, request: &Request<Body>) -> Option<String> {
        let jwt = request.headers().get(HEADER)?.to_str().ok()?;
        if !self.config.accept_on_main_port
            && request.extensions().get::<TeleportListener>().is_none()
        {
            tracing::warn!("Teleport-Jwt-Assertion outside server.teleport_port ignored");
            return None;
        }
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip())?;
        if !self.config.trusted_proxies.contains(peer) {
            tracing::warn!(peer = %peer, "Teleport-Jwt-Assertion from a peer outside auth.teleport.trusted_proxies ignored");
            return None;
        }
        Some(jwt.to_string())
    }

    pub async fn validate(&self, jwt: &str) -> Result<TeleportIdentity, String> {
        let header = decode_header(jwt).map_err(|e| format!("invalid JWT header: {e}"))?;
        if !matches!(header.alg, Algorithm::ES256 | Algorithm::RS256) {
            return Err(format!("algorithm {:?} not allowed", header.alg));
        }
        let kid = header.kid.unwrap_or_default();
        let ttl = Duration::from_secs(self.config.jwks_cache_secs);
        let mut jwks = self.get_jwks(ttl).await?;
        if !has_key(&jwks, &kid) {
            // The CA may have rotated: refetch once, bounded against forged kids.
            jwks = self.get_jwks(ttl.min(KID_MISS_REFETCH)).await?;
        }

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&[&self.config.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = self.config.leeway_secs;

        // Teleport publishes each key twice, with and without `kid`: a JWT
        // without `kid` is tried against every key.
        let mut last_err = format!("no key in JWKS for kid '{kid}'");
        for jwk in jwks
            .keys
            .iter()
            .filter(|k| kid.is_empty() || k.common.key_id.as_deref() == Some(kid.as_str()))
        {
            let Ok(key) = DecodingKey::from_jwk(jwk) else {
                continue;
            };
            match decode::<Claims>(jwt, &key, &validation) {
                Ok(data) => return self.identity(data.claims),
                Err(e) => last_err = format!("JWT validation failed: {e}"),
            }
        }
        Err(last_err)
    }

    fn identity(&self, claims: Claims) -> Result<TeleportIdentity, String> {
        if claims.username.is_empty() {
            return Err("JWT has no username claim".to_string());
        }
        let write = claims
            .roles
            .iter()
            .any(|r| self.config.write_roles.contains(r));
        Ok(TeleportIdentity {
            username: format!("{TELEPORT_OWNER_PREFIX}{}", claims.username),
            role: if write { Role::Write } else { Role::Read },
        })
    }

    async fn get_jwks(&self, ttl: Duration) -> Result<JwkSet, String> {
        if let Some((jwks, at)) = self.jwks.read().as_ref() {
            if at.elapsed() < ttl {
                return Ok(jwks.clone());
            }
        }
        match self.fetch_jwks().await {
            Ok(jwks) => {
                *self.jwks.write() = Some((jwks.clone(), Instant::now()));
                Ok(jwks)
            }
            // Stale keys beat a UI outage while the proxy is unreachable.
            Err(e) => match self.jwks.read().as_ref() {
                Some((jwks, _)) => {
                    tracing::warn!(error = %e, "Teleport JWKS fetch failed, serving stale keys");
                    Ok(jwks.clone())
                }
                None => Err(format!("Teleport JWKS fetch failed: {e}")),
            },
        }
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, String> {
        let resp = self
            .http
            .get(&self.config.jwks_url)
            .timeout(FETCH_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("JWKS endpoint returned {}", resp.status()));
        }
        resp.json::<JwkSet>().await.map_err(|e| e.to_string())
    }
}

fn has_key(jwks: &JwkSet, kid: &str) -> bool {
    kid.is_empty()
        || jwks
            .keys
            .iter()
            .any(|k| k.common.key_id.as_deref() == Some(kid))
}

/// The browse web surface served to people: the UI, its JSON/HTMX API, API docs.
pub fn is_ui_path(path: &str) -> bool {
    path == "/"
        || path.starts_with("/ui")
        || path.starts_with("/api/ui")
        || path.starts_with("/api-docs")
}

/// A browser rather than a package client: browsers send `Sec-Fetch-Mode`
/// and put `text/html` first in `Accept`; pip lists it last with q=0.01.
pub fn is_browser(headers: &HeaderMap) -> bool {
    headers.contains_key("sec-fetch-mode")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .is_some_and(|first| first.trim().starts_with("text/html"))
}

/// What a UI path answers without a Teleport identity under `require_for_ui`.
pub fn ui_only_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Not found. The web UI is available only through Teleport application access.\n",
    )
        .into_response()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::{TeleportConfig, TrustedProxies};
    use crate::test_helpers::*;
    use axum::http::Method;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // Test-only P-256 key; Teleport's JWT CA signs ES256.
    const TEST_EC_PRIVATE_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgYLAqAJHSqDb0v3J7
LVxA8UAW0VHm48xBn9HQvT6aufuhRANCAAQZci8wvQzcOiZJuq4dDW9i6XIaFZ61
AJvDZc4Bbdm5PNsOvQZYEIacnJLnu7vP0RqnkhSbTJ0lRhSmCMjFDCjQ
-----END PRIVATE KEY-----"#;
    const KID: &str = "test-kid";
    pub(crate) const ISSUER: &str = "teleport.example.com";
    pub(crate) const AUDIENCE: &str = "http://nora-teleport.nora.svc.cluster.local:80";

    fn jwks_json() -> String {
        // Same key twice, with and without kid, as teleport.maestra.io serves it.
        let key = |kid: &str| {
            json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
                   "x": "GXIvML0M3DomSbquHQ1vYulyGhWetQCbw2XOAW3ZuTw", "y": "2w69BlgQhpyckue7u8_RGqeSFJtMnSVGFKYIyMUMKNA"})
        };
        json!({"keys": [key(KID), key("")]}).to_string()
    }

    pub(crate) fn make_jwt(kid: Option<&str>, claims: serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = kid.map(str::to_string);
        let key = EncodingKey::from_ec_pem(TEST_EC_PRIVATE_KEY.as_bytes()).unwrap();
        encode(&header, &claims, &key).unwrap()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    pub(crate) fn claims(username: &str, roles: &[&str]) -> serde_json::Value {
        json!({
            "iss": ISSUER, "aud": [AUDIENCE], "sub": username, "username": username,
            "roles": roles, "traits": {"logins": ["x"]},
            "nbf": now() - 10, "exp": now() + 3600,
        })
    }

    pub(crate) async fn jwks_server() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/jwks.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string(jwks_json()))
            .mount(&server)
            .await;
        server
    }

    pub(crate) fn config(server: &MockServer, trusted: &str) -> TeleportConfig {
        TeleportConfig {
            enabled: true,
            jwks_url: format!("{}/.well-known/jwks.json", server.uri()),
            issuer: ISSUER.to_string(),
            audience: AUDIENCE.to_string(),
            trusted_proxies: TrustedProxies::parse(trusted),
            write_roles: vec!["apps".to_string()],
            require_for_ui: true,
            ..TeleportConfig::default()
        }
    }

    async fn validator() -> (MockServer, TeleportValidator) {
        let server = jwks_server().await;
        let v = TeleportValidator::new(config(&server, "127.0.0.1"), Client::new()).unwrap();
        (server, v)
    }

    #[tokio::test]
    async fn maps_roles_to_write_or_read() {
        let (_s, v) = validator().await;
        let jwt = make_jwt(Some(KID), claims("alice", &["apps", "auditor"]));
        assert_eq!(
            v.validate(&jwt).await.unwrap(),
            TeleportIdentity {
                username: "teleport:alice".into(),
                role: Role::Write
            }
        );
        let jwt = make_jwt(Some(KID), claims("bob", &["apps-ai"]));
        assert_eq!(v.validate(&jwt).await.unwrap().role, Role::Read);
    }

    #[tokio::test]
    async fn accepts_a_jwt_without_kid() {
        let (_s, v) = validator().await;
        let jwt = make_jwt(None, claims("alice", &["apps"]));
        assert_eq!(v.validate(&jwt).await.unwrap().username, "teleport:alice");
    }

    #[tokio::test]
    async fn rejects_wrong_audience_issuer_expiry_and_unknown_kid() {
        let (_s, v) = validator().await;
        let mut c = claims("alice", &["apps"]);
        c["aud"] = json!(["http://other-app:80"]);
        assert!(v.validate(&make_jwt(Some(KID), c)).await.is_err());
        let mut c = claims("alice", &["apps"]);
        c["iss"] = json!("evil.example.com");
        assert!(v.validate(&make_jwt(Some(KID), c)).await.is_err());
        let mut c = claims("alice", &["apps"]);
        c["exp"] = json!(now() - 3600);
        assert!(v.validate(&make_jwt(Some(KID), c)).await.is_err());
        let mut c = claims("alice", &["apps"]);
        c["username"] = json!("");
        assert!(v.validate(&make_jwt(Some(KID), c)).await.is_err());
        assert!(v
            .validate(&make_jwt(Some("rotated"), claims("alice", &["apps"])))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rejects_a_jwt_signed_by_another_key() {
        let (_s, v) = validator().await;
        // Same claims, HS256 with a guessable secret: the algorithm gate refuses it.
        let jwt = encode(
            &Header::new(Algorithm::HS256),
            &claims("alice", &["apps"]),
            &EncodingKey::from_secret(b"x"),
        )
        .unwrap();
        assert!(v.validate(&jwt).await.is_err());
    }

    #[test]
    fn parses_the_deployed_config_shape() {
        let cfg: crate::config::AuthConfig = toml::from_str(
            r#"
            enabled = true
            htpasswd_allowed_peers = "127.0.0.1,::1"
            [teleport]
            enabled = true
            jwks_url = "https://teleport.maestra.io/.well-known/jwks.json"
            issuer = "teleport.maestra.io"
            audience = "http://nora-teleport.nora.svc.cluster.local:80"
            trusted_proxies = "10.62.0.0/16"
            write_roles = ["apps"]
            require_for_ui = true
            "#,
        )
        .unwrap();
        let peers = cfg.htpasswd_allowed_peers.unwrap();
        assert!(peers.contains("127.0.0.1".parse().unwrap()));
        assert!(!peers.contains("10.62.0.5".parse().unwrap()));
        assert!(cfg
            .teleport
            .trusted_proxies
            .contains("10.62.3.54".parse().unwrap()));
        assert!(TeleportValidator::new(cfg.teleport, Client::new()).is_ok());
        // Absent: upstream behaviour, passwords from any peer; Teleport off.
        let cfg: crate::config::AuthConfig = toml::from_str("enabled = true").unwrap();
        assert!(cfg.htpasswd_allowed_peers.is_none() && !cfg.teleport.enabled);
        assert!(cfg.teleport.trusted_proxies.is_empty());
    }

    #[test]
    fn incomplete_config_is_refused() {
        let err = TeleportValidator::new(
            TeleportConfig {
                enabled: true,
                ..TeleportConfig::default()
            },
            Client::new(),
        )
        .err()
        .unwrap();
        assert!(
            err.contains("jwks_url") && err.contains("trusted_proxies"),
            "{err}"
        );
    }

    #[test]
    fn browser_detection() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.insert(*k, v.parse().unwrap());
            }
            m
        };
        assert!(is_browser(&h(&[(
            "accept",
            "text/html,application/xhtml+xml,*/*;q=0.8"
        )])));
        assert!(is_browser(&h(&[("sec-fetch-mode", "navigate")])));
        assert!(!is_browser(&h(&[(
            "accept",
            "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
        )])));
        assert!(!is_browser(&h(&[("accept", "application/json")])));
        assert!(!is_browser(&h(&[])));
    }

    // --- through the auth middleware -------------------------------------

    async fn setup(
        trusted: &str,
        customize: impl FnOnce(&mut crate::config::Config),
    ) -> (MockServer, TestContext) {
        let server = jwks_server().await;
        let tp = config(&server, trusted);
        let ctx = create_test_context_with_auth_and_config(&[("admin", "secret")], move |cfg| {
            cfg.auth.teleport = tp;
            cfg.auth.htpasswd_allowed_peers = Some(TrustedProxies::parse("10.255.255.1"));
            customize(cfg);
        });
        (server, ctx)
    }

    fn jwt_header(username: &str, roles: &[&str]) -> (&'static str, String) {
        (HEADER, make_jwt(Some(KID), claims(username, roles)))
    }

    async fn get(
        ctx: &TestContext,
        uri: &str,
        headers: Vec<(&str, String)>,
    ) -> axum::response::Response {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        send_with_headers(&ctx.app, Method::GET, uri, headers, vec![]).await
    }

    #[tokio::test]
    async fn ui_is_teleport_only() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        // No JWT: 404 on every UI path, never a Basic challenge.
        for uri in ["/", "/ui/", "/api/ui/stats", "/ui/tokens"] {
            let resp = get(&ctx, uri, vec![("accept", "text/html".into())]).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        // A valid JWT opens the UI.
        let resp = get(&ctx, "/ui/", vec![jwt_header("alice", &["apps"])]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = get(&ctx, "/api/ui/stats", vec![jwt_header("bob", &["apps-ai"])]).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The browser fetches `/favicon.ico` (and may fetch static assets) without the
    /// app session: they answer 200 to anyone, the data pages stay Teleport-only.
    #[tokio::test]
    async fn favicon_and_static_assets_need_no_identity() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        for (uri, content_type) in [
            ("/favicon.ico", "image/svg+xml"),
            ("/ui/static/favicon.svg", "image/svg+xml"),
            ("/ui/static/tailwind.css", "text/css; charset=utf-8"),
            (
                "/ui/static/htmx.min.js",
                "application/javascript; charset=utf-8",
            ),
        ] {
            let resp = get(&ctx, uri, vec![("accept", "text/html".into())]).await;
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            assert_eq!(resp.headers()[header::CONTENT_TYPE], content_type, "{uri}");
        }
        for uri in ["/ui/", "/ui/static/", "/ui/static/../tokens"] {
            let resp = get(&ctx, uri, vec![]).await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
        let html = String::from_utf8(
            body_bytes(get(&ctx, "/ui/", vec![jwt_header("alice", &["apps"])]).await)
                .await
                .to_vec(),
        )
        .unwrap();
        assert!(html
            .contains(r#"<link rel="icon" type="image/svg+xml" href="/ui/static/favicon.svg">"#));
    }

    #[tokio::test]
    async fn jwt_from_an_untrusted_peer_is_ignored() {
        let (_s, ctx) = setup("10.0.0.0/8", |_| {}).await;
        let resp = get(&ctx, "/ui/", vec![jwt_header("alice", &["apps"])]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn registry_paths_ignore_the_jwt() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let resp = get(&ctx, "/raw/some/file", vec![jwt_header("alice", &["apps"])]).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn no_basic_challenge_for_browsers_only() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let resp = get(
            &ctx,
            "/raw/some/file",
            vec![("accept", "text/html,*/*".into())],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_none());
        let resp = get(&ctx, "/raw/some/file", vec![]).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_some());
    }

    #[tokio::test]
    async fn teleport_user_mints_lists_and_revokes_own_tokens() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let alice = jwt_header("alice", &["apps"]);
        let resp = send_with_headers(
            &ctx.app,
            Method::POST,
            "/api/ui/tokens/create",
            vec![
                (alice.0, alice.1.as_str()),
                ("hx-request", "true"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            b"description=laptop&role=write&ttl_days=7".to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let html = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        let token = html
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .find(|w| w.starts_with("nra_"))
            .expect("minted token in the fragment")
            .to_string();
        // The token belongs to the Teleport identity and works on registry paths.
        let (owner, role) = ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .verify_token(&token)
            .await
            .unwrap();
        assert_eq!((owner.as_str(), role), ("teleport:alice", Role::Write));
        let mine = ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .list_tokens("teleport:alice")
            .await;
        assert_eq!(mine.len(), 1);

        // Another user's token is invisible to alice: revoke answers 404.
        ctx.state
            .tokens
            .as_ref()
            .unwrap()
            .create_token("carol", 1, None, Role::Read)
            .await
            .unwrap();
        let carol_id = ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .list_tokens("carol")
            .await[0]
            .file_id
            .clone();
        let revoke = |id: String| {
            let app = ctx.app.clone();
            let jwt = alice.1.clone();
            async move {
                send_with_headers(
                    &app,
                    Method::POST,
                    &format!("/api/ui/tokens/{id}/revoke"),
                    vec![(HEADER, jwt.as_str()), ("hx-request", "true")],
                    vec![],
                )
                .await
                .status()
            }
        };
        assert_eq!(revoke(carol_id).await, StatusCode::NOT_FOUND);
        assert_eq!(revoke(mine[0].file_id.clone()).await, StatusCode::OK);
        assert!(ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .verify_token(&token)
            .await
            .is_err());
    }

    // Audit A023: a Teleport username never owns a token another source minted
    // under the same bare name; what it mints is owned by `teleport:<name>`.
    #[tokio::test]
    async fn teleport_username_does_not_own_service_tokens() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let store = ctx.state.tokens.as_ref().unwrap();
        let service = store
            .create_token("svc-ci", 30, None, Role::Write)
            .await
            .unwrap();
        let service_id = store.list_tokens("svc-ci").await[0].file_id.clone();
        let jwt = make_jwt(Some(KID), claims("svc-ci", &["apps-ai"]));
        let send = |method: Method, uri: String, body: &'static str| {
            let app = ctx.app.clone();
            let jwt = jwt.clone();
            async move {
                send_with_headers(
                    &app,
                    method,
                    &uri,
                    vec![
                        (HEADER, jwt.as_str()),
                        ("hx-request", "true"),
                        ("content-type", "application/x-www-form-urlencoded"),
                    ],
                    body.as_bytes().to_vec(),
                )
                .await
            }
        };

        let list = send(Method::GET, "/api/ui/tokens/list".into(), "").await;
        assert_eq!(list.status(), StatusCode::OK);
        let html = String::from_utf8(body_bytes(list).await.to_vec()).unwrap();
        assert!(!html.contains(&service_id), "the service token is listed");
        let revoke = send(
            Method::POST,
            format!("/api/ui/tokens/{service_id}/revoke"),
            "",
        )
        .await;
        assert_eq!(revoke.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            store.verify_token(&service).await.unwrap(),
            ("svc-ci".to_string(), Role::Write)
        );

        let mint = send(
            Method::POST,
            "/api/ui/tokens/create".into(),
            "description=x&role=read&ttl_days=7",
        )
        .await;
        assert_eq!(mint.status(), StatusCode::OK);
        let mine = store.list_tokens("teleport:svc-ci").await;
        assert_eq!(mine.len(), 1, "the UI mint is owned by teleport:svc-ci");
        assert_eq!(store.list_tokens("svc-ci").await.len(), 1);
        let html = String::from_utf8(
            body_bytes(send(Method::GET, "/api/ui/tokens/list".into(), "").await)
                .await
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains(&mine[0].file_id) && !html.contains(&service_id));
    }

    // Audit A089: `auth.teleport.max_token_ttl_days` caps what a Teleport
    // identity mints in the UI; unset, the global cap holds.
    #[tokio::test]
    async fn teleport_mint_is_capped_by_max_token_ttl_days() {
        for (ceiling, lifetime) in [
            (Some(30), 30 * 86_400),
            (None, crate::tokens::MAX_TOKEN_TTL_DAYS * 86_400),
        ] {
            let (_s, ctx) = setup("127.0.0.1", |cfg| {
                cfg.auth.teleport.max_token_ttl_days = ceiling;
            })
            .await;
            let alice = jwt_header("alice", &["apps"]);
            let resp = send_with_headers(
                &ctx.app,
                Method::POST,
                "/api/ui/tokens/create",
                vec![
                    (alice.0, alice.1.as_str()),
                    ("hx-request", "true"),
                    ("content-type", "application/x-www-form-urlencoded"),
                ],
                b"description=ci&role=write&ttl_days=500000".to_vec(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK, "{ceiling:?}");
            let mine = ctx
                .state
                .tokens
                .as_ref()
                .unwrap()
                .list_tokens("teleport:alice")
                .await;
            assert_eq!(mine.len(), 1);
            assert_eq!(
                mine[0].expires_at - mine[0].created_at,
                lifetime,
                "{ceiling:?}"
            );
        }
    }

    #[tokio::test]
    async fn read_identity_cannot_mint_a_write_token() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let bob = jwt_header("bob", &["apps-ai"]);
        let mint = |role: &'static str| {
            let bob = bob.1.clone();
            let app = ctx.app.clone();
            async move {
                send_with_headers(
                    &app,
                    Method::POST,
                    "/api/ui/tokens/create",
                    vec![
                        (HEADER, bob.as_str()),
                        ("hx-request", "true"),
                        ("content-type", "application/x-www-form-urlencoded"),
                    ],
                    format!("description=x&role={role}").into_bytes(),
                )
                .await
                .status()
            }
        };
        assert_eq!(mint("write").await, StatusCode::FORBIDDEN);
        assert_eq!(mint("read").await, StatusCode::OK);
    }

    /// Maestra /ui/setup "Generate token": write offered and minted only for a
    /// Teleport identity whose role can write; JSON for the page's JS, the filled
    /// page for a JS-free same-origin post, nothing for a cross-site post.
    #[tokio::test]
    async fn setup_page_mints_per_identity() {
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let alice = jwt_header("alice", &["apps"]);
        let bob = jwt_header("bob", &["apps-ai"]);
        let page = |who: &(&'static str, String)| {
            let h = vec![(who.0, who.1.clone())];
            let ctx = &ctx;
            async move { body_bytes(get(ctx, "/ui/setup", h).await).await }
        };
        let a = String::from_utf8(page(&alice).await.to_vec()).unwrap();
        assert!(a.contains(r#"id="ds-mint""#) && a.contains(r#"<option value="write">"#));
        assert!(a.contains("dev setup teleport:alice"));
        let b = String::from_utf8(page(&bob).await.to_vec()).unwrap();
        assert!(b.contains(r#"id="ds-mint""#) && !b.contains(r#"<option value="write">"#));

        let mint =
            |who: &(&'static str, String), role: &str, extra: Vec<(&'static str, &'static str)>| {
                let mut h: Vec<(&str, String)> = vec![
                    (who.0, who.1.clone()),
                    ("content-type", "application/x-www-form-urlencoded".into()),
                ];
                h.extend(extra.into_iter().map(|(k, v)| (k, v.to_string())));
                let body = format!("description=dev+setup&role={role}&ttl_days=7&ui=setup");
                let app = ctx.app.clone();
                async move {
                    let hs: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    send_with_headers(
                        &app,
                        Method::POST,
                        "/api/ui/tokens/create",
                        hs,
                        body.into_bytes(),
                    )
                    .await
                }
            };
        let js = vec![("hx-request", "true"), ("accept", "application/json")];

        // JS path: JSON, never cached, a write token owned by alice.
        let resp = mint(&alice, "write", js.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        // `shared_cache_policy` (GHSA-x5jx-6r5j-hjj9) adds `private` to an authenticated answer.
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "private, no-store");
        let v: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        let token = v["token"].as_str().unwrap();
        let (owner, role) = ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .verify_token(token)
            .await
            .unwrap();
        assert_eq!((owner.as_str(), role), ("teleport:alice", Role::Write));

        // A read identity: write refused (JSON error), read minted.
        let resp = mint(&bob, "write", js.clone()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let v: serde_json::Value = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert!(v["error"].as_str().unwrap().contains("exceeds"));
        assert_eq!(mint(&bob, "read", js).await.status(), StatusCode::OK);

        // JS-free fallback: same-origin native post answers the filled page once.
        let resp = mint(&alice, "read", vec![("sec-fetch-site", "same-origin")]).await;
        assert_eq!(resp.status(), StatusCode::OK);
        // `shared_cache_policy` (GHSA-x5jx-6r5j-hjj9) adds `private` to an authenticated answer.
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "private, no-store");
        let html = String::from_utf8(body_bytes(resp).await.to_vec()).unwrap();
        assert!(html.contains("data-token-slot data-filled>nra_"));
        // Cross-site or header-less native posts stay refused (CSRF).
        for extra in [vec![("sec-fetch-site", "cross-site")], vec![]] {
            assert_eq!(
                mint(&alice, "read", extra).await.status(),
                StatusCode::FORBIDDEN
            );
        }
    }

    #[tokio::test]
    async fn htpasswd_only_from_allowed_peers() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let basic = format!("Basic {}", STANDARD.encode("admin:secret"));
        // Peer 127.0.0.1 is outside htpasswd_allowed_peers (10.255.255.1).
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        let resp = get(
            &ctx,
            "/raw/some/file",
            vec![("authorization", basic.clone())],
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = send_with_headers(
            &ctx.app,
            Method::POST,
            "/api/tokens",
            vec![("content-type", "application/json")],
            br#"{"username":"admin","password":"secret"}"#.to_vec(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        // An nra_ token as the Basic password still works from anywhere.
        let token = ctx
            .state
            .tokens
            .as_ref()
            .unwrap()
            .create_token("ci", 1, None, Role::Read)
            .await
            .unwrap();
        let basic = format!("Basic {}", STANDARD.encode(format!("x:{token}")));
        let resp = get(&ctx, "/raw/some/file", vec![("authorization", basic)]).await;
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);

        // Loopback allowed (kubectl port-forward): the password works again.
        let (_s, ctx) = setup("127.0.0.1", |cfg| {
            cfg.auth.htpasswd_allowed_peers = Some(TrustedProxies::parse("127.0.0.1,::1"));
        })
        .await;
        let basic = format!("Basic {}", STANDARD.encode("admin:secret"));
        let resp = get(&ctx, "/raw/some/file", vec![("authorization", basic)]).await;
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);

        // The same port-forward on a `[::]` listener arrives as ::ffff:127.0.0.1.
        use tower::ServiceExt;
        let mut req = axum::http::Request::builder()
            .method(Method::POST)
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"username":"admin","password":"secret"}"#))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "::ffff:127.0.0.1".parse().unwrap(),
            0,
        )));
        let resp = ctx.app.clone().oneshot(req).await.unwrap();
        assert_ne!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.status().is_success(), "{}", resp.status());
    }

    /// The header from a trusted peer, on the Teleport listener or not.
    fn header_request(on_teleport_listener: bool) -> Request<Body> {
        let (k, v) = jwt_header("alice", &["apps"]);
        let mut req = Request::builder()
            .uri("/ui/")
            .header(k, v)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "10.62.5.5".parse().unwrap(),
            0,
        )));
        if on_teleport_listener {
            req.extensions_mut().insert(TeleportListener);
        }
        req
    }

    // Audit A007: with accept_on_main_port off, the identity header counts only on the Teleport
    // listener, even from a peer in auth.teleport.trusted_proxies.
    #[tokio::test]
    async fn header_only_on_the_teleport_listener_once_main_port_is_off() {
        let server = jwks_server().await;
        let mut cfg = config(&server, "10.62.0.0/16");
        assert!(cfg.accept_on_main_port, "switch-over default");
        let v = TeleportValidator::new(cfg.clone(), Client::new()).unwrap();
        assert!(v.trusted_header(&header_request(false)).is_some());
        cfg.accept_on_main_port = false;
        let v = TeleportValidator::new(cfg, Client::new()).unwrap();
        assert!(v.trusted_header(&header_request(false)).is_none());
        assert!(v.trusted_header(&header_request(true)).is_some());
    }

    #[tokio::test]
    async fn teleport_listener_layer_drops_forwarding_headers_and_marks() {
        let req = Request::builder()
            .uri("/")
            .header("x-forwarded-for", "198.51.100.77")
            .header("x-real-ip", "198.51.100.78")
            .header(HEADER, "kept")
            .body(Body::empty())
            .unwrap();
        let req = mark_teleport_listener(req).await;
        assert!(req.headers().get("x-forwarded-for").is_none());
        assert!(req.headers().get("x-real-ip").is_none());
        assert_eq!(req.headers()[HEADER], "kept");
        assert!(req.extensions().get::<TeleportListener>().is_some());
    }

    #[tokio::test]
    async fn jwt_from_a_mapped_trusted_peer_is_accepted() {
        // Trusted proxy 127.0.0.1 seen through a dual-stack listener.
        let (_s, ctx) = setup("127.0.0.1", |_| {}).await;
        use tower::ServiceExt;
        let (k, v) = jwt_header("alice", &["apps"]);
        let mut req = axum::http::Request::builder()
            .uri("/ui/")
            .header(k, v)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            "::ffff:127.0.0.1".parse().unwrap(),
            0,
        )));
        let resp = ctx.app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
