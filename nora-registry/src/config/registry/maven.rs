// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MavenConfig {
    #[serde(default = "super::super::default_true")]
    pub enabled: bool,
    #[serde(default = "default_maven_proxies")]
    pub proxies: Vec<MavenProxyEntry>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Budget (seconds) for the Maven Central publish-date lookup on a cache miss
    /// (`Last-Modified`, then the search API). Kept short: the download waits for it.
    #[serde(default = "default_date_lookup_timeout")]
    pub date_lookup_timeout: u64,
    /// Verify client-uploaded checksums against server-computed values
    #[serde(default = "super::super::default_true")]
    pub checksum_verify: bool,
    /// Prevent overwriting released (non-SNAPSHOT) artifacts
    #[serde(default = "super::super::default_true")]
    pub immutable_releases: bool,
    /// Staleness window (seconds) for mutable metadata (maven-metadata.xml, SNAPSHOT); a
    /// non-positive value revalidates every pull. Release artifacts are always immutable.
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    /// Groups this registry hosts besides `curation.internal_namespaces`, in the same glob
    /// syntax (`"io.delta.**"`). With proxies configured, an upload (PUT) is for a coordinate
    /// under one of the two; reads are not affected.
    #[serde(default)]
    pub hosted_groups: Vec<String>,
    /// What an upload outside the hosted groups gets: `warn` stores it and logs a `[SECURITY]`
    /// WARN, `enforce` answers 403.
    #[serde(default)]
    pub hosted_groups_enforcement: HostedGroupsEnforcement,
    /// An upstream `429` on a miss NORA holds no copy for is answered `429` with `Retry-After`,
    /// and the upstream is not asked again until then (#1325); Maven does not retry a `404` and
    /// records it in `*.lastUpdated`. `false` keeps the fork's earlier answer, as for every
    /// other format: the upstream failed (502, or 404 when another upstream said not found).
    #[serde(default = "super::super::default_true")]
    pub upstream_429_retryable: bool,
}

/// How [`MavenConfig::hosted_groups`] applies to an upload outside them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HostedGroupsEnforcement {
    /// Store the upload, log it (the first release's default, to list the groups in use).
    #[default]
    Warn,
    /// Refuse the upload with 403.
    Enforce,
}

/// Maven upstream proxy configuration
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum MavenProxyEntry {
    Simple(String),
    Full(MavenProxy),
}

impl<'de> Deserialize<'de> for MavenProxyEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        super::url_or_table(deserializer, Self::Simple, Self::Full)
    }
}

/// Maven upstream proxy with optional auth
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MavenProxy {
    pub url: String,
    #[serde(default, skip_serializing)]
    pub auth: Option<ProtectedString>,
}

impl MavenProxyEntry {
    pub fn url(&self) -> &str {
        match self {
            MavenProxyEntry::Simple(s) => s,
            MavenProxyEntry::Full(p) => &p.url,
        }
    }
    pub fn auth(&self) -> Option<&str> {
        use crate::secrets::expose_opt;
        match self {
            MavenProxyEntry::Simple(_) => None,
            MavenProxyEntry::Full(p) => expose_opt(&p.auth),
        }
    }
}

/// Default Maven upstream. Single source for the serde field-default and the
/// `Default` impl so a present-but-empty `[maven]` table keeps the upstream
/// instead of silently going local-only (the npm/pypi `#[serde(default)]`
/// divergence class — a bare default on a `Vec` yields an empty list).
fn default_maven_proxies() -> Vec<MavenProxyEntry> {
    vec![MavenProxyEntry::Simple(
        "https://repo1.maven.org/maven2".to_string(),
    )]
}

fn default_date_lookup_timeout() -> u64 {
    5
}

impl Default for MavenConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            proxies: default_maven_proxies(),
            proxy_timeout: 30,
            date_lookup_timeout: default_date_lookup_timeout(),
            checksum_verify: true,
            immutable_releases: true,
            metadata_ttl: 300,
            hosted_groups: Vec::new(),
            hosted_groups_enforcement: HostedGroupsEnforcement::default(),
            upstream_429_retryable: true,
        }
    }
}

impl MavenConfig {
    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_MAVEN_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_MAVEN_PROXIES") {
            self.proxies = val
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| {
                    let parts: Vec<&str> = s.trim().splitn(2, '|').collect();
                    if parts.len() > 1 {
                        MavenProxyEntry::Full(MavenProxy {
                            url: parts[0].to_string(),
                            auth: Some(ProtectedString::from(parts[1])),
                        })
                    } else {
                        MavenProxyEntry::Simple(parts[0].to_string())
                    }
                })
                .collect();
        }
        if let Ok(val) = env::var("NORA_MAVEN_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_MAVEN_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_MAVEN_DATE_LOOKUP_TIMEOUT") {
            super::super::parse_env_warn(
                "NORA_MAVEN_DATE_LOOKUP_TIMEOUT",
                &val,
                &mut self.date_lookup_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_MAVEN_CHECKSUM_VERIFY") {
            self.checksum_verify = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_MAVEN_IMMUTABLE_RELEASES") {
            self.immutable_releases = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_MAVEN_METADATA_TTL") {
            super::super::parse_env_warn("NORA_MAVEN_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_MAVEN_UPSTREAM_429_RETRYABLE") {
            self.upstream_429_retryable = !matches!(val.as_str(), "false" | "0");
        }
    }
}
