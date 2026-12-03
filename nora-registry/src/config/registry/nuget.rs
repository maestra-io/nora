// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NugetConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default = "default_nuget_proxy",
        deserialize_with = "super::super::deserialize_upstream"
    )]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing)]
    pub proxy_auth: Option<ProtectedString>,
    #[serde(default = "super::super::default_timeout")]
    pub proxy_timeout: u64,
    /// Per-attempt timeout (seconds, connect to last body byte) for the registration
    /// index/page and the version list. One retry follows a 5xx or transport error.
    #[serde(default = "default_nuget_metadata_timeout")]
    pub metadata_proxy_timeout: u64,
    #[serde(default = "super::super::default_metadata_ttl")]
    pub metadata_ttl: i64,
    #[serde(default = "super::super::default_true")]
    pub serve_stale: bool,
    /// Stale-while-revalidate bound (seconds) for the version list and the registration
    /// index and pages. With `serve_stale`, a copy past `metadata_ttl` is answered at once
    /// and refreshed behind the response only while it was written or revalidated within
    /// this window; an older copy is revalidated before the answer, so a request after an
    /// idle period sees the versions published meanwhile. `0` always revalidates first,
    /// `-1` puts no bound. An upstream outage still serves a copy of any age. Env:
    /// `NORA_NUGET_MAX_STALE`.
    #[serde(default = "default_nuget_max_stale")]
    pub max_stale: i64,
    /// Revalidate stale metadata with a conditional request (`If-None-Match` /
    /// `If-Modified-Since`) instead of always re-downloading the full body.
    /// Fail-open: any error falls back to a full fetch. nuget.org returns
    /// validators (ETag + Last-Modified) on both the flat-container version list
    /// and the registration index, so a 304 avoids the download.
    #[serde(default = "super::super::default_true")]
    pub revalidate: bool,
    #[serde(default = "default_nuget_search")]
    pub search_service: String,
    #[serde(default = "default_nuget_autocomplete")]
    pub autocomplete: String,
    /// Hosted feed (Maestra fork): PR pre-release versions (`X.Y.Z-pr.*`) older than
    /// this many days are deleted by the hosted retention pass, unless they are among
    /// the `hosted_pr_keep_last` newest of their ID. Stable and other pre-release
    /// versions are never touched. 0 = keep every PR version. Env:
    /// `NORA_NUGET_HOSTED_PR_RETENTION_DAYS`.
    #[serde(default = "default_hosted_pr_retention_days")]
    pub hosted_pr_retention_days: u32,
    /// Newest PR pre-release versions per ID kept regardless of age. 0 = age alone
    /// decides. Env: `NORA_NUGET_HOSTED_PR_KEEP_LAST`.
    #[serde(default = "default_hosted_pr_keep_last")]
    pub hosted_pr_keep_last: u32,
    /// Package ids NORA hosts (#1210), as patterns like `curation.internal_namespaces`
    /// (`corp.**`, `corp*`, an exact id), case-insensitive. Such an id is NORA's own before
    /// anything of it is stored: no upstream is asked for it, by downloads, metadata, search or
    /// autocomplete. Read at startup only: a SIGHUP does not change it. Maestra: they are internal
    /// namespaces of NuGet alone (`curation.internal_namespaces` semantics, the same filter).
    #[serde(default)]
    pub hosted_ids: Vec<String>,
}

fn default_hosted_pr_retention_days() -> u32 {
    30
}

fn default_hosted_pr_keep_last() -> u32 {
    20
}

fn default_nuget_proxy() -> Option<String> {
    Some("https://api.nuget.org".to_string())
}

fn default_nuget_search() -> String {
    "https://azuresearch-usnc.nuget.org/query".to_string()
}

fn default_nuget_autocomplete() -> String {
    "https://azuresearch-usnc.nuget.org/autocomplete".to_string()
}

/// One hour, 12 x the default `metadata_ttl`: a package a CI wave keeps asking for is
/// refreshed every TTL and never gets near it; one idle for longer is revalidated first.
fn default_nuget_max_stale() -> i64 {
    3600
}

/// 10 s: a large registration index (hundreds of versions) on a busy link takes
/// longer than the former 2 s, and every timeout on a cold key is a failed restore.
fn default_nuget_metadata_timeout() -> u64 {
    10
}

impl Default for NugetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            proxy: default_nuget_proxy(),
            proxy_auth: None,
            proxy_timeout: 30,
            metadata_proxy_timeout: default_nuget_metadata_timeout(),
            metadata_ttl: 300,
            serve_stale: true,
            max_stale: default_nuget_max_stale(),
            revalidate: true,
            search_service: default_nuget_search(),
            autocomplete: default_nuget_autocomplete(),
            hosted_pr_retention_days: default_hosted_pr_retention_days(),
            hosted_pr_keep_last: default_hosted_pr_keep_last(),
            hosted_ids: Vec::new(),
        }
    }
}

impl NugetConfig {
    pub(in crate::config) fn apply_env_overrides(&mut self) {
        if let Ok(val) = env::var("NORA_NUGET_ENABLED") {
            self.enabled = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_NUGET_PROXY") {
            self.proxy = super::super::upstream_setting(val);
        }
        if let Ok(val) = env::var("NORA_NUGET_PROXY_AUTH") {
            self.proxy_auth = if val.is_empty() {
                None
            } else {
                Some(ProtectedString::new(val))
            };
        }
        if let Ok(val) = env::var("NORA_NUGET_PROXY_TIMEOUT") {
            super::super::parse_env_warn("NORA_NUGET_PROXY_TIMEOUT", &val, &mut self.proxy_timeout);
        }
        if let Ok(val) = env::var("NORA_NUGET_METADATA_TIMEOUT") {
            super::super::parse_env_warn(
                "NORA_NUGET_METADATA_TIMEOUT",
                &val,
                &mut self.metadata_proxy_timeout,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_METADATA_TTL") {
            super::super::parse_env_warn("NORA_NUGET_METADATA_TTL", &val, &mut self.metadata_ttl);
        }
        if let Ok(val) = env::var("NORA_NUGET_SERVE_STALE") {
            self.serve_stale = !matches!(val.as_str(), "false" | "0");
        }
        if let Ok(val) = env::var("NORA_NUGET_MAX_STALE") {
            super::super::parse_env_warn("NORA_NUGET_MAX_STALE", &val, &mut self.max_stale);
        }
        if let Ok(val) = env::var("NORA_NUGET_REVALIDATE") {
            self.revalidate = !matches!(val.as_str(), "false" | "0");
        }
        if let Ok(val) = env::var("NORA_NUGET_HOSTED_IDS") {
            self.hosted_ids = val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
        }
        if let Ok(val) = env::var("NORA_NUGET_SEARCH_SERVICE") {
            if !val.is_empty() {
                self.search_service = val;
            }
        }
        if let Ok(val) = env::var("NORA_NUGET_AUTOCOMPLETE") {
            if !val.is_empty() {
                self.autocomplete = val;
            }
        }
        if let Ok(val) = env::var("NORA_NUGET_HOSTED_PR_RETENTION_DAYS") {
            super::super::parse_env_warn(
                "NORA_NUGET_HOSTED_PR_RETENTION_DAYS",
                &val,
                &mut self.hosted_pr_retention_days,
            );
        }
        if let Ok(val) = env::var("NORA_NUGET_HOSTED_PR_KEEP_LAST") {
            super::super::parse_env_warn(
                "NORA_NUGET_HOSTED_PR_KEEP_LAST",
                &val,
                &mut self.hosted_pr_keep_last,
            );
        }
    }
}
