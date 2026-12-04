// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Curation layer configuration.

use crate::digest_quarantine::QuarantineMode;
use crate::registry_type::RegistryType;
use crate::secrets::ProtectedString;
use serde::{Deserialize, Serialize};
use std::env;

/// Curation operating mode.
///
/// - `off` — curation disabled, all requests pass through (default)
/// - `audit` — evaluate filters and log decisions, but never block
/// - `enforce` — evaluate filters and block requests that match a deny rule
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CurationMode {
    #[default]
    Off,
    Audit,
    Enforce,
}

impl std::fmt::Display for CurationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CurationMode::Off => write!(f, "off"),
            CurationMode::Audit => write!(f, "audit"),
            CurationMode::Enforce => write!(f, "enforce"),
        }
    }
}

impl std::str::FromStr for CurationMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "audit" => Ok(Self::Audit),
            "enforce" => Ok(Self::Enforce),
            other => Err(format!(
                "unknown curation mode {:?} — valid values: off, audit, enforce",
                other
            )),
        }
    }
}

/// Behavior when a curation filter returns an error or panics.
///
/// - `closed` — treat as blocked (fail-safe, default)
/// - `open` — treat as allowed (fail-open)
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CurationOnFailure {
    #[default]
    Closed,
    Open,
}

/// What curation makes of a proxied version whose trusted upstream release date stayed
/// unknown after every date source was tried (`[curation.<registry>] unknown_date`).
///
/// - `hold` — judged as released now: refused while `min_release_age` lasts; a version
///   NORA holds a cached copy of (Ansible, Go, Terraform) is dated by that copy's write time
/// - `log` — left undated, cached copy or not (min-release-age defers to the quarantine), with a
///   `[SECURITY] min-release-age unknown date` line and
///   `nora_curation_unknown_release_date_total{registry}`
///
/// Unset: `hold` for NuGet, `log` for every other registry.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum UnknownDate {
    Hold,
    Log,
}

impl std::str::FromStr for UnknownDate {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "hold" => Ok(Self::Hold),
            "log" => Ok(Self::Log),
            other => Err(format!(
                "unknown unknown_date {other:?} — valid values: hold, log"
            )),
        }
    }
}

/// Curation layer configuration.
///
/// # Environment Variables
/// - `NORA_CURATION_MODE` — off/audit/enforce (default: off)
/// - `NORA_CURATION_ON_FAILURE` — closed/open (default: closed)
/// - `NORA_CURATION_ALLOWLIST_PATH` — path to allowlist JSON file
/// - `NORA_CURATION_BLOCKLIST_PATH` — path to blocklist JSON file
/// - `NORA_CURATION_BYPASS_TOKEN` — token to bypass curation checks
/// - `NORA_CURATION_REQUIRE_INTEGRITY` — require integrity metadata (default: false)
/// - `NORA_CURATION_INTERNAL_NS` — comma-separated glob patterns
/// - `NORA_CURATION_MIN_RELEASE_AGE` — minimum release age (e.g., "7d", "24h", "1w")
/// - `NORA_CURATION_QUARANTINE` — quarantine mode: off/observe/enforce (default: off)
/// - `NORA_CURATION_QUARANTINE_TTL` — quarantine hold duration (e.g., "14d", "24h")
/// - `NORA_CURATION_RENOVATE_PRINCIPALS` — comma-separated `renovate_principals`
/// - `NORA_CURATION_<REGISTRY>_MIN_RELEASE_AGE` / `_QUARANTINE` / `_QUARANTINE_TTL` /
///   `_UNKNOWN_DATE` — per-registry overrides
/// - `NORA_CURATION_<REGISTRY>_ALLOW` — comma-separated `allow` entries exempt from
///   `min_release_age` (e.g., `NORA_CURATION_NUGET_ALLOW=Newtonsoft.Json@13.0.4,Microsoft.NETCore.*`)
/// - `NORA_CURATION_DOCKER_QUARANTINE_OBSERVE_FALLBACK` — `[curation.docker]
///   quarantine_observe_fallback` (default: false)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurationConfig {
    #[serde(default)]
    pub mode: CurationMode,
    /// Whether `mode` was written down (the config file or `NORA_CURATION_MODE`), rather than
    /// left at its default. An open proxy is the operator's decision only when it is (#1135).
    #[serde(skip)]
    pub mode_explicit: bool,
    #[serde(default)]
    pub on_failure: CurationOnFailure,
    #[serde(default)]
    pub allowlist_path: Option<String>,
    #[serde(default)]
    pub blocklist_path: Option<String>,
    /// Token to bypass curation. Should only be set via env var, not config file.
    #[serde(default, skip_serializing)]
    pub bypass_token: Option<ProtectedString>,
    #[serde(default)]
    pub require_integrity: bool,
    /// Glob patterns for internal namespaces that must never be proxied upstream.
    /// Always active regardless of curation mode (security boundary).
    #[serde(default)]
    pub internal_namespaces: Vec<String>,
    /// Minimum release age before a package is allowed (e.g., "7d", "24h", "1w").
    /// Packages published less than this duration ago are blocked.
    #[serde(default)]
    pub min_release_age: Option<String>,
    /// Digest quarantine mode: "off" (default), "observe", or "enforce".
    /// Tracks first-seen timestamps for proxy-fetched content digests.
    /// Invalid values are rejected at config parse time (ADR-8: security never silently disabled).
    #[serde(default)]
    pub quarantine: Option<QuarantineMode>,
    /// How long new digests are held in quarantine (e.g., "14d", "24h", "1w").
    #[serde(default)]
    pub quarantine_ttl: Option<String>,
    /// Principals (token owner or htpasswd user, exactly as authenticated) whose
    /// quarantine holds count as `client="renovate"` in `nora_quarantine_holds_total`
    /// rather than `consumer`: a dependency bot's lookups of tags nothing runs yet.
    /// Labels the metric only; the quarantine judges them as everyone else.
    #[serde(default)]
    pub renovate_principals: Vec<String>,
    /// Per-registry curation overrides. Overrides `min_release_age` per registry.
    #[serde(default)]
    pub npm: RegistryCurationOverride,
    #[serde(default)]
    pub pypi: RegistryCurationOverride,
    #[serde(default)]
    pub cargo: RegistryCurationOverride,
    #[serde(default)]
    pub go: RegistryCurationOverride,
    #[serde(default)]
    pub docker: RegistryCurationOverride,
    #[serde(default)]
    pub maven: RegistryCurationOverride,
    #[serde(default)]
    pub gems: RegistryCurationOverride,
    #[serde(default)]
    pub terraform: RegistryCurationOverride,
    #[serde(default)]
    pub ansible: RegistryCurationOverride,
    #[serde(default)]
    pub nuget: RegistryCurationOverride,
    #[serde(rename = "pub", default)]
    pub pub_dart: RegistryCurationOverride,
    #[serde(default)]
    pub conan: RegistryCurationOverride,
    #[serde(default)]
    pub rpm: RegistryCurationOverride,
    #[serde(default)]
    pub deb: RegistryCurationOverride,
    #[serde(default)]
    pub cpan: RegistryCurationOverride,
    #[serde(default)]
    pub helm: RegistryCurationOverride,
    #[serde(default)]
    pub apk: RegistryCurationOverride,
    #[serde(default)]
    pub github: RegistryCurationOverride,
    #[serde(default)]
    pub hashicorp: RegistryCurationOverride,
    #[serde(default)]
    pub composer: RegistryCurationOverride,
}

/// Per-registry curation override (used within `[curation.{registry}]`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistryCurationOverride {
    /// Override min_release_age for this specific registry.
    #[serde(default)]
    pub min_release_age: Option<String>,
    /// Override quarantine mode for this specific registry.
    #[serde(default)]
    pub quarantine: Option<QuarantineMode>,
    /// Override quarantine TTL for this specific registry.
    #[serde(default)]
    pub quarantine_ttl: Option<String>,
    /// Versions exempt from `min_release_age`: `"name@version"` (that version; npm
    /// `"@scope/name@1.0.0"`), `"name"` or `"name@*"` (every version of that package),
    /// `"prefix*"` or `"prefix*@*"` (every version of every package whose name starts
    /// with `prefix`: `"Microsoft.NETCore.*"`). Names and versions compare in the
    /// registry's form (NuGet case-insensitively, PyPI by PEP 503 name); see
    /// `curation::AllowEntry`. Exempts the age check only: the digest quarantine, the
    /// blocklist and internal namespaces still apply. Reloaded on SIGHUP with the rest
    /// of the curation policy.
    #[serde(default)]
    pub allow: Vec<String>,
    /// `hold` or `log` a version whose trusted release date stayed unknown; see
    /// [`UnknownDate`]. Reloaded on SIGHUP.
    #[serde(default)]
    pub unknown_date: Option<UnknownDate>,
    /// Docker only (`[curation.docker]`; validation refuses it elsewhere): under
    /// `quarantine = "observe"`, a tag that moved to a held digest answers with the copy
    /// NORA admitted for it, as `enforce` does, instead of the held digest. A tag with no
    /// admitted copy and a digest request are served as under observe: never a 403.
    #[serde(default)]
    pub quarantine_observe_fallback: bool,
}

impl Default for CurationConfig {
    fn default() -> Self {
        Self {
            mode: CurationMode::Off,
            mode_explicit: false,
            on_failure: CurationOnFailure::Closed,
            allowlist_path: None,
            blocklist_path: None,
            bypass_token: None,
            require_integrity: false,
            internal_namespaces: Vec::new(),
            min_release_age: None,
            quarantine: None,
            quarantine_ttl: None,
            renovate_principals: Vec::new(),
            npm: RegistryCurationOverride::default(),
            pypi: RegistryCurationOverride::default(),
            cargo: RegistryCurationOverride::default(),
            go: RegistryCurationOverride::default(),
            docker: RegistryCurationOverride::default(),
            maven: RegistryCurationOverride::default(),
            gems: RegistryCurationOverride::default(),
            terraform: RegistryCurationOverride::default(),
            ansible: RegistryCurationOverride::default(),
            nuget: RegistryCurationOverride::default(),
            pub_dart: RegistryCurationOverride::default(),
            conan: RegistryCurationOverride::default(),
            rpm: RegistryCurationOverride::default(),
            deb: RegistryCurationOverride::default(),
            cpan: RegistryCurationOverride::default(),
            helm: RegistryCurationOverride::default(),
            apk: RegistryCurationOverride::default(),
            github: RegistryCurationOverride::default(),
            hashicorp: RegistryCurationOverride::default(),
            composer: RegistryCurationOverride::default(),
        }
    }
}

impl CurationConfig {
    /// The `[curation.<registry>]` section of `rt`; `None` for Raw and Hugging Face,
    /// which have none.
    ///
    /// The `match` is exhaustive over [`RegistryType`], so a new registry is a
    /// compile error here until its section is declared — a hand-written list of
    /// sections once left out rpm, deb and cpan, and their `min_release_age` was
    /// read by nothing (#1098).
    pub fn registry_override(&self, rt: RegistryType) -> Option<&RegistryCurationOverride> {
        match rt {
            RegistryType::Docker => Some(&self.docker),
            RegistryType::Maven => Some(&self.maven),
            RegistryType::Npm => Some(&self.npm),
            RegistryType::Cargo => Some(&self.cargo),
            RegistryType::PyPI => Some(&self.pypi),
            RegistryType::Go => Some(&self.go),
            RegistryType::Raw => None,
            RegistryType::Gems => Some(&self.gems),
            RegistryType::Terraform => Some(&self.terraform),
            RegistryType::Ansible => Some(&self.ansible),
            RegistryType::Nuget => Some(&self.nuget),
            RegistryType::PubDart => Some(&self.pub_dart),
            RegistryType::Conan => Some(&self.conan),
            RegistryType::Rpm => Some(&self.rpm),
            RegistryType::Deb => Some(&self.deb),
            RegistryType::Cpan => Some(&self.cpan),
            RegistryType::Helm => Some(&self.helm),
            RegistryType::Apk => Some(&self.apk),
            RegistryType::Github => Some(&self.github),
            RegistryType::Hashicorp => Some(&self.hashicorp),
            RegistryType::Composer => Some(&self.composer),
            RegistryType::HuggingFace => None,
        }
    }

    /// The settings a SIGHUP reload does not apply, keyed as config.toml spells them, with
    /// their values: the digest quarantine, global and each registry's own.
    ///
    /// A reload swaps the curation engine, rebuilt from the file, and the bypass token. The
    /// digest quarantine is not in either: each format reads it from the configuration NORA
    /// started with, and the start decides whether the store of first-seen digests is loaded
    /// at all. A key is listed whether it is set or not, so a key removed from the file differs
    /// from the one NORA started with as a key set or changed does.
    ///
    /// The destructuring names every field, so a new key does not compile until it is
    /// placed on one side.
    pub fn unreloaded_settings(&self) -> Vec<(String, String)> {
        let Self {
            // In the engine a reload builds, or the bypass token it swaps.
            mode: _,
            allowlist_path: _,
            blocklist_path: _,
            bypass_token: _,
            require_integrity: _,
            internal_namespaces: _,
            min_release_age: _,
            // Whether `mode` was written down: read once, for the notice at start.
            mode_explicit: _,
            // Validation refuses any value but `closed`, and with it the reload.
            on_failure: _,
            quarantine,
            quarantine_ttl,
            renovate_principals,
            // A registry's own section, walked below through `registry_override`.
            npm: _,
            pypi: _,
            cargo: _,
            go: _,
            docker: _,
            maven: _,
            gems: _,
            terraform: _,
            ansible: _,
            nuget: _,
            pub_dart: _,
            conan: _,
            rpm: _,
            deb: _,
            cpan: _,
            helm: _,
            apk: _,
            github: _,
            hashicorp: _,
            composer: _,
        } = self;
        let mut settings = vec![
            ("curation.quarantine".to_string(), format!("{quarantine:?}")),
            (
                "curation.quarantine_ttl".to_string(),
                format!("{quarantine_ttl:?}"),
            ),
            (
                "curation.renovate_principals".to_string(),
                format!("{renovate_principals:?}"),
            ),
        ];
        for &rt in RegistryType::all() {
            let Some(own) = self.registry_override(rt) else {
                continue;
            };
            let RegistryCurationOverride {
                // In the engine a reload builds.
                min_release_age: _,
                allow: _,
                unknown_date: _,
                quarantine,
                quarantine_ttl,
                quarantine_observe_fallback,
            } = own;
            settings.push((
                format!("curation.{rt}.quarantine"),
                format!("{quarantine:?}"),
            ));
            settings.push((
                format!("curation.{rt}.quarantine_observe_fallback"),
                format!("{quarantine_observe_fallback:?}"),
            ));
            settings.push((
                format!("curation.{rt}.quarantine_ttl"),
                format!("{quarantine_ttl:?}"),
            ));
        }
        settings
    }

    /// Test-only: [`Self::registry_override`] to change, for tests that set a section of every
    /// registry in turn.
    #[cfg(test)]
    pub(crate) fn registry_override_mut(
        &mut self,
        rt: RegistryType,
    ) -> Option<&mut RegistryCurationOverride> {
        match rt {
            RegistryType::Docker => Some(&mut self.docker),
            RegistryType::Maven => Some(&mut self.maven),
            RegistryType::Npm => Some(&mut self.npm),
            RegistryType::Cargo => Some(&mut self.cargo),
            RegistryType::PyPI => Some(&mut self.pypi),
            RegistryType::Go => Some(&mut self.go),
            RegistryType::Raw => None,
            RegistryType::Gems => Some(&mut self.gems),
            RegistryType::Terraform => Some(&mut self.terraform),
            RegistryType::Ansible => Some(&mut self.ansible),
            RegistryType::Nuget => Some(&mut self.nuget),
            RegistryType::PubDart => Some(&mut self.pub_dart),
            RegistryType::Conan => Some(&mut self.conan),
            RegistryType::Rpm => Some(&mut self.rpm),
            RegistryType::Deb => Some(&mut self.deb),
            RegistryType::Cpan => Some(&mut self.cpan),
            RegistryType::Helm => Some(&mut self.helm),
            RegistryType::Apk => Some(&mut self.apk),
            RegistryType::Github => Some(&mut self.github),
            RegistryType::Hashicorp => Some(&mut self.hashicorp),
            RegistryType::Composer => Some(&mut self.composer),
            RegistryType::HuggingFace => None,
        }
    }

    /// Apply environment variable overrides for curation config.
    pub(super) fn apply_env_overrides(&mut self) -> Result<(), String> {
        if let Ok(val) = env::var("NORA_CURATION_MODE") {
            self.mode = val
                .parse::<CurationMode>()
                .map_err(|e| format!("NORA_CURATION_MODE={:?}: {}", val, e))?;
            self.mode_explicit = true;
        }
        if let Ok(val) = env::var("NORA_CURATION_ON_FAILURE") {
            self.on_failure = match val.to_lowercase().as_str() {
                "open" => CurationOnFailure::Open,
                _ => CurationOnFailure::Closed,
            };
        }
        if let Ok(val) = env::var("NORA_CURATION_ALLOWLIST_PATH") {
            self.allowlist_path = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_CURATION_BLOCKLIST_PATH") {
            self.blocklist_path = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_CURATION_BYPASS_TOKEN") {
            self.bypass_token = if val.is_empty() {
                None
            } else {
                Some(ProtectedString::new(val))
            };
        }
        if let Ok(val) = env::var("NORA_CURATION_REQUIRE_INTEGRITY") {
            self.require_integrity = val.to_lowercase() == "true" || val == "1";
        }
        if let Ok(val) = env::var("NORA_CURATION_INTERNAL_NS") {
            self.internal_namespaces = if val.is_empty() {
                Vec::new()
            } else {
                val.split(',').map(|s| s.trim().to_string()).collect()
            };
        }
        if let Ok(val) = env::var("NORA_CURATION_MIN_RELEASE_AGE") {
            self.min_release_age = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_CURATION_QUARANTINE") {
            self.quarantine = if val.is_empty() {
                None
            } else {
                Some(
                    val.parse::<QuarantineMode>()
                        .map_err(|e| format!("NORA_CURATION_QUARANTINE={:?}: {}", val, e))?,
                )
            };
        }
        if let Ok(val) = env::var("NORA_CURATION_QUARANTINE_TTL") {
            self.quarantine_ttl = if val.is_empty() { None } else { Some(val) };
        }
        if let Ok(val) = env::var("NORA_CURATION_RENOVATE_PRINCIPALS") {
            self.renovate_principals = val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
        }

        // Per-registry curation overrides
        for (env_suffix, field) in [
            ("NPM", &mut self.npm),
            ("PYPI", &mut self.pypi),
            ("CARGO", &mut self.cargo),
            ("GO", &mut self.go),
            ("DOCKER", &mut self.docker),
            ("MAVEN", &mut self.maven),
            ("GEMS", &mut self.gems),
            ("TERRAFORM", &mut self.terraform),
            ("ANSIBLE", &mut self.ansible),
            ("NUGET", &mut self.nuget),
            ("PUB", &mut self.pub_dart),
            ("CONAN", &mut self.conan),
            ("RPM", &mut self.rpm),
            ("DEB", &mut self.deb),
            ("CPAN", &mut self.cpan),
            ("HELM", &mut self.helm),
            ("APK", &mut self.apk),
            ("GITHUB", &mut self.github),
            ("HASHICORP", &mut self.hashicorp),
            ("COMPOSER", &mut self.composer),
        ] {
            if let Ok(val) = env::var(format!("NORA_CURATION_{}_MIN_RELEASE_AGE", env_suffix)) {
                field.min_release_age = if val.is_empty() { None } else { Some(val) };
            }
            if let Ok(val) = env::var(format!("NORA_CURATION_{}_QUARANTINE", env_suffix)) {
                field.quarantine = if val.is_empty() {
                    None
                } else {
                    Some(val.parse::<QuarantineMode>().map_err(|e| {
                        format!("NORA_CURATION_{}_QUARANTINE={:?}: {}", env_suffix, val, e)
                    })?)
                };
            }
            if let Ok(val) = env::var(format!("NORA_CURATION_{}_QUARANTINE_TTL", env_suffix)) {
                field.quarantine_ttl = if val.is_empty() { None } else { Some(val) };
            }
            if let Ok(val) = env::var(format!("NORA_CURATION_{}_UNKNOWN_DATE", env_suffix)) {
                field.unknown_date = if val.is_empty() {
                    None
                } else {
                    Some(val.parse::<UnknownDate>().map_err(|e| {
                        format!("NORA_CURATION_{}_UNKNOWN_DATE={:?}: {}", env_suffix, val, e)
                    })?)
                };
            }
            if let Ok(val) = env::var(format!("NORA_CURATION_{}_ALLOW", env_suffix)) {
                field.allow = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
            }
        }
        if let Ok(val) = env::var("NORA_CURATION_DOCKER_QUARANTINE_OBSERVE_FALLBACK") {
            self.docker.quarantine_observe_fallback = val.to_lowercase() == "true" || val == "1";
        }

        Ok(())
    }

    /// `quarantine_observe_fallback` set in a section other than `[curation.docker]`, where
    /// nothing reads it.
    pub fn observe_fallback_errors(&self) -> Vec<String> {
        RegistryType::all()
            .iter()
            .filter(|&&rt| rt != RegistryType::Docker)
            .filter(|&&rt| {
                self.registry_override(rt)
                    .is_some_and(|s| s.quarantine_observe_fallback)
            })
            .map(|rt| {
                format!("curation.{rt}.quarantine_observe_fallback is read only under [curation.docker]")
            })
            .collect()
    }

    /// Every `min_release_age` and `quarantine_ttl`, global and per registry, that
    /// does not parse as a duration, named by key and value. A configuration error
    /// in every mode (#1099): the quarantine fell back to 14 days on one without a
    /// word, and outside enforce mode an unparsable minimum age was only logged.
    pub fn duration_errors(&self) -> Vec<String> {
        // (key, value, a zero turns it off): only a registry's own min_release_age.
        let mut durations = vec![
            (
                "curation.min_release_age".to_string(),
                self.min_release_age.as_deref(),
                false,
            ),
            (
                "curation.quarantine_ttl".to_string(),
                self.quarantine_ttl.as_deref(),
                false,
            ),
        ];
        for &rt in RegistryType::all() {
            if let Some(section) = self.registry_override(rt) {
                durations.push((
                    format!("curation.{rt}.min_release_age"),
                    section.min_release_age.as_deref(),
                    true,
                ));
                durations.push((
                    format!("curation.{rt}.quarantine_ttl"),
                    section.quarantine_ttl.as_deref(),
                    false,
                ));
            }
        }
        durations
            .into_iter()
            .filter_map(|(key, value, zero_ok)| {
                let value = value?;
                let parsed = if zero_ok {
                    crate::curation::parse_duration_or_zero(value)
                } else {
                    crate::curation::parse_duration(value)
                };
                let error = parsed.err()?;
                Some(format!("{key}=\"{value}\" is not a duration: {error}"))
            })
            .collect()
    }
}
