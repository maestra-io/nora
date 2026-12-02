// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! In-memory repository index, rebuilt in the background.
//!
//! Design:
//! - Built at startup and every [`REFRESH_INTERVAL`] ([`RepoIndex::refresh`]), and
//!   after a write that invalidates it, at most as often as its build cost allows
//!   ([`REBUILD_COOLDOWN_FACTOR`])
//! - A request never runs a full rebuild: it starts one in the background and waits
//!   at most [`REBUILD_WAIT`], then serves the stale index, or an empty one with
//!   [`RepoIndex::is_ready`] false before the first build (R2 listings of a large
//!   registry take minutes; a proxy in front of the UI gives up first)
//! - Single rebuild at a time per registry (rebuild_lock)
//! - Arc<Vec> for zero-cost reads

use crate::registry_type::RegistryType;
use crate::storage::{FileMeta, Storage};
use crate::ui::components::format_timestamp;
use crate::validation::ends_with_ci;
use crate::AppState;
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tracing::info;

/// How long a read waits for the rebuilds it started before serving what is cached:
/// a small registry still answers fresh right after a write, a large one never holds
/// the request.
const REBUILD_WAIT: Duration = Duration::from_millis(250);

/// Full background rebuild cadence: picks up writes made outside this process
/// (`nora import`, `nora nuget rebuild`, a restore).
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(600);

/// A build that took longer than this is a large registry (many LIST pages on R2).
/// Shorter builds are cheap enough to run on every invalidation.
const CHEAP_BUILD: Duration = Duration::from_secs(2);

/// After a build that was not cheap, invalidations start the next one only after this
/// many times its duration (capped at [`REFRESH_INTERVAL`]), so the listing of a busy
/// registry takes under 5% of the time instead of running back to back (R4-P09: every
/// cached artifact marks the index dirty, and the 60 s gauge tick relisted the whole
/// prefix each time). The periodic refresh and an admin reindex are not held back.
const REBUILD_COOLDOWN_FACTOR: u32 = 20;

/// Repository info for UI display
#[derive(Debug, Clone, Serialize, Default)]
pub struct RepoInfo {
    pub name: String,
    pub versions: usize,
    pub size: u64,
    pub updated: String,
    /// True for root-level files in raw storage (not directories)
    #[serde(default)]
    pub is_file: bool,
    /// Newest modification time (epoch seconds) behind `updated`, so a page that folds
    /// entries together can take the newest of them (#1216).
    #[serde(skip)]
    pub modified: u64,
}

/// Index for a single registry type
pub struct RegistryIndex {
    data: RwLock<Arc<Vec<RepoInfo>>>,
    dirty: AtomicBool,
    /// A build has completed: before that, an empty `data` means "not indexed yet".
    ready: AtomicBool,
    rebuild_lock: AsyncMutex<()>,
    /// Until then a dirty index is served stale instead of rebuilt by a read or the
    /// gauge tick ([`REBUILD_COOLDOWN_FACTOR`]). `None`: the last build was cheap.
    cooldown_until: parking_lot::Mutex<Option<tokio::time::Instant>>,
}

impl RegistryIndex {
    pub fn new() -> Self {
        Self {
            data: RwLock::new(Arc::new(Vec::new())),
            dirty: AtomicBool::new(true),
            ready: AtomicBool::new(false),
            rebuild_lock: AsyncMutex::new(()),
            cooldown_until: parking_lot::Mutex::new(None),
        }
    }

    /// Mark index as needing rebuild
    pub fn invalidate(&self) {
        self.dirty.store(true, Ordering::Release);
    }

    fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    /// Dirty, and far enough from its last expensive build to be rebuilt on demand.
    fn wants_rebuild(&self) -> bool {
        self.is_dirty()
            && self
                .cooldown_until
                .lock()
                .is_none_or(|until| tokio::time::Instant::now() >= until)
    }

    /// Record how long a build took: an expensive one holds back the next on-demand build.
    fn built_in(&self, elapsed: Duration) {
        *self.cooldown_until.lock() = (elapsed > CHEAP_BUILD).then(|| {
            tokio::time::Instant::now() + (elapsed * REBUILD_COOLDOWN_FACTOR).min(REFRESH_INTERVAL)
        });
    }

    fn get_cached(&self) -> Arc<Vec<RepoInfo>> {
        Arc::clone(&self.data.read())
    }

    /// Store a finished build. `dirty` is cleared when the build starts, so a write
    /// that lands during the build leaves the index dirty for the next one.
    fn set(&self, data: Vec<RepoInfo>) {
        *self.data.write() = Arc::new(data);
        self.ready.store(true, Ordering::Release);
    }

    pub fn count(&self) -> usize {
        // A directory that holds only generated metadata/sidecars — e.g. Maven's
        // artifact-level `maven-metadata.xml`, which lands in the parent dir of
        // the version dirs — materialises as a RepoInfo with zero versions. It
        // is not a repository, so it must not inflate the per-registry count
        // that `/api/ui/stats` and `nora_artifacts_total` report (it would show
        // maven:2 for a single pushed jar). Size is unaffected: `total_size`
        // sums every bucket, so `storage_bytes` stays == on-disk `du`.
        self.data.read().iter().filter(|r| r.versions > 0).count()
    }

    /// Sum of artifact bytes in this registry's cached index (no rebuild).
    pub fn total_size(&self) -> u64 {
        self.data.read().iter().map(|r| r.size).sum()
    }
}

impl Default for RegistryIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// Main repository index for all registries
pub struct RepoIndex {
    indexes: HashMap<RegistryType, RegistryIndex>,
    /// Epoch-seconds of the last accepted admin reindex (0 = never). Used to
    /// debounce operator-triggered reindex so a tight `reindex + read` loop
    /// cannot amplify into repeated full-storage scans (see `try_accept_reindex`).
    last_reindex: AtomicU64,
}

impl RepoIndex {
    pub fn new() -> Self {
        let mut indexes = HashMap::new();
        for rt in RegistryType::all() {
            indexes.insert(*rt, RegistryIndex::new());
        }
        Self {
            indexes,
            last_reindex: AtomicU64::new(0),
        }
    }

    /// Invalidate a specific registry index
    pub fn invalidate(&self, registry: &str) {
        if let Some(rt) = RegistryType::from_str_opt(registry) {
            if let Some(idx) = self.indexes.get(&rt) {
                idx.invalidate();
            }
        }
    }

    /// Invalidate every registry index so each rebuilds from storage on next read.
    /// Backs the admin reindex endpoint for the "rescan all paths" case.
    pub fn invalidate_all(&self) {
        for idx in self.indexes.values() {
            idx.invalidate();
        }
    }

    /// Debounce gate for operator-triggered reindex. Returns `Ok(())` and records
    /// `now_epoch` if at least `min_interval` seconds have passed since the last
    /// accepted reindex; otherwise returns `Err(retry_after_secs)` without
    /// recording. This is the one DoS control that holds even when HTTP rate
    /// limiting is disabled in config.
    pub fn try_accept_reindex(&self, now_epoch: u64, min_interval: u64) -> Result<(), u64> {
        let last = self.last_reindex.load(Ordering::Acquire);
        if last != 0 {
            let elapsed = now_epoch.saturating_sub(last);
            if elapsed < min_interval {
                return Err(min_interval - elapsed);
            }
        }
        self.last_reindex.store(now_epoch, Ordering::Release);
        Ok(())
    }

    fn index(&self, registry: &str) -> Option<(RegistryType, &RegistryIndex)> {
        let rt = RegistryType::from_str_opt(registry)?;
        Some((rt, self.indexes.get(&rt)?))
    }

    /// The cached index of `registry` (`state` is the AppState holding this index).
    /// A dirty index is rebuilt in the background; see [`settle`](Self::settle).
    pub async fn get(&self, registry: &str, state: &AppState) -> Arc<Vec<RepoInfo>> {
        let Some((rt, index)) = self.index(registry) else {
            return Arc::default();
        };
        self.settle([rt], state).await;
        index.get_cached()
    }

    /// Start a background rebuild of every dirty index among `registries` and wait for
    /// them, together, at most [`REBUILD_WAIT`]. Never waits on a whole rebuild. An index
    /// whose last build was expensive stays stale until its cooldown ends.
    pub async fn settle(
        &self,
        registries: impl IntoIterator<Item = RegistryType>,
        state: &AppState,
    ) {
        let rebuilds: Vec<_> = registries
            .into_iter()
            .filter(|rt| {
                self.indexes
                    .get(rt)
                    .is_some_and(RegistryIndex::wants_rebuild)
            })
            .map(|rt| {
                let state = state.clone();
                tokio::spawn(async move { state.repo_index.rebuild(rt, &state).await })
            })
            .collect();
        if !rebuilds.is_empty() {
            // On timeout the tasks are detached, not cancelled: the rebuilds complete.
            let _ = tokio::time::timeout(REBUILD_WAIT, futures::future::join_all(rebuilds)).await;
        }
    }

    /// False until the first build of `registry` completes: its index is empty because
    /// it is not built yet, not because the registry is.
    pub fn is_ready(&self, registry: &str) -> bool {
        self.index(registry)
            .is_none_or(|(_, idx)| idx.ready.load(Ordering::Acquire))
    }

    /// Rebuild every enabled registry's index now (startup, then every
    /// [`REFRESH_INTERVAL`]). Reads keep serving the previous index meanwhile.
    pub async fn refresh(&self, state: &AppState) {
        futures::future::join_all(state.enabled_registries.iter().map(|&rt| async move {
            if let Some(idx) = self.indexes.get(&rt) {
                idx.invalidate();
            }
            self.rebuild(rt, state).await;
        }))
        .await;
    }

    /// Rebuild one registry's index if it is dirty, one rebuild per registry at a time.
    pub(crate) async fn rebuild(&self, reg_type: RegistryType, state: &AppState) {
        let Some(index) = self.indexes.get(&reg_type) else {
            return;
        };
        let _guard = index.rebuild_lock.lock().await;
        // Cleared before the build, so a write during it marks the result stale again.
        if !index.dirty.swap(false, Ordering::AcqRel) {
            return; // another rebuild already covered every invalidation
        }
        let started = tokio::time::Instant::now();
        let built = build(reg_type, state).await;
        index.built_in(started.elapsed());
        match built {
            Some(data) => {
                info!(
                    registry = reg_type.as_str(),
                    count = data.len(),
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "Index rebuilt"
                );
                index.set(data);
            }
            None => {
                // Storage list failed mid-rebuild. Leave the index dirty so the next
                // read retries instead of caching an empty result as fresh: otherwise
                // a transient storage error during a restore/resync would make the UI
                // report zero artifacts on healthy data.
                index.invalidate();
                tracing::warn!(
                    registry = reg_type.as_str(),
                    "index rebuild skipped: storage list failed; serving stale index"
                );
            }
        }
    }

    /// Get counts for stats (no rebuild, just current state)
    pub fn counts(&self) -> HashMap<RegistryType, usize> {
        self.indexes
            .iter()
            .map(|(rt, idx)| (*rt, idx.count()))
            .collect()
    }

    /// Get total artifact bytes per registry from the cached index (no rebuild).
    pub fn sizes(&self) -> HashMap<RegistryType, u64> {
        self.indexes
            .iter()
            .map(|(rt, idx)| (*rt, idx.total_size()))
            .collect()
    }
}

impl Default for RepoIndex {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Index builders
// ============================================================================

async fn build(reg_type: RegistryType, state: &AppState) -> Option<Vec<RepoInfo>> {
    let storage = &state.storage;
    match reg_type {
        RegistryType::Docker => build_docker_index(storage).await,
        RegistryType::Maven => build_maven_index(storage).await,
        RegistryType::Npm => build_npm_index(storage).await,
        RegistryType::Cargo => build_cargo_index(storage).await,
        RegistryType::PyPI => build_pypi_index(storage).await,
        RegistryType::Go => build_go_index(storage).await,
        RegistryType::Raw => build_raw_index(storage).await,
        RegistryType::Nuget => build_nuget_index(state).await,
        RegistryType::Gems => build_gems_index(storage).await,
        RegistryType::Terraform => build_terraform_index(storage).await,
        RegistryType::Ansible => build_ansible_index(storage).await,
        RegistryType::PubDart => {
            let (p, s) = crate::registry::pub_dart::INDEX_PATTERN;
            build_generic_index(storage, p, s).await
        }
        RegistryType::Conan => build_conan_index(storage).await,
        #[cfg(feature = "rpm")]
        RegistryType::Rpm => {
            let (p, s) = crate::registry::rpm::INDEX_PATTERN;
            build_generic_index(storage, p, s).await
        }
        #[cfg(feature = "deb")]
        RegistryType::Deb => {
            let (p, s) = crate::registry::deb::INDEX_PATTERN;
            build_generic_index(storage, p, s).await
        }
        // Compiled out: nothing of that format is served or indexed.
        #[cfg(not(all(feature = "rpm", feature = "deb")))]
        #[allow(unreachable_patterns)]
        RegistryType::Rpm | RegistryType::Deb => Some(Vec::new()),
        RegistryType::Cpan => build_cpan_index(storage).await,
        RegistryType::HuggingFace => build_hf_index(storage).await,
        RegistryType::Composer => build_composer_index(storage).await,
        RegistryType::Helm => {
            let (p, s) = crate::registry::helm::INDEX_PATTERN;
            build_generic_index(storage, p, s).await
        }
        RegistryType::Apk => {
            let (p, s) = crate::registry::apk::INDEX_PATTERN;
            build_generic_index(storage, p, s).await
        }
        RegistryType::Github => {
            let (p, s) = crate::registry::github::INDEX_PATTERN;
            build_index_by_segments(storage, p, s, 2).await
        }
        RegistryType::Hashicorp => {
            let (p, s) = crate::registry::hashicorp::INDEX_PATTERN;
            build_generic_index(storage, p, s).await
        }
    }
}

/// List storage keys under `prefix` for an index rebuild. Returns `None` (not an
/// empty Vec) when the listing itself fails, so the caller can keep the existing
/// index dirty and retry rather than caching a falsely-empty result as fresh.
async fn list_keys(storage: &Storage, prefix: &str) -> Option<Vec<(String, FileMeta)>> {
    match storage.list_with_meta(prefix).await {
        Ok(keys) => Some(keys),
        Err(e) => {
            tracing::warn!(prefix, error = %e, "index rebuild: storage list failed");
            None
        }
    }
}

async fn build_docker_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "docker/").await?;
    let mut repos: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        // The .stats.json pull-stats sidecar (#1114) is bytes on disk, not a tag:
        // its size counts below, the tag count skips it.
        if ends_with_ci(key, ".meta.json") {
            continue;
        }

        if let Some(rest) = key.strip_prefix("docker/") {
            // Support both single-segment and namespaced images:
            // docker/alpine/manifests/latest.json → name="alpine"
            // docker/library/alpine/blobs/sha256:... → name="library/alpine"
            let parts: Vec<_> = rest.split('/').collect();
            // Repo name = everything before the "manifests"/"blobs" segment.
            let Some(boundary) = parts.iter().position(|&p| p == "manifests" || p == "blobs")
            else {
                continue;
            };
            if boundary < 1 {
                continue;
            }
            let raw_name = parts[..boundary].join("/");
            // A push under a registry host or prefix is listed under the name it was pushed as.
            let name = match raw_name
                .strip_prefix(crate::config::QUALIFIED_PUSH_ROOT)
                .and_then(|rest| rest.strip_prefix('/'))
            {
                Some(qualified) => qualified.to_string(),
                None => crate::registry::docker::strip_docker_namespace(&raw_name).to_string(),
            };
            let entry = repos.entry(name).or_insert((0, 0, 0));

            // Size = ACTUAL on-disk bytes of every file in the repo (blobs +
            // manifests), each counted once. The old code summed the manifest's
            // declared config+layer sizes — a "virtual" size that multi-counts
            // layers shared across tags and ignores real storage, so a 7.2G
            // image tree could be reported as something else entirely (#588).
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }

            // Count = number of distinct tags. Each push writes BOTH a
            // tag manifest (`manifests/<tag>.json`) and a content-addressed
            // `manifests/sha256:<digest>.json`; counting both double-counted
            // every image (#588). Count only the tag form.
            if parts[boundary] == "manifests"
                && parts.len() == boundary + 2
                && crate::registry::docker::tag_from_manifest_file(parts[boundary + 1]).is_some()
            {
                entry.0 += 1;
            }
        }
    }

    Some(to_sorted_vec(repos))
}

async fn build_maven_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "maven/").await?;
    let mut repos: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("maven/") {
            let parts: Vec<_> = rest.split('/').collect();
            if parts.len() >= 2 {
                let path = parts[..parts.len() - 1].join("/");
                let entry = repos.entry(path).or_insert((0, 0, 0));
                // A Maven artifact ships with a swarm of sidecars — `.sha1`,
                // `.md5`, `.sha256`, `.sha512` and `maven-metadata.xml` — none
                // of which are separate artifacts. Count only primary files so
                // the dashboard doesn't report 5× the real artifact count
                // (#588). Sidecar bytes still count toward size (= on-disk du).
                let is_metadata = key.ends_with("maven-metadata.xml");
                if !crate::gc::is_checksum_sidecar(key) && !is_metadata {
                    entry.0 += 1;
                }

                entry.1 += meta.size;
                if meta.modified > entry.2 {
                    entry.2 = meta.modified;
                }
            }
        }
    }

    Some(to_sorted_vec(repos))
}

async fn build_npm_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "npm/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    // Count tarballs instead of parsing metadata.json (faster than parsing JSON)
    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("npm/") {
            // Pattern: npm/{package}/tarballs/{file}.tgz
            // Scoped:  npm/@scope/package/tarballs/{file}.tgz
            if rest.contains("/tarballs/") && ends_with_ci(key, ".tgz") {
                let parts: Vec<_> = rest.split('/').collect();
                if !parts.is_empty() {
                    // Scoped packages: @scope/package → parts[0]="@scope", parts[1]="package"
                    let name = if parts[0].starts_with('@') && parts.len() >= 4 {
                        format!("{}/{}", parts[0], parts[1])
                    } else {
                        parts[0].to_string()
                    };
                    let entry = packages.entry(name).or_insert((0, 0, 0));
                    entry.0 += 1;

                    entry.1 += meta.size;
                    if meta.modified > entry.2 {
                        entry.2 = meta.modified;
                    }
                }
            }
        }
    }

    Some(to_sorted_vec(packages))
}

async fn build_cargo_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "cargo/").await?;
    let mut crates: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if ends_with_ci(key, ".crate") {
            if let Some(rest) = key.strip_prefix("cargo/") {
                let parts: Vec<_> = rest.split('/').collect();
                if !parts.is_empty() {
                    let name = parts[0].to_string();
                    let entry = crates.entry(name).or_insert((0, 0, 0));
                    entry.0 += 1;

                    entry.1 += meta.size;
                    if meta.modified > entry.2 {
                        entry.2 = meta.modified;
                    }
                }
            }
        }
    }

    Some(to_sorted_vec(crates))
}

async fn build_pypi_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "pypi/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("pypi/") {
            let parts: Vec<_> = rest.split('/').collect();
            if parts.len() >= 2 {
                let name = parts[0].to_string();
                let entry = packages.entry(name).or_insert((0, 0, 0));
                // Count only real distribution files — a checksum sidecar
                // (`<file>.sha256`, #588), a `<file>.metadata` or a project's
                // bookkeeping JSON is not a separate artifact. Their bytes still
                // count toward size so the total matches on-disk du.
                if parts.len() == 2 && crate::registry::is_pypi_dist_filename(parts[1]) {
                    entry.0 += 1;
                }

                entry.1 += meta.size;
                if meta.modified > entry.2 {
                    entry.2 = meta.modified;
                }
            }
        }
    }

    // A package NORA holds only the release dates of has no artifact to list.
    packages.retain(|_, entry| entry.0 > 0);
    Some(to_sorted_vec(packages))
}

async fn build_go_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "go/").await?;
    let mut modules: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("go/") {
            // Pattern: go/{module}/@v/{version}.zip
            // Count .zip files as versions (authoritative artifacts)
            if rest.contains("/@v/") && ends_with_ci(key, ".zip") {
                // Extract module path: everything before /@v/
                if let Some(pos) = rest.rfind("/@v/") {
                    let module = &rest[..pos];
                    let entry = modules.entry(module.to_string()).or_insert((0, 0, 0));
                    entry.0 += 1;

                    entry.1 += meta.size;
                    if meta.modified > entry.2 {
                        entry.2 = meta.modified;
                    }
                }
            }
        }
    }

    Some(to_sorted_vec(modules))
}

async fn build_raw_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "raw/").await?;
    // (count, size, modified, is_file)
    let mut groups: HashMap<String, (usize, u64, u64, bool)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("raw/") {
            let is_root_file = !rest.contains('/');
            let group = rest.split('/').next().unwrap_or(rest).to_string();
            let entry = groups.entry(group).or_insert((0, 0, 0, is_root_file));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    let mut result: Vec<_> = groups
        .into_iter()
        .map(|(name, (versions, size, modified, is_file))| RepoInfo {
            name,
            versions,
            size,
            updated: if modified > 0 {
                format_timestamp(modified)
            } else {
                "N/A".to_string()
            },
            is_file,
            modified,
        })
        .collect();

    // Directories first (alphabetical), then files (alphabetical)
    result.sort_by(|a, b| a.is_file.cmp(&b.is_file).then_with(|| a.name.cmp(&b.name)));
    Some(result)
}

/// Terraform: provider packages live at `terraform/download/{ns}/{type}/{ver}/{file}.zip`
/// (one zip per os/arch), so the repo is `{ns}/{type}` and the count is distinct
/// versions. The generic builder took the first segment and showed one repo, "download".
async fn build_terraform_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let (prefix, suffix) = crate::registry::terraform::INDEX_PATTERN;
    let prefix = format!("{prefix}download/");
    let keys = list_keys(storage, &prefix).await?;
    let mut packages: HashMap<String, (std::collections::HashSet<String>, u64, u64)> =
        HashMap::new();
    for (key, meta) in &keys {
        let Some(rest) = key.strip_prefix(&prefix).filter(|_| key.ends_with(suffix)) else {
            continue;
        };
        let parts: Vec<&str> = rest.splitn(4, '/').collect();
        // Only `{ns}/{type}/{ver}/{file}.zip`: a zip under an extra directory is not a
        // provider package, and the detail page would reject it anyway.
        if parts.len() < 4 || parts[3].contains('/') {
            continue;
        }
        let entry = packages
            .entry(format!("{}/{}", parts[0], parts[1]))
            .or_insert_with(|| (std::collections::HashSet::new(), 0, 0));
        entry.0.insert(parts[2].to_string());
        entry.1 += meta.size;
        entry.2 = entry.2.max(meta.modified);
    }
    Some(to_sorted_vec(
        packages
            .into_iter()
            .map(|(k, (v, size, modified))| (k, (v.len(), size, modified)))
            .collect(),
    ))
}

/// Ansible: collection tarballs live at `ansible/download/{ns}-{name}-{ver}.tar.gz`, so the repo
/// is `{ns}/{name}`, which the UI browses as namespace, then collection (A053), and the count is
/// tarballs. The generic builder took the first segment and showed one repo, "download".
async fn build_ansible_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let (prefix, suffix) = crate::registry::ansible::INDEX_PATTERN;
    let prefix = format!("{prefix}download/");
    let keys = list_keys(storage, &prefix).await?;
    let mut collections: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (key, meta) in &keys {
        let Some(file) = key
            .strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .filter(|file| !file.contains('/'))
        else {
            continue;
        };
        let mut parts = file.splitn(3, '-');
        let (Some(ns), Some(name), Some(_)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if ns.is_empty() || name.is_empty() {
            continue;
        }
        let entry = collections.entry(format!("{ns}/{name}")).or_default();
        entry.0 += 1;
        entry.1 += meta.size;
        entry.2 = entry.2.max(meta.modified);
    }
    Some(to_sorted_vec(collections))
}

/// Generic index builder: groups files under `prefix` by first path segment.
/// Only counts files matching `suffix` (e.g. ".gem", ".nupkg", ".tar.gz").
async fn build_generic_index(
    storage: &Storage,
    prefix: &str,
    suffix: &str,
) -> Option<Vec<RepoInfo>> {
    build_index_by_segments(storage, prefix, suffix, 1).await
}

/// [`build_generic_index`] with a package named by the first `depth` path segments
/// after `prefix` (GitHub: `owner/repo`).
async fn build_index_by_segments(
    storage: &Storage,
    prefix: &str,
    suffix: &str,
    depth: usize,
) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, prefix).await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if !key.ends_with(suffix) {
            continue;
        }
        if let Some(rest) = key.strip_prefix(prefix) {
            let name = rest
                .splitn(depth + 1, '/')
                .take(depth)
                .collect::<Vec<_>>()
                .join("/");
            if name.is_empty() {
                continue;
            }
            let entry = packages.entry(name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    Some(to_sorted_vec(packages))
}

/// NuGet: the proxy cache (`nuget/flatcontainer/{id}/{ver}/…`) plus the hosted feed
/// (maestra fork), both keyed by lowercase ID. Hosted IDs come from the in-memory
/// state documents, not a walk of `nuget/hosted/`: two blobs per version, ~115k keys
/// (~100 s of sequential LIST pages on R2) for 57k versions.
async fn build_nuget_index(state: &AppState) -> Option<Vec<RepoInfo>> {
    let (prefix, suffix) = crate::registry::nuget::INDEX_PATTERN;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (id, versions, size, modified) in
        crate::registry::nuget::hosted::repo_summary(state).await?
    {
        packages.insert(id, (versions, size, modified));
    }
    for (key, meta) in &list_keys(&state.storage, prefix).await? {
        let Some(name) = key
            .strip_prefix(prefix)
            .filter(|_| key.ends_with(suffix))
            .and_then(|rest| rest.split('/').next())
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let entry = packages.entry(name.to_string()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        entry.2 = entry.2.max(meta.modified);
    }
    Some(to_sorted_vec(packages))
}

/// Gems index: keys like gems/gems/{name}-{version}.gem
/// Uses split_gem_filename to extract package name from flat file layout.
async fn build_gems_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "gems/gems/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if !key.ends_with(".gem") {
            continue;
        }
        if let Some(rest) = key.strip_prefix("gems/gems/") {
            let stem = rest.strip_suffix(".gem").unwrap_or(rest);
            let name = match crate::registry::gems::split_gem_filename(stem) {
                Some((n, _)) => n,
                None => stem.to_string(),
            };
            if name.is_empty() {
                continue;
            }
            let entry = packages.entry(name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    Some(to_sorted_vec(packages))
}

/// CPAN index: keys like cpan/authors/id/A/AU/AUTHOR/[subdir/]Dist-Name-1.0.tar.gz. A
/// package is one author's distribution, named by its author path as its UI page is
/// (`A/AU/AUTHOR/Dist-Name`); its versions are the archives `parse_dist_archive_filename`
/// reads. The `.meta`/`.readme` beside an archive and the author's `CHECKSUMS` are not
/// artifacts.
async fn build_cpan_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let prefix = crate::registry::cpan::INDEX_PATTERN.0;
    let keys = list_keys(storage, prefix).await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        let Some(package) = key.strip_prefix(prefix).and_then(cpan_package_of) else {
            continue;
        };
        let entry = packages.entry(package).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        if meta.modified > entry.2 {
            entry.2 = meta.modified;
        }
    }

    Some(to_sorted_vec(packages))
}

/// The CPAN package a key under `cpan/authors/id/` belongs to: its author path (subdirectories
/// included) and the distribution `parse_dist_archive_filename` reads from the FILE NAME alone —
/// the parser never sees a directory, whose name may look like `name_version` — or none for a
/// file that is no distribution archive (`.meta`, `.readme`, `CHECKSUMS`).
fn cpan_package_of(rel: &str) -> Option<String> {
    let (author_path, file) = rel.rsplit_once('/')?;
    let (distribution, _) = crate::registry::cpan::parse_dist_archive_filename(file)?;
    Some(format!("{author_path}/{distribution}"))
}

/// Composer index: one entry per `vendor/package` holding an archive, uploaded
/// (`composer/hosted/{name}/dists/{version}.zip`) or cached
/// (`composer/dists/{name}/{version}/{ref}.{type}`), counting its archives.
async fn build_composer_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "composer/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (key, meta) in &keys {
        let Some(name) = crate::registry::composer::package_of_archive(key) else {
            continue;
        };
        let entry = packages.entry(name).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        if meta.modified > entry.2 {
            entry.2 = meta.modified;
        }
    }
    Some(to_sorted_vec(packages))
}

/// Hugging Face index: cached files under `hf/models/{repo}/blobs/{digest}`, one entry per
/// repository id (one or two segments), counting its cached files.
async fn build_hf_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "hf/models/").await?;
    let mut repos: HashMap<String, (usize, u64, u64)> = HashMap::new();
    for (key, meta) in &keys {
        let Some(repo) = key.strip_prefix("hf/models/").and_then(hf_repo_of) else {
            continue;
        };
        let entry = repos.entry(repo.to_string()).or_insert((0, 0, 0));
        entry.0 += 1;
        entry.1 += meta.size;
        if meta.modified > entry.2 {
            entry.2 = meta.modified;
        }
    }
    Some(to_sorted_vec(repos))
}

/// The repository id of a key under `hf/models/`: `{repo}/blobs/{digest}`, a digest with no
/// `/`, or none for anything else under the prefix.
fn hf_repo_of(rel: &str) -> Option<&str> {
    let (repo, digest) = rel.rsplit_once("/blobs/")?;
    (!repo.is_empty() && !digest.is_empty() && !digest.contains('/')).then_some(repo)
}

/// Conan index: keys like conan/{name}/{ver}/{user}/{chan}/revisions/{rev}/files/{file}
async fn build_conan_index(storage: &Storage) -> Option<Vec<RepoInfo>> {
    let keys = list_keys(storage, "conan/").await?;
    let mut packages: HashMap<String, (usize, u64, u64)> = HashMap::new();

    for (key, meta) in &keys {
        if let Some(rest) = key.strip_prefix("conan/") {
            // First segment is the package name
            let name = rest.split('/').next().unwrap_or(rest).to_string();
            if name.is_empty() {
                continue;
            }
            let entry = packages.entry(name).or_insert((0, 0, 0));
            entry.0 += 1;
            entry.1 += meta.size;
            if meta.modified > entry.2 {
                entry.2 = meta.modified;
            }
        }
    }

    Some(to_sorted_vec(packages))
}

/// Convert HashMap to sorted Vec<RepoInfo>
fn to_sorted_vec(map: HashMap<String, (usize, u64, u64)>) -> Vec<RepoInfo> {
    let mut result: Vec<_> = map
        .into_iter()
        .map(|(name, (versions, size, modified))| RepoInfo {
            name,
            versions,
            size,
            updated: if modified > 0 {
                format_timestamp(modified)
            } else {
                "N/A".to_string()
            },
            is_file: false,
            modified,
        })
        .collect();

    result.sort_by(|a, b| a.name.cmp(&b.name));
    result
}

/// Pagination helper
pub fn paginate<T: Clone>(data: &[T], page: usize, limit: usize) -> (Vec<T>, usize) {
    let total = data.len();
    let start = page.saturating_sub(1) * limit;

    if start >= total {
        return (Vec::new(), total);
    }

    let end = (start + limit).min(total);
    (data[start..end].to_vec(), total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cpan_key_belongs_to_its_author_paths_distribution() {
        let of = |rel| cpan_package_of(rel);
        for (rel, package) in [
            ("A/AU/AUTHOR/Foo-Bar-1.0.tar.gz", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.tar.bz2", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.tar.xz", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.zip", "A/AU/AUTHOR/Foo-Bar"),
            ("A/AU/AUTHOR/Foo-Bar-1.0.tgz", "A/AU/AUTHOR/Foo-Bar"),
            (
                "A/AU/AUTHOR/finance-quote_0.18.tar.gz",
                "A/AU/AUTHOR/finance-quote",
            ),
            // A subdirectory is part of the author path, never parsed as a distribution.
            (
                "A/AU/AUTHOR/old_2019/Foo-Bar-1.0.tar.gz",
                "A/AU/AUTHOR/old_2019/Foo-Bar",
            ),
            (
                "A/AU/AUTHOR/old_2019/Baz-Qux-2.0.tar.gz",
                "A/AU/AUTHOR/old_2019/Baz-Qux",
            ),
        ] {
            assert_eq!(of(rel).as_deref(), Some(package), "{rel}");
        }
        for rel in [
            "A/AU/AUTHOR/Foo-Bar-1.0.meta",
            "A/AU/AUTHOR/Foo-Bar-1.0.readme",
            "A/AU/AUTHOR/CHECKSUMS",
            "Foo-Bar-1.0.tar.gz",
        ] {
            assert_eq!(of(rel), None, "{rel}");
        }
    }

    #[test]
    fn try_accept_reindex_first_call_accepted() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
    }

    #[test]
    fn try_accept_reindex_debounces_within_window() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
        // 3s later, still inside the 10s window -> rejected with remaining secs.
        assert_eq!(idx.try_accept_reindex(1003, 10), Err(7));
    }

    #[test]
    fn try_accept_reindex_allows_after_window() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
        assert!(idx.try_accept_reindex(1010, 10).is_ok());
    }

    #[test]
    fn rejected_reindex_does_not_advance_window() {
        let idx = RepoIndex::new();
        assert!(idx.try_accept_reindex(1000, 10).is_ok());
        // A rejected call must NOT record its timestamp, otherwise a tight loop
        // would keep sliding the window forward and never accept.
        assert!(idx.try_accept_reindex(1005, 10).is_err());
        assert!(idx.try_accept_reindex(1010, 10).is_ok());
    }

    #[test]
    fn invalidate_all_marks_every_index_dirty() {
        let idx = RepoIndex::new();
        // Clear dirty on every index (they start dirty), as a rebuild does.
        for ri in idx.indexes.values() {
            ri.dirty.store(false, Ordering::Release);
            assert!(!ri.is_dirty());
        }
        idx.invalidate_all();
        for ri in idx.indexes.values() {
            assert!(ri.is_dirty());
        }
    }

    #[test]
    fn test_paginate_first_page() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let (page, total) = paginate(&data, 1, 3);
        assert_eq!(page, vec![1, 2, 3]);
        assert_eq!(total, 10);
    }

    #[test]
    fn test_paginate_second_page() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let (page, total) = paginate(&data, 2, 3);
        assert_eq!(page, vec![4, 5, 6]);
        assert_eq!(total, 10);
    }

    #[test]
    fn test_paginate_last_page_partial() {
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let (page, total) = paginate(&data, 4, 3);
        assert_eq!(page, vec![10]);
        assert_eq!(total, 10);
    }

    #[test]
    fn test_paginate_beyond_range() {
        let data = vec![1, 2, 3];
        let (page, total) = paginate(&data, 5, 3);
        assert!(page.is_empty());
        assert_eq!(total, 3);
    }

    #[test]
    fn test_paginate_empty_data() {
        let data: Vec<i32> = vec![];
        let (page, total) = paginate(&data, 1, 10);
        assert!(page.is_empty());
        assert_eq!(total, 0);
    }

    #[test]
    fn test_paginate_page_zero() {
        // page 0 with saturating_sub becomes 0, so start = 0
        let data = vec![1, 2, 3];
        let (page, _) = paginate(&data, 0, 2);
        assert_eq!(page, vec![1, 2]);
    }

    #[test]
    fn test_paginate_large_limit() {
        let data = vec![1, 2, 3];
        let (page, total) = paginate(&data, 1, 100);
        assert_eq!(page, vec![1, 2, 3]);
        assert_eq!(total, 3);
    }

    #[test]
    fn test_registry_index_new() {
        let idx = RegistryIndex::new();
        assert_eq!(idx.count(), 0);
        assert!(idx.is_dirty());
    }

    #[test]
    fn test_registry_index_invalidate() {
        let idx = RegistryIndex::new();
        // Initially dirty
        assert!(idx.is_dirty());

        // A rebuild clears dirty when it starts; storing its result marks it ready.
        idx.dirty.store(false, Ordering::Release);
        assert!(!idx.ready.load(Ordering::Acquire));
        idx.set(vec![RepoInfo {
            name: "test".to_string(),
            versions: 1,
            size: 100,
            updated: "2026-01-01".to_string(),
            ..Default::default()
        }]);
        assert!(!idx.is_dirty());
        assert!(idx.ready.load(Ordering::Acquire));
        assert_eq!(idx.count(), 1);

        // Invalidate makes it dirty again
        idx.invalidate();
        assert!(idx.is_dirty());
    }

    /// An invalidation between the start of a rebuild and the index it stores is not lost: the
    /// stored listing may predate the write, so the index stays marked for the next read.
    #[test]
    fn an_invalidation_during_a_rebuild_leaves_the_index_dirty() {
        // Fork mechanism: a rebuild clears the dirty flag when it starts, not when it stores.
        let idx = RegistryIndex::new();
        assert!(idx.dirty.swap(false, Ordering::AcqRel));
        idx.invalidate();
        idx.set(Vec::new());
        assert!(idx.is_dirty());
        // The next rebuild, started after the write, covers it.
        assert!(idx.dirty.swap(false, Ordering::AcqRel));
        idx.set(Vec::new());
        assert!(!idx.is_dirty());
    }

    #[test]
    fn test_registry_index_get_cached() {
        let idx = RegistryIndex::new();
        idx.set(vec![
            RepoInfo {
                name: "a".to_string(),
                versions: 2,
                size: 200,
                updated: "today".to_string(),
                ..Default::default()
            },
            RepoInfo {
                name: "b".to_string(),
                versions: 1,
                size: 100,
                updated: "yesterday".to_string(),
                ..Default::default()
            },
        ]);

        let cached = idx.get_cached();
        assert_eq!(cached.len(), 2);
        assert_eq!(cached[0].name, "a");
    }

    #[test]
    fn test_registry_index_default() {
        let idx = RegistryIndex::default();
        assert_eq!(idx.count(), 0);
    }

    #[test]
    fn test_repo_index_new() {
        let idx = RepoIndex::new();
        let counts = idx.counts();
        for rt in RegistryType::all() {
            assert_eq!(
                counts.get(rt).copied().unwrap_or(0),
                0,
                "non-zero for {}",
                rt
            );
        }
    }

    /// The Hugging Face index counts the files cached per repository id, one or two segments,
    /// and nothing else under `hf/` or outside it; an empty cache builds empty.
    #[tokio::test]
    async fn hf_index_counts_cached_files_per_repository() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        assert!(build_hf_index(&storage).await.unwrap().is_empty());
        for (key, body) in [
            ("hf/models/org/model/blobs/aaaa", &b"12345"[..]),
            ("hf/models/org/model/blobs/bbbb", b"123"),
            ("hf/models/gpt2/blobs/cccc", b"1"),
            ("hf/models/org/model/other", b"x"),
            ("hf/models/org/model/blobs/dd/ee", b"x"),
            ("cpan/authors/id/F/FO/FOO/Foo-Bar-1.0.tar.gz", b"tgz"),
            ("raw/some/file.bin", b"raw"),
        ] {
            storage.put(key, body).await.unwrap();
        }
        let mut got: Vec<(String, usize, u64)> = build_hf_index(&storage)
            .await
            .unwrap()
            .iter()
            .map(|r| (r.name.clone(), r.versions, r.size))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![("gpt2".to_string(), 1, 1), ("org/model".to_string(), 2, 8)]
        );
    }

    /// GitHub release assets are indexed per `owner/repo`, not per owner.
    #[tokio::test]
    async fn github_index_groups_by_owner_and_repo() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for (key, body) in [
            ("github/releases/o/a/v1/x.tar.gz", &b"12"[..]),
            ("github/releases/o/a/v2/x.tar.gz", b"3"),
            ("github/releases/o/b/v1/y.zip", b"4"),
        ] {
            storage.put(key, body).await.unwrap();
        }
        let (p, s) = crate::registry::github::INDEX_PATTERN;
        let mut got: Vec<(String, usize, u64)> = build_index_by_segments(&storage, p, s, 2)
            .await
            .unwrap()
            .iter()
            .map(|r| (r.name.clone(), r.versions, r.size))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![("o/a".to_string(), 2, 3), ("o/b".to_string(), 1, 1)]
        );
    }

    /// Terraform repos are `{ns}/{type}`, counted by distinct version across os/arch zips.
    #[tokio::test]
    async fn terraform_index_groups_by_namespace_and_type() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().to_str().unwrap());
        for (key, body) in [
            ("terraform/download/hashicorp/aws/5.0.0/terraform-provider-aws_5.0.0_linux_amd64.zip", &b"12345"[..]),
            ("terraform/download/hashicorp/aws/5.0.0/terraform-provider-aws_5.0.0_darwin_arm64.zip", b"123"),
            ("terraform/download/hashicorp/aws/5.1.0/terraform-provider-aws_5.1.0_linux_amd64.zip", b"1"),
            ("terraform/download/cloudflare/cloudflare/4.0.0/x.zip", b"xx"),
            ("terraform/providers/hashicorp/aws/versions.json", b"{}"),
            ("terraform/download/broken.zip", b"x"),
            ("terraform/download/hashicorp/aws/5.2.0/nested/x.zip", b"x"),
        ] {
            storage.put(key, body).await.unwrap();
        }
        let mut got: Vec<(String, usize, u64)> = build_terraform_index(&storage)
            .await
            .unwrap()
            .iter()
            .map(|r| (r.name.clone(), r.versions, r.size))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("cloudflare/cloudflare".to_string(), 1, 2),
                ("hashicorp/aws".to_string(), 2, 9)
            ]
        );
    }

    #[test]
    fn test_repo_index_invalidate() {
        let idx = RepoIndex::new();
        // Should not panic for any registry (all 13 + unknown)
        for rt in RegistryType::all() {
            idx.invalidate(rt.as_str());
        }
        idx.invalidate("unknown"); // should be a no-op
    }

    #[test]
    fn test_repo_index_default() {
        let idx = RepoIndex::default();
        let counts = idx.counts();
        for rt in RegistryType::all() {
            assert_eq!(
                counts.get(rt).copied().unwrap_or(0),
                0,
                "non-zero for {}",
                rt
            );
        }
    }

    #[test]
    fn test_to_sorted_vec() {
        let mut map = std::collections::HashMap::new();
        map.insert("zebra".to_string(), (3usize, 100u64, 0u64));
        map.insert("alpha".to_string(), (1, 50, 1700000000));

        let result = to_sorted_vec(map);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].name, "alpha");
        assert_eq!(result[0].versions, 1);
        assert_eq!(result[0].size, 50);
        assert_ne!(result[0].updated, "N/A");
        assert_eq!(result[1].name, "zebra");
        assert_eq!(result[1].versions, 3);
        assert_eq!(result[1].updated, "N/A"); // modified = 0
    }

    // ── #588: dashboard stats must reflect real on-disk data ──────────────
    // count = primary artifacts only (no checksum sidecars / metadata / digest
    // manifests); size = actual on-disk bytes (du), never a manifest "virtual"
    // size. Seed a Storage and exercise the real build_*_index path (PM-4).

    fn temp_storage() -> (tempfile::TempDir, crate::Storage) {
        let dir = tempfile::TempDir::new().unwrap();
        let s = crate::Storage::new_local(dir.path().to_str().unwrap());
        (dir, s)
    }

    #[tokio::test]
    async fn pypi_index_excludes_checksum_sidecars_from_count() {
        let (_d, s) = temp_storage();
        s.put("pypi/six/six-1.16.0-py3-none-any.whl", &[0u8; 100])
            .await
            .unwrap();
        s.put("pypi/six/six-1.16.0-py3-none-any.whl.sha256", b"deadbeef")
            .await
            .unwrap();

        let repos = build_pypi_index(&s).await.expect("index built");
        assert_eq!(repos.len(), 1);
        // ONE artifact, not two — the .sha256 sidecar is not an artifact (#588).
        assert_eq!(repos[0].versions, 1, "checksum sidecar must not be counted");
        // ...but its bytes still count toward size, so size == on-disk du.
        assert_eq!(repos[0].size, 100 + 8);
    }

    #[tokio::test]
    async fn pypi_index_counts_no_release_dates_record() {
        let (_d, s) = temp_storage();
        s.put("pypi/six/six-1.16.0-py3-none-any.whl", &[0u8; 100])
            .await
            .unwrap();
        s.put("pypi/six/dates.json", br#"{"a":null}"#)
            .await
            .unwrap();
        // A package NORA holds only the release dates of (a refused download).
        s.put("pypi/other/dates.json", b"{}").await.unwrap();
        // Only a distribution file is an artifact: a file named like the record but
        // deeper is not one either.
        s.put("pypi/deep/sub/dates.json", &[0u8; 5]).await.unwrap();

        let repos = build_pypi_index(&s).await.expect("index built");
        let names: Vec<&str> = repos.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["six"], "{names:?}");
        let six = repos.iter().find(|r| r.name == "six").unwrap();
        assert_eq!(six.versions, 1, "dates.json is not an artifact");
        assert_eq!(six.size, 100 + 10, "its bytes still count toward size");
    }

    #[tokio::test]
    async fn maven_index_counts_only_primary_artifacts() {
        let (_d, s) = temp_storage();
        let base = "maven/com/example/app/1.0";
        s.put(&format!("{base}/app-1.0.jar"), &[0u8; 200])
            .await
            .unwrap();
        s.put(&format!("{base}/app-1.0.pom"), &[0u8; 50])
            .await
            .unwrap();
        for ext in ["jar.sha1", "jar.md5", "jar.sha256", "jar.sha512"] {
            s.put(&format!("{base}/app-1.0.{ext}"), b"x").await.unwrap();
        }
        s.put(&format!("{base}/maven-metadata.xml"), &[0u8; 30])
            .await
            .unwrap();

        let repos = build_maven_index(&s).await.expect("index built");
        let total: usize = repos.iter().map(|r| r.versions).sum();
        // jar + pom = 2 primary; the 4 checksums + metadata.xml are NOT counted
        // (old code reported 7) (#588).
        assert_eq!(total, 2, "only primary artifacts counted, got {total}");
        // size still sums every file on disk (du).
        let size: u64 = repos.iter().map(|r| r.size).sum();
        assert_eq!(size, 200 + 50 + 4 + 30);
    }

    #[tokio::test]
    async fn maven_stats_count_excludes_metadata_only_dir() {
        // Real layout (what a `mvn deploy` / proxy produces): the
        // artifact-level `maven-metadata.xml` lands in the PARENT dir of the
        // version dirs, so the on-disk tree has two directories for one jar:
        //   maven/com/example/a/            <- metadata only (zero artifacts)
        //   maven/com/example/a/1.0/        <- the jar (one artifact)
        // The metadata-only dir is not a repository. `/api/ui/stats` and
        // `nora_artifacts_total` (both read RegistryIndex::count via counts())
        // must report maven:1 for the single pushed jar, NOT 2.
        let ctx = crate::test_helpers::create_test_context();
        let s = &ctx.state.storage;
        s.put("maven/com/example/a/1.0/a-1.0.jar", &[0u8; 200])
            .await
            .unwrap();
        s.put("maven/com/example/a/maven-metadata.xml", &[0u8; 30])
            .await
            .unwrap();

        // Exercise the exact prod path /api/ui/stats walks: RepoIndex::get(...)
        // builds + caches the index, then counts() reads it.
        let idx = &ctx.state.repo_index;
        let repos = idx.get("maven", &ctx.state).await;
        // Two on-disk dir buckets, but only one carries an artifact.
        assert_eq!(repos.len(), 2, "both dirs are indexed buckets");
        assert_eq!(
            idx.counts().get(&RegistryType::Maven).copied().unwrap_or(0),
            1,
            "count must exclude the versions:0 metadata-only dir"
        );
        // Size still sums every on-disk file (du), metadata bytes included.
        let size: u64 = repos.iter().map(|r| r.size).sum();
        assert_eq!(size, 200 + 30, "metadata bytes still count toward size==du");
    }

    #[tokio::test]
    async fn docker_index_real_size_not_virtual_and_single_count() {
        let (_d, s) = temp_storage();
        // Manifest DECLARES huge layer sizes (virtual) but the actual blob
        // files on disk are tiny — the index must report the on-disk size.
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "config": { "size": 1_000_000, "digest": "sha256:cfg" },
            "layers": [ { "size": 9_000_000, "digest": "sha256:lyr" } ]
        })
        .to_string();
        // Same image pushed by tag AND its content-addressed digest manifest.
        s.put(
            "docker/library/app/manifests/latest.json",
            manifest.as_bytes(),
        )
        .await
        .unwrap();
        s.put(
            "docker/library/app/manifests/sha256:abc123.json",
            manifest.as_bytes(),
        )
        .await
        .unwrap();
        // Real blobs on disk (tiny).
        s.put("docker/library/app/blobs/sha256:cfg", &[0u8; 120])
            .await
            .unwrap();
        s.put("docker/library/app/blobs/sha256:lyr", &[0u8; 340])
            .await
            .unwrap();

        let repos = build_docker_index(&s).await.expect("index built");
        assert_eq!(repos.len(), 1);
        // Count = 1 tag, NOT 2 (the digest manifest is not a separate image).
        assert_eq!(repos[0].versions, 1, "tag + digest manifest double-counted");
        // Size = actual on-disk bytes (2 manifests + 2 blobs), NOT the
        // declared 10_000_000 virtual size.
        let on_disk = (manifest.len() as u64) * 2 + 120 + 340;
        assert_eq!(
            repos[0].size, on_disk,
            "size must be on-disk du, not virtual"
        );
        assert!(repos[0].size < 10_000_000, "must not report virtual size");
    }

    /// #738 A/B: an index rebuild must read size/mtime from the listing
    /// (`list_with_meta`) and NEVER issue a per-key `stat()` — which on S3 is a
    /// HEAD per key (N+1). A backend that counts `stat()` calls and serves the
    /// metadata via `list_with_meta` proves the rebuild now does ZERO stats
    /// while still computing the correct on-disk size (the old path did one HEAD per key).
    #[tokio::test]
    async fn docker_index_uses_list_with_meta_not_per_key_stat() {
        use crate::storage::{FileMeta, StorageBackend};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingBackend {
            entries: Vec<(String, FileMeta)>,
            stat_calls: Arc<AtomicUsize>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for CountingBackend {
            async fn stat(&self, _key: &str) -> Option<FileMeta> {
                self.stat_calls.fetch_add(1, Ordering::SeqCst);
                None
            }
            async fn list(&self, prefix: &str) -> crate::storage::Result<Vec<String>> {
                Ok(self
                    .entries
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .map(|(k, _)| k.clone())
                    .collect())
            }
            async fn list_with_meta(
                &self,
                prefix: &str,
            ) -> crate::storage::Result<Vec<(String, FileMeta)>> {
                Ok(self
                    .entries
                    .iter()
                    .filter(|(k, _)| k.starts_with(prefix))
                    .cloned()
                    .collect())
            }
            async fn put(&self, _k: &str, _d: &[u8], _sha256: &str) -> crate::storage::Result<()> {
                Ok(())
            }
            async fn get(
                &self,
                _k: &str,
            ) -> crate::storage::Result<(axum::body::Bytes, Option<String>)> {
                Err(crate::storage::StorageError::NotFound)
            }
            async fn pin(&self, _k: &str) -> Option<String> {
                None
            }
            async fn delete(&self, _k: &str) -> crate::storage::Result<()> {
                Ok(())
            }
            async fn health_check(&self) -> bool {
                true
            }
            async fn total_size(&self) -> u64 {
                0
            }
            fn backend_name(&self) -> &'static str {
                "counting-test"
            }
            async fn put_from_path(
                &self,
                _k: &str,
                _s: &std::path::Path,
                _sha256: Option<&str>,
            ) -> crate::storage::Result<()> {
                Ok(())
            }
            async fn get_reader(
                &self,
                _k: &str,
            ) -> crate::storage::Result<(
                u64,
                Option<String>,
                std::pin::Pin<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
            )> {
                Err(crate::storage::StorageError::NotFound)
            }
            async fn copy(
                &self,
                _src: &str,
                _dst: &str,
                _sha256: Option<&str>,
            ) -> crate::storage::Result<()> {
                Err(crate::storage::StorageError::NotFound)
            }
        }

        let stat_calls = Arc::new(AtomicUsize::new(0));
        let entries = vec![
            (
                "docker/library/app/manifests/latest.json".to_string(),
                FileMeta {
                    size: 100,
                    modified: 5,
                },
            ),
            (
                "docker/library/app/blobs/sha256:lyr".to_string(),
                FileMeta {
                    size: 340,
                    modified: 9,
                },
            ),
        ];
        let storage = Storage::from_backend(Arc::new(CountingBackend {
            entries,
            stat_calls: Arc::clone(&stat_calls),
        }));

        let repos = build_docker_index(&storage).await.expect("index built");

        // After the fix: the rebuild made ZERO per-key stat() calls.
        assert_eq!(
            stat_calls.load(Ordering::SeqCst),
            0,
            "#738: index rebuild must not stat() per key — size/mtime come from list_with_meta"
        );
        // Correctness preserved: size = sum of listed sizes (100 + 340), 1 tag.
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].versions, 1);
        assert_eq!(repos[0].size, 440);
    }

    /// GET `uri`, failing the test if it takes a second: what the UI must answer in
    /// while a rebuild is stuck on a slow storage listing.
    async fn get_within_1s(app: &axum::Router, uri: &str) -> (axum::http::StatusCode, String) {
        let resp = tokio::time::timeout(
            Duration::from_secs(1),
            crate::test_helpers::send(app, axum::http::Method::GET, uri, ""),
        )
        .await
        .unwrap_or_else(|_| panic!("{uri} waited on the index rebuild"));
        let status = resp.status();
        let body = crate::test_helpers::body_bytes(resp).await;
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// The first `/ui/` after a start ran every registry's full rebuild inside the
    /// request (97 s for NuGet on R2, past the proxy's 36 s). Now the startup build
    /// runs in the background and every reader answers at once: "indexing" before the
    /// first build, the data after it.
    #[tokio::test]
    async fn requests_never_wait_on_a_stalled_index_build() {
        use crate::test_helpers::{create_test_context_with_storage, op_counting_storage};
        let (storage, ops) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        ctx.state
            .storage
            .put("npm/left-pad/tarballs/left-pad-1.0.0.tgz", b"tgz")
            .await
            .unwrap();
        ops.stall_lists(Some("npm/"));
        let state = ctx.state.clone();
        let startup = tokio::spawn(async move { state.repo_index.refresh(&state).await });

        let (status, html) = get_within_1s(&ctx.app, "/ui/").await;
        assert_eq!(status, 200);
        assert!(html.contains("indexing-banner"), "{html}");
        let (_, html) = get_within_1s(&ctx.app, "/ui/npm").await;
        assert!(html.contains("Indexing storage"), "{html}");
        assert!(!html.contains("left-pad"), "{html}");
        let (status, json) = get_within_1s(&ctx.app, "/api/ui/dashboard").await;
        assert_eq!(status, 200);
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json["indexing"], serde_json::json!(["npm"]));
        for uri in [
            "/api/ui/stats",
            "/api/ui/npm/list",
            "/api/ui/npm/search?q=left",
        ] {
            assert_eq!(get_within_1s(&ctx.app, uri).await.0, 200, "{uri}");
        }
        assert!(!startup.is_finished(), "the build is still stalled");

        // The build completes in the background and the UI serves its result.
        ops.stall_lists(None);
        startup.await.unwrap();
        assert!(ctx.state.repo_index.is_ready("npm"));
        let (_, html) = get_within_1s(&ctx.app, "/ui/npm").await;
        assert!(html.contains("left-pad"), "{html}");
        let (_, json) = get_within_1s(&ctx.app, "/api/ui/dashboard").await;
        assert!(json.contains(r#""indexing":[]"#), "{json}");
    }

    /// A write that lands while a rebuild lists storage must not be lost: the rebuild
    /// clears `dirty` when it starts, so the invalidation survives it.
    #[tokio::test]
    async fn write_during_rebuild_marks_the_index_stale_again() {
        use crate::test_helpers::{create_test_context_with_storage, op_counting_storage};
        let (storage, ops) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        let idx = &ctx.state.repo_index;
        ops.stall_lists(Some("npm/"));
        let state = ctx.state.clone();
        let rebuild =
            tokio::spawn(async move { state.repo_index.rebuild(RegistryType::Npm, &state).await });
        while ops.calls("list_with_meta", "npm/") == 0 {
            tokio::task::yield_now().await;
        }
        ctx.state
            .storage
            .put("npm/late/tarballs/late-1.0.0.tgz", b"tgz")
            .await
            .unwrap();
        idx.invalidate("npm");
        ops.stall_lists(None);
        rebuild.await.unwrap();
        assert!(idx.indexes[&RegistryType::Npm].is_dirty());
        let repos = idx.get("npm", &ctx.state).await;
        assert_eq!(repos.len(), 1, "the next read rebuilds and sees the write");
        assert_eq!(repos[0].name, "late");
    }

    /// R4-P09: every cached artifact marks the index dirty, and the 60 s gauge tick (or
    /// any read) then relisted the whole registry prefix, back to back on a large one.
    /// After an expensive build the next on-demand one waits 20x its duration; the
    /// periodic refresh is not held back.
    #[tokio::test(start_paused = true)]
    async fn expensive_build_is_not_repeated_on_every_invalidation() {
        use crate::test_helpers::{create_test_context_with_storage, op_counting_storage};
        let (storage, ops) = op_counting_storage();
        let ctx = create_test_context_with_storage(storage);
        let idx = &ctx.state.repo_index;
        let lists = || ops.calls("list_with_meta", "npm/");

        // A build whose listing takes 10 s.
        ops.stall_lists(Some("npm/"));
        let state = ctx.state.clone();
        let rebuild =
            tokio::spawn(async move { state.repo_index.rebuild(RegistryType::Npm, &state).await });
        while lists() == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(10)).await;
        ops.stall_lists(None);
        rebuild.await.unwrap();
        assert_eq!(lists(), 1);

        // Writes keep landing: neither the gauge tick nor a read relists for 200 s.
        for _ in 0..3 {
            idx.invalidate("npm");
            idx.settle([RegistryType::Npm], &ctx.state).await;
            idx.get("npm", &ctx.state).await;
            tokio::time::advance(Duration::from_secs(60)).await;
        }
        assert_eq!(lists(), 1, "no rebuild inside the cooldown");
        assert!(idx.indexes[&RegistryType::Npm].is_dirty(), "still owed");

        // The periodic refresh ignores the cooldown (it is cheap now: no new cooldown).
        idx.refresh(&ctx.state).await;
        assert_eq!(lists(), 2);

        // A cheap build is repeated on every invalidation, as before.
        idx.invalidate("npm");
        idx.get("npm", &ctx.state).await;
        assert_eq!(
            lists(),
            3,
            "a cheap index answers fresh right after a write"
        );
    }

    /// The cooldown of an expensive build ends: the owed rebuild then runs on demand.
    #[tokio::test(start_paused = true)]
    async fn owed_rebuild_runs_once_the_cooldown_ends() {
        let index = RegistryIndex::new();
        index.built_in(Duration::from_secs(10));
        assert!(!index.wants_rebuild(), "dirty, but cooling down");
        tokio::time::advance(Duration::from_secs(199)).await;
        assert!(!index.wants_rebuild());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(index.wants_rebuild(), "10 s x 20 have passed");
        // Capped at the periodic refresh interval.
        index.built_in(Duration::from_secs(120));
        tokio::time::advance(REFRESH_INTERVAL).await;
        assert!(index.wants_rebuild());
    }

    /// a .stats.json sidecar is not a tag in the docker repo index.
    #[tokio::test]
    async fn docker_index_skips_the_stats_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::new_local(dir.path().to_str().unwrap());
        s.put("docker/img/manifests/v1.json", b"{}").await.unwrap();
        s.put("docker/img/manifests/v1.stats.json", b"{}")
            .await
            .unwrap();
        let repos = build_docker_index(&s).await.expect("index built");
        assert_eq!(repos[0].versions, 1);
        assert_eq!(repos[0].size, 4, "the sidecar's bytes are stored bytes");
    }

    /// A push under a registry host or prefix is listed under the name it was pushed as, apart
    /// from the upstream's copy of the name without the host.
    #[tokio::test]
    async fn docker_index_lists_a_push_under_a_host_by_its_full_name() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::new_local(dir.path().to_str().unwrap());
        s.put("docker/_/quay.io/org/img/manifests/v1.json", b"{}")
            .await
            .unwrap();
        s.put("docker/_/hub/acme/tool/manifests/v1.json", b"{}")
            .await
            .unwrap();
        s.put("docker/quay.io/org/img/manifests/up.json", b"{}")
            .await
            .unwrap();
        let repos = build_docker_index(&s).await.expect("index built");
        let mut names: Vec<&str> = repos.iter().map(|r| r.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["hub/acme/tool", "org/img", "quay.io/org/img"]);
    }

    /// only tags count as versions: a sha512 digest copy of a manifest is not one.
    #[tokio::test]
    async fn docker_index_counts_only_tags() {
        let dir = tempfile::tempdir().unwrap();
        let s = Storage::new_local(dir.path().to_str().unwrap());
        s.put("docker/img/manifests/v1.json", b"{}").await.unwrap();
        let digest = format!("sha512:{}", "a".repeat(128));
        s.put(&format!("docker/img/manifests/{digest}.json"), b"{}")
            .await
            .unwrap();
        let repos = build_docker_index(&s).await.expect("index built");
        assert_eq!(repos[0].versions, 1);
    }
}
