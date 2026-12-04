// Copyright (c) 2026 The NORA Authors
// SPDX-License-Identifier: MIT

//! Backup and restore functionality for Nora
//!
//! Exports all artifacts to a tar.gz file and restores from backups.
//!
//! API token records (Argon2 hashes, `.nora-tokens/`) and the digest quarantine
//! ledger (`.nora-quarantine/`) are internal storage keys and ride along with the
//! artifacts. An archive from before they moved to storage carries them under
//! [`LOCAL_PREFIX`] (`tokens/<16hex>.json`, `quarantine.jsonl`), which a restore
//! writes into storage. The repository signing key is deliberately left out
//! (`test_backup_omits_signing_key`): keep it in a secret store. So is the Docker token
//! signing key beside the API tokens: a restore makes a new one on first use
//! (`test_backup_omits_the_docker_token_key`).

use crate::datetime::UtcTime;
use crate::digest_quarantine::{self, LEDGER_FILE};
use crate::storage::Storage;
use crate::tokens;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use tar::{Archive, Builder, Header};

/// Backup metadata stored in metadata.json
#[derive(Debug, Serialize, Deserialize)]
pub struct BackupMetadata {
    pub version: String,
    pub created_at: UtcTime,
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub storage_backend: String,
    /// Objects the backup could not read and does not hold. Absent in older archives.
    #[serde(default)]
    pub failed_count: usize,
    /// Each artifact's tar mtime is when the store wrote it, not the backup time: a restore
    /// carries it for the quarantine ([`digest_quarantine::CarriedWrites`]). Absent in older
    /// archives, whose mtimes say nothing.
    #[serde(default)]
    pub write_times: bool,
}

/// Archive prefix of node-local state in archives from before it moved to storage.
/// `.nora-` keys are internal, so no artifact key can collide with it.
const LOCAL_PREFIX: &str = ".nora-local/";
const LOCAL_TOKENS: &str = "tokens/";
/// Present while a restore writes token records into a store that had none, so a rerun
/// after a failure writes the rest instead of treating the store as the authority. Any
/// finished restore drops it. Holds a [`RestoreProgress`].
const RESTORE_MARKER: &str = ".nora-tokens/restore_in_progress";

/// What [`RESTORE_MARKER`] holds: the archive being restored and how many of its token
/// records, in archive order, are done. A rerun resumes only an archive with the same token
/// records and revocation marks in the same order, and leaves out a record among those done that the store no
/// longer has: it was revoked since, perhaps by a release that writes no revocation mark
/// (review R46); it gets a mark. A marker without it (an older release's, or of another
/// archive) is not resumed: the store's records decide. The count follows each record's
/// write, so a run stopped between the two writes the record again on the rerun: a revoke
/// without a mark that lands in that one write's window is not seen.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct RestoreProgress {
    /// SHA-256 of the archive's token record and mark keys, in its order ([`ArchiveTokens`]).
    archive: String,
    done: usize,
}

/// The token state of an archive, read before anything is restored.
#[derive(Default)]
struct ArchiveTokens {
    /// Hashes the record and mark keys in archive order: the identity of [`RestoreProgress`].
    state: sha2::Sha256,
    records: std::collections::HashSet<String>,
    /// The revocation marks the archive holds.
    marks: Vec<String>,
}

impl ArchiveTokens {
    /// One entry of the archive.
    fn entry(&mut self, path: &str) {
        use sha2::Digest;
        let legacy = path
            .strip_prefix(LOCAL_PREFIX)
            .and_then(|name| name.strip_prefix(LOCAL_TOKENS));
        let record = match legacy {
            Some(name) => Some(format!("{}{name}", tokens::STORAGE_PREFIX)),
            None => Some(path.to_string()).filter(|p| tokens::is_record_key(p)),
        };
        if let Some(record) = record {
            self.state.update(format!("r {record}\n"));
            self.records.insert(record);
        } else if tokens::is_revocation_mark(path) {
            self.state.update(format!("m {path}\n"));
            self.marks.push(path.to_string());
        }
    }

    fn identity(&self) -> String {
        use sha2::Digest;
        hex::encode(self.state.clone().finalize())
    }

    /// The marks a restore that writes token records puts before any of them: every one,
    /// except that `include_tokens` leaves out the mark of a record it brings back on purpose.
    fn marks_first(&self, include_tokens: bool) -> impl Iterator<Item = &str> {
        self.marks
            .iter()
            .filter(move |mark| {
                !include_tokens
                    || !tokens::marked_record(mark).is_some_and(|r| self.records.contains(&r))
            })
            .map(String::as_str)
    }
}

/// Statistics returned after backup
#[derive(Debug)]
pub struct BackupStats {
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub output_size: u64,
}

/// Statistics returned after restore
#[derive(Debug)]
pub struct RestoreStats {
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub local_files: usize,
    /// Token records the archive has and the store lacks, left out because the store
    /// holds live token state or the restore found the token revoked: a revoked token is one
    /// of them. A revoke after the restore wrote a record takes it, uncounted.
    pub tokens_skipped: usize,
}

/// Create a backup of all artifacts to a tar.gz file
pub async fn create_backup(storage: &Storage, output: &Path) -> Result<BackupStats, String> {
    println!("Creating backup to: {}", output.display());
    println!("Storage backend: {}", storage.backend_name());

    // List all keys
    println!("Scanning storage...");
    let listed = storage
        .list_with_meta("")
        .await
        .map_err(|e| format!("storage list failed: {}", e))?;
    // When the store wrote each artifact: the quarantine dates a copy it no longer has a
    // record of by it, and a restore writes every object anew.
    let written: std::collections::HashMap<String, u64> = listed
        .iter()
        .map(|(key, meta)| (key.clone(), meta.modified))
        .collect();
    let mut keys: Vec<String> = listed.into_iter().map(|(key, _)| key).collect();
    // npm cache provenance (#1055) and first-seen times sit under internal prefixes that
    // list() hides. Without them a restored owned scope is not trusted — refetched from
    // its owner, and served by no one while that owner is down — and every npm release
    // age starts over. API tokens (Maestra) are internal keys too.
    for prefix in crate::registry::npm::INTERNAL_PREFIXES
        .iter()
        .chain(&[tokens::STORAGE_PREFIX])
    {
        keys.extend(
            storage
                .list_internal(prefix)
                .await
                .map_err(|e| format!("storage list failed: {}", e))?,
        );
    }
    // With local storage the legacy ledger file sits at the storage root; its entries
    // are in storage since the first start that imported it.
    keys.retain(|k| k != LEDGER_FILE);
    // Fork: the Docker token signing key is a secret, not state: a restore makes a new one.
    let docker_key = crate::auth::docker_token::storage_key();
    keys.retain(|k| *k != docker_key);

    if keys.is_empty() {
        println!("No artifacts found in storage. Creating empty backup.");
    } else {
        println!("Found {} artifacts", keys.len());
    }

    // Write to a sibling temp file, then fsync + atomically rename, so a crash
    // mid-write leaves the previous backup (or nothing) intact — never a truncated
    // archive at the real path. `output_size > 0` is the only success signal and is
    // true for a truncated file too, so a partial archive at `output` reads as valid.
    let tmp_output = {
        let mut p = output.as_os_str().to_owned();
        p.push(".tmp");
        PathBuf::from(p)
    };
    // 0600: the archive carries token hashes.
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_output)
        .map_err(|e| format!("Failed to create output file: {}", e))?;
    let encoder = GzEncoder::new(file, Compression::default());
    let mut archive = Builder::new(encoder);

    // Progress bar
    let pb = ProgressBar::new(keys.len() as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
            )
            .expect("Invalid progress template")
            .progress_chars("#>-"),
    );

    let mut total_bytes: u64 = 0;
    let mut artifact_count = 0;
    let mut failed_count = 0;

    for key in &keys {
        // Get file data
        let data = match storage.get(key).await {
            Ok(data) => data,
            // Deleted since the listing (a running server: GC, eviction).
            Err(crate::storage::StorageError::NotFound) => {
                pb.println(format!("Gone since the listing: {key}"));
                continue;
            }
            Err(e) => {
                pb.println(format!("Warning: Failed to read {}: {}", key, e));
                failed_count += 1;
                continue;
            }
        };

        // Create tar header
        let mut header = Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(written.get(key).copied().unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        }));
        header.set_cksum();

        // Add to archive
        archive
            .append_data(&mut header, key, &*data)
            .map_err(|e| format!("Failed to add {} to archive: {}", key, e))?;

        total_bytes += data.len() as u64;
        artifact_count += 1;
        pb.inc(1);
    }

    // Add metadata.json
    let metadata = BackupMetadata {
        version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: UtcTime::now(),
        artifact_count,
        total_bytes,
        storage_backend: storage.backend_name().to_string(),
        failed_count,
        write_times: true,
    };

    let metadata_json = serde_json::to_vec_pretty(&metadata)
        .map_err(|e| format!("Failed to serialize metadata: {}", e))?;

    let mut header = Header::new_gnu();
    header.set_size(metadata_json.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    header.set_cksum();

    archive
        .append_data(&mut header, "metadata.json", metadata_json.as_slice())
        .map_err(|e| format!("Failed to add metadata.json: {}", e))?;

    // Finish archive
    let encoder = archive
        .into_inner()
        .map_err(|e| format!("Failed to finish archive: {}", e))?;
    let file = encoder
        .finish()
        .map_err(|e| format!("Failed to finish compression: {}", e))?;
    // Durability + atomic publish: fsync the archive bytes, rename into place, then
    // fsync the parent directory so the rename itself survives power-loss.
    file.sync_all()
        .map_err(|e| format!("Failed to fsync backup archive: {}", e))?;
    drop(file);
    // An archive that misses objects never replaces a backup and never reads as one: it is
    // kept beside the output for whoever needs what it does hold, and the run fails.
    if failed_count > 0 {
        let mut partial = output.as_os_str().to_owned();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        std::fs::rename(&tmp_output, &partial)
            .map_err(|e| format!("Failed to keep the partial archive: {}", e))?;
        return Err(format!(
            "{} of {} objects could not be read; no backup written to {}, the partial \
             archive is at {}",
            failed_count,
            keys.len(),
            output.display(),
            partial.display()
        ));
    }
    std::fs::rename(&tmp_output, output)
        .map_err(|e| format!("Failed to publish backup archive: {}", e))?;
    {
        let dir = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }

    pb.finish_with_message("Backup complete");

    // Get output file size
    let output_size = std::fs::metadata(output).map(|m| m.len()).unwrap_or(0);

    let stats = BackupStats {
        artifact_count,
        total_bytes,
        output_size,
    };

    println!();
    println!("Backup complete:");
    println!("  Artifacts: {}", stats.artifact_count);
    println!("  Total data: {} bytes", stats.total_bytes);
    println!("  Backup file: {} bytes", stats.output_size);
    println!(
        "  Compression ratio: {:.1}%",
        if stats.total_bytes > 0 {
            (stats.output_size as f64 / stats.total_bytes as f64) * 100.0
        } else {
            100.0
        }
    );

    Ok(stats)
}

/// Delete every record in `listed` (keys under [`tokens::STORAGE_PREFIX`]) whose token is
/// marked revoked in the same listing, and return the other keys. Such a record is left
/// over from a write that raced a revoke in a run that then failed, or was written from an
/// archive taken between a revoke's mark and its delete (review R20). The mark is read again
/// right before the delete: one an `--include-tokens` run removed since the listing keeps the
/// record it wrote.
async fn drop_revoked_records(
    storage: &Storage,
    listed: Vec<String>,
) -> Result<Vec<String>, String> {
    let all: std::collections::HashSet<String> = listed.iter().cloned().collect();
    let mut kept = Vec::with_capacity(listed.len());
    for key in listed {
        let listed_mark = tokens::revoked_key(&key).is_some_and(|mark| all.contains(&mark));
        if !listed_mark || !tokens::marked_revoked(storage, &key).await? {
            kept.push(key);
            continue;
        }
        match storage.delete(&key).await {
            Ok(()) | Err(crate::storage::StorageError::NotFound) => {}
            Err(e) => return Err(format!("Failed to drop revoked {key}: {e}")),
        }
    }
    Ok(kept)
}

/// Write [`RESTORE_MARKER`] with `progress`: before the first token key a restore writes
/// (`unmarked`), and after each record.
async fn mark_token_restore(
    storage: &Storage,
    unmarked: &mut bool,
    progress: &RestoreProgress,
) -> Result<(), String> {
    if std::mem::take(unmarked) {
        put_progress(storage, progress).await?;
    }
    Ok(())
}

async fn put_progress(storage: &Storage, progress: &RestoreProgress) -> Result<(), String> {
    let body = serde_json::to_vec(progress).map_err(|e| e.to_string())?;
    storage
        .put(RESTORE_MARKER, &body)
        .await
        .map_err(|e| format!("Failed to store {}: {}", RESTORE_MARKER, e))
}

/// The records done by an unfinished restore of the archive whose identity is `archive`, if
/// [`RESTORE_MARKER`] is one; `None` for another archive's, or an older release's.
async fn resumable(storage: &Storage, archive: &str) -> Result<Option<usize>, String> {
    let body = match storage.get(RESTORE_MARKER).await {
        Ok(body) => body,
        Err(crate::storage::StorageError::NotFound) => return Ok(None),
        Err(e) => return Err(format!("Failed to read {RESTORE_MARKER}: {e}")),
    };
    Ok(serde_json::from_slice::<RestoreProgress>(&body)
        .ok()
        .filter(|p| p.archive == archive)
        .map(|p| p.done))
}

/// A record a resumed restore had written and the store lost since was revoked, maybe by a
/// release that leaves no mark: it gets one, so the archive never brings it back once the
/// restore marker goes. A failure keeps the marker (the restore stops).
async fn keep_revoked(storage: &Storage, key: &str) -> Result<(), String> {
    let Some(mark) = tokens::revoked_key(key) else {
        return Ok(());
    };
    storage
        .put_if_absent(&mark, axum::body::Bytes::new())
        .await
        .map(|_| ())
        .map_err(|e| format!("Failed to store {mark}: {e}"))
}

/// Restore artifacts from a backup file.
///
/// A store that already holds token records is the authority on which tokens exist: a
/// record it lacks was revoked (or lost), so the archive's token state is left out unless
/// `include_tokens` (disaster recovery). A store without token records gets them all.
pub async fn restore_backup(
    storage: &Storage,
    input: &Path,
    include_tokens: bool,
) -> Result<RestoreStats, String> {
    println!("Restoring from: {}", input.display());
    println!("Storage backend: {}", storage.backend_name());

    // Opened once: the metadata (the restore marker's archive identity) and the entries
    // restored come from the same file, even if a backup replaces the path meanwhile.
    let mut file = File::open(input).map_err(|e| format!("Failed to open backup file: {}", e))?;

    // First pass: count entries and read metadata
    let mut archive_count = Archive::new(GzDecoder::new(&file));

    let mut entry_count = 0;
    let mut metadata: Option<BackupMetadata> = None;
    let mut archive_tokens = ArchiveTokens::default();

    for entry in archive_count
        .entries()
        .map_err(|e| format!("Failed to read archive: {}", e))?
    {
        let mut entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("Failed to read path: {}", e))?
            .to_string_lossy()
            .to_string();

        if path == "metadata.json" {
            let mut data = Vec::new();
            entry
                .read_to_end(&mut data)
                .map_err(|e| format!("Failed to read metadata: {}", e))?;
            metadata = serde_json::from_slice(&data).ok();
        } else {
            archive_tokens.entry(&path);
            entry_count += 1;
        }
    }

    std::io::Seek::rewind(&mut file).map_err(|e| format!("Failed to rewind backup file: {}", e))?;
    let mut archive = Archive::new(GzDecoder::new(file));

    if let Some(ref meta) = metadata {
        println!("Backup info:");
        println!("  Version: {}", meta.version);
        println!("  Created: {}", meta.created_at);
        println!("  Artifacts: {}", meta.artifact_count);
        println!("  Original size: {} bytes", meta.total_bytes);
        println!();
    }

    // Progress bar
    let pb = ProgressBar::new(entry_count as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})",
            )
            .expect("Invalid progress template")
            .progress_chars("#>-"),
    );

    let mut total_bytes: u64 = 0;
    let mut artifact_count = 0;
    let mut local_files = 0;
    let mut quarantine_restored = false;
    let write_times = metadata.as_ref().is_some_and(|m| m.write_times);
    let mut writes = digest_quarantine::CarriedWrites::default();
    let mut listed = storage
        .list_internal(tokens::STORAGE_PREFIX)
        .await
        .map_err(|e| format!("storage list failed: {}", e))?;
    // A restore that began on a store without token records and was cut short resumes
    // as one: the records it wrote do not make the store the authority. Whatever mode
    // this run is, finishing it drops the marker.
    let found_marker = listed.iter().any(|k| k == RESTORE_MARKER);
    // A record whose token is marked revoked goes first, and is not one of the store's.
    if !include_tokens {
        listed = drop_revoked_records(storage, listed).await?;
    }
    let identity = archive_tokens.identity();
    let resumed = if found_marker && !include_tokens {
        resumable(storage, &identity).await?
    } else {
        None
    };
    let store_tokens: std::collections::HashSet<String> = listed
        .into_iter()
        .filter(|k| !include_tokens && tokens::is_record_key(k))
        .collect();
    if resumed.is_some() {
        println!("Resuming a restore of this archive that began on a store without token records");
    } else if found_marker && !include_tokens {
        println!("Not resuming an unfinished restore of another archive or by an older release");
    }
    // A store with token records keeps its own token state: a record it has is the same
    // (records are immutable), one it lacks is counted.
    let authority = resumed.is_none() && !store_tokens.is_empty();
    let lacks = |key: &str| tokens::is_record_key(key) && !store_tokens.contains(key);
    // Written before the first token key (below), dropped when the restore completes.
    let marked = !include_tokens && !authority;
    let mut unmarked = marked;
    let mut progress = RestoreProgress {
        archive: identity,
        done: resumed.unwrap_or(0),
    };
    // Token records of the archive met so far, in its order.
    let mut position = 0;
    let mut tokens_skipped = 0;
    // A restore that writes token records puts the archive's marks first, so no record is in
    // the store without the mark the archive holds for it, whatever the order or a failure.
    let writes_tokens = marked || include_tokens;
    if writes_tokens {
        for mark in archive_tokens.marks_first(include_tokens) {
            mark_token_restore(storage, &mut unmarked, &progress).await?;
            let put = storage
                .put_if_absent(mark, axum::body::Bytes::new())
                .await
                .map_err(|e| format!("Failed to store {mark}: {e}"))?;
            artifact_count += usize::from(put);
        }
    }

    // Second pass: restore files
    for entry in archive
        .entries()
        .map_err(|e| format!("Failed to read archive: {}", e))?
    {
        let mut entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
        let path = entry
            .path()
            .map_err(|e| format!("Failed to read path: {}", e))?
            .to_string_lossy()
            .to_string();

        // Skip metadata file
        if path == "metadata.json" {
            continue;
        }

        // Read data
        let mut data = Vec::new();
        entry
            .read_to_end(&mut data)
            .map_err(|e| format!("Failed to read {}: {}", path, e))?;

        if path.strip_prefix(LOCAL_PREFIX) == Some(LEDGER_FILE) {
            // An archive from before the ledger moved to storage. The backup's
            // first-seen wins over a later re-recording.
            let (_, _, failed) =
                digest_quarantine::import_jsonl(storage, &data, &Default::default(), true).await;
            if failed > 0 {
                return Err(format!("Failed to restore {failed} quarantine entries"));
            }
            quarantine_restored = true;
            local_files += 1;
            pb.inc(1);
            continue;
        }
        if let Some(name) = path.strip_prefix(LOCAL_PREFIX) {
            // Older archives: a token record goes into storage; anything else is refused.
            match name.strip_prefix(LOCAL_TOKENS) {
                Some(record) => {
                    let key = format!("{}{record}", tokens::STORAGE_PREFIX);
                    if authority {
                        tokens_skipped += usize::from(lacks(&key));
                        pb.inc(1);
                        continue;
                    }
                    tokens::check_record(record, &data)?;
                    position += 1;
                    if marked && position <= progress.done {
                        if lacks(&key) {
                            keep_revoked(storage, &key).await?;
                            tokens_skipped += 1;
                        }
                        pb.inc(1);
                        continue;
                    }
                    mark_token_restore(storage, &mut unmarked, &progress).await?;
                    let write = tokens::import_record(storage, record, &data);
                    let written = if include_tokens {
                        tokens::write_unrevoked(storage, &key, write).await?;
                        true
                    } else {
                        tokens::write_unless_revoked(storage, &key, write).await?
                    };
                    if marked {
                        progress.done = position;
                        put_progress(storage, &progress).await?;
                    }
                    if !written {
                        tokens_skipped += 1;
                        pb.inc(1);
                        continue;
                    }
                }
                None => return Err(format!("Unknown local-state entry {path}")),
            }
            local_files += 1;
            pb.inc(1);
            continue;
        }
        if writes.carried(&path, &data) {
            pb.inc(1);
            continue;
        }
        if path == RESTORE_MARKER || (writes_tokens && tokens::is_revocation_mark(&path)) {
            pb.inc(1);
            continue;
        }
        if authority && path.starts_with(tokens::STORAGE_PREFIX) {
            tokens_skipped += usize::from(lacks(&path));
            pb.inc(1);
            continue;
        }
        if write_times && !path.starts_with(".nora-") {
            if let Some(at) = entry
                .header()
                .mtime()
                .ok()
                .and_then(|t| i64::try_from(t).ok())
            {
                writes.object(&data, at);
            }
        }
        quarantine_restored |= path.starts_with(digest_quarantine::ENTRY_PREFIX);

        let record = tokens::is_record_key(&path);
        if record {
            position += 1;
            if marked && position <= progress.done {
                if lacks(&path) {
                    keep_revoked(storage, &path).await?;
                    tokens_skipped += 1;
                }
                pb.inc(1);
                continue;
            }
        }
        if path.starts_with(tokens::STORAGE_PREFIX) {
            mark_token_restore(storage, &mut unmarked, &progress).await?;
        }
        // Put to storage
        let write = async {
            storage
                .put(&path, &data)
                .await
                .map_err(|e| format!("Failed to store {}: {}", path, e))
        };
        let written = if record && include_tokens {
            tokens::write_unrevoked(storage, &path, write).await?;
            true
        } else if record {
            tokens::write_unless_revoked(storage, &path, write).await?
        } else {
            write.await?;
            true
        };
        if record && marked {
            progress.done = position;
            put_progress(storage, &progress).await?;
        }
        if !written {
            tokens_skipped += 1;
            pb.inc(1);
            continue;
        }

        total_bytes += data.len() as u64;
        artifact_count += 1;
        pb.inc(1);
    }

    // Each artifact was written now: the quarantine keeps the time the archive carries.
    if !writes.is_empty() {
        let failed = writes.write(storage).await;
        if failed > 0 {
            return Err(format!("Failed to restore {failed} artifact write times"));
        }
        quarantine_restored = true;
    }

    // The snapshot would shadow the entries just overwritten: the next start reads
    // every entry once and writes a new one.
    if quarantine_restored {
        match storage.delete(digest_quarantine::SNAPSHOT_KEY).await {
            Ok(()) | Err(crate::storage::StorageError::NotFound) => {}
            Err(e) => return Err(format!("Failed to drop the quarantine snapshot: {e}")),
        }
    }

    // The archive can hold a record and its token's revocation mark (taken between the
    // revoke's two writes): the mark is in now, so the record goes.
    if !include_tokens {
        let listed = storage
            .list_internal(tokens::STORAGE_PREFIX)
            .await
            .map_err(|e| format!("storage list failed: {}", e))?;
        drop_revoked_records(storage, listed).await?;
    }

    if found_marker || (marked && !unmarked) {
        match storage.delete(RESTORE_MARKER).await {
            Ok(()) | Err(crate::storage::StorageError::NotFound) => {}
            Err(e) => return Err(format!("Failed to drop {}: {}", RESTORE_MARKER, e)),
        }
    }

    pb.finish_with_message("Restore complete");

    let stats = RestoreStats {
        artifact_count,
        total_bytes,
        local_files,
        tokens_skipped,
    };

    println!();
    println!("Restore complete:");
    println!("  Artifacts: {}", stats.artifact_count);
    println!(
        "  Local state: {} (older archive: tokens, quarantine ledger)",
        stats.local_files
    );
    println!("  Total data: {} bytes", stats.total_bytes);
    if authority {
        println!(
            "  Tokens: the store's own kept; {} token records not in the store were not \
             restored (revoked or lost); rerun with --include-tokens to restore them",
            stats.tokens_skipped
        );
    } else if stats.tokens_skipped > 0 {
        println!(
            "  Tokens: {} token records revoked on this store were not restored; rerun \
             with --include-tokens to restore them",
            stats.tokens_skipped
        );
    }

    Ok(stats)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_backup_metadata_serialization() {
        let meta = BackupMetadata {
            version: "0.3.0".to_string(),
            created_at: UtcTime::now(),
            artifact_count: 42,
            total_bytes: 1024000,
            storage_backend: "local".to_string(),
            failed_count: 0,
            write_times: false,
        };
        let json = serde_json::to_string(&meta).unwrap();
        assert!(json.contains("\"version\":\"0.3.0\""));
        assert!(json.contains("\"artifact_count\":42"));
        assert!(json.contains("\"storage_backend\":\"local\""));
    }

    #[test]
    fn test_backup_metadata_deserialization() {
        let json = r#"{
            "version": "0.3.0",
            "created_at": "2026-01-01T00:00:00Z",
            "artifact_count": 10,
            "total_bytes": 5000,
            "storage_backend": "s3"
        }"#;
        let meta: BackupMetadata = serde_json::from_str(json).unwrap();
        assert_eq!(meta.version, "0.3.0");
        assert_eq!(meta.artifact_count, 10);
        assert_eq!(meta.total_bytes, 5000);
        assert_eq!(meta.storage_backend, "s3");
    }

    #[test]
    fn test_backup_metadata_roundtrip() {
        let meta = BackupMetadata {
            version: "1.0.0".to_string(),
            created_at: UtcTime::now(),
            artifact_count: 100,
            total_bytes: 999999,
            storage_backend: "local".to_string(),
            failed_count: 0,
            write_times: false,
        };
        let json = serde_json::to_value(&meta).unwrap();
        let restored: BackupMetadata = serde_json::from_value(json).unwrap();
        assert_eq!(meta.version, restored.version);
        assert_eq!(meta.artifact_count, restored.artifact_count);
        assert_eq!(meta.total_bytes, restored.total_bytes);
    }

    #[tokio::test]
    async fn test_create_backup_empty_storage() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let output = dir.path().join("backup.tar.gz");

        let stats = create_backup(&storage, &output).await.unwrap();
        assert_eq!(stats.artifact_count, 0);
        assert_eq!(stats.total_bytes, 0);
        assert!(output.exists());
        assert!(stats.output_size > 0); // at least metadata.json
    }

    /// A backup archive is outside input: an entry naming the local staging
    /// directory must not be restored into it, where the next start would delete it
    /// as a dead instance's write. The key is refused up front, by validation.
    #[tokio::test]
    async fn restore_refuses_an_entry_in_the_staging_directory() {
        let dir = tempfile::tempdir().unwrap();
        let archive_path = dir.path().join("crafted.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            let body = b"planted";
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, ".nora-staging/0b1c/17.tmp", &body[..])
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());

        let err = restore_backup(&storage, &archive_path, false)
            .await
            .expect_err("an entry in the staging directory must be refused");
        assert!(
            err.contains("Reserved path"),
            "refused for another reason: {err}"
        );
        assert!(!root.join(".nora-staging/0b1c/17.tmp").exists());
    }

    /// R4-C11: a backup that could not read an object fails and says how many; the
    /// previous backup at the output path stays, and the partial archive is kept apart.
    #[tokio::test]
    async fn a_backup_that_misses_an_object_fails_and_keeps_the_previous_one() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let storage = Storage::new_local(data.to_str().unwrap());
        storage.put("raw/good", b"good").await.unwrap();
        storage.put("raw/tampered", b"body").await.unwrap();
        // The bytes no longer match the pin: the read is refused.
        fs::write(data.join("raw/tampered"), b"else").unwrap();
        let output = dir.path().join("backup.tar.gz");
        fs::write(&output, b"last night's backup").unwrap();

        let err = create_backup(&storage, &output).await.unwrap_err();

        assert!(err.contains("1 of 2 objects"), "{err}");
        assert_eq!(fs::read(&output).unwrap(), b"last night's backup");
        let partial = dir.path().join("backup.tar.gz.partial");
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        let stats = restore_backup(&restored, &partial, false).await.unwrap();
        assert_eq!(
            stats.artifact_count, 1,
            "the partial archive holds the rest"
        );
    }

    #[tokio::test]
    async fn test_backup_restore_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());

        // Put some test data
        storage
            .put("maven/com/example/1.0/test.jar", b"test-content")
            .await
            .unwrap();
        storage
            .put("docker/test/blobs/sha256:abc123", b"blob-data")
            .await
            .unwrap();

        // Create backup
        let backup_file = dir.path().join("backup.tar.gz");
        let backup_stats = create_backup(&storage, &backup_file).await.unwrap();
        assert_eq!(backup_stats.artifact_count, 2);

        // Restore to different storage
        let restore_storage = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        let restore_stats = restore_backup(&restore_storage, &backup_file, false)
            .await
            .unwrap();
        assert_eq!(restore_stats.artifact_count, 2);

        // Verify data
        let data = restore_storage
            .get("maven/com/example/1.0/test.jar")
            .await
            .unwrap();
        assert_eq!(&data[..], b"test-content");
    }

    /// npm cache provenance (#1055) is hidden from list() but must survive a backup,
    /// with the restored object's pin still equal to the one the record was bound to.
    #[tokio::test]
    async fn test_backup_restore_carries_npm_provenance() {
        use crate::registry::npm::origin_key;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = "npm/@vendor/a/tarballs/a-1.0.0.tgz";
        storage.put(key, b"owner-tgz").await.unwrap();
        storage
            .put(&origin_key(key), b"npm:https://owner.example\nrecord")
            .await
            .unwrap();

        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        restore_backup(&restored, &backup_file, false)
            .await
            .unwrap();

        assert_eq!(
            &restored.get(&origin_key(key)).await.unwrap()[..],
            b"npm:https://owner.example\nrecord"
        );
        assert_eq!(restored.pin(key).await, storage.pin(key).await);
        assert!(restored.pin(key).await.is_some());
    }

    /// npm first-seen times are hidden from list() too, and survive a backup.
    #[tokio::test]
    async fn test_backup_restore_carries_npm_first_seen() {
        use crate::registry::npm::first_seen_key;
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = "npm/a/metadata.json";
        storage.put(key, b"{}").await.unwrap();
        storage
            .put(&first_seen_key(key), br#"{"1.0.0":1700000000}"#)
            .await
            .unwrap();

        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        restore_backup(&restored, &backup_file, false)
            .await
            .unwrap();

        assert_eq!(
            &restored.get(&first_seen_key(key)).await.unwrap()[..],
            br#"{"1.0.0":1700000000}"#
        );
    }

    #[tokio::test]
    async fn test_backup_omits_signing_key() {
        // A backup tar must never carry the repository signing key: it would ship at
        // 0644 (mode-widened from the on-disk 0600) and restore/migrate would expose
        // it (plaintext S3 object on migrate). #891-class: the unit test guarded key
        // creation mode, not the export path. Regression guard.
        use flate2::read::GzDecoder;
        use std::fs::File;
        use tar::Archive;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());

        storage
            .put("maven/com/example/1.0/test.jar", b"artifact")
            .await
            .unwrap();
        // Signing key under the storage root, as main.rs places it by default.
        std::fs::create_dir_all(root.join(".signing")).unwrap();
        std::fs::write(root.join(".signing/nora.key"), b"SECRET-SIGNING-KEY").unwrap();

        let output = dir.path().join("backup.tar.gz");
        let stats = create_backup(&storage, &output).await.unwrap();

        // Only the real artifact is backed up, not the key.
        assert_eq!(
            stats.artifact_count, 1,
            "signing key must not be counted or backed up as an artifact"
        );

        let f = File::open(&output).unwrap();
        let mut archive = Archive::new(GzDecoder::new(f));
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.path().ok().map(|p| p.to_string_lossy().into_owned()))
            .collect();
        assert!(
            !names.iter().any(|n| n.contains(".signing")),
            "backup tar must not contain the signing key: {names:?}"
        );
        assert!(
            names.iter().any(|n| n.contains("test.jar")),
            "backup tar must contain the real artifact: {names:?}"
        );
    }

    /// Fork: the Docker token signing key, kept beside the API tokens, is never in a backup.
    /// A restore does not need it: the first start after it makes a new key, and a token the
    /// old key signed simply stops verifying (the client asks the token service again).
    #[tokio::test]
    async fn test_backup_omits_the_docker_token_key() {
        use crate::auth::docker_token::{storage_key, DockerTokens, Grant};
        let src = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(src.path().join("data").to_str().unwrap());
        storage.put("raw/a/1.bin", b"artifact").await.unwrap();
        let old = DockerTokens::load_or_create_in(&storage).await.unwrap();
        let signed = old.mint(&Grant::Anonymous, 1_000);
        assert!(storage.get(&storage_key()).await.is_ok());

        let backup_file = src.path().join("backup.tar.gz");
        let stats = create_backup(&storage, &backup_file).await.unwrap();
        assert_eq!(stats.artifact_count, 1, "the artifact alone");
        let names: Vec<String> = tar::Archive::new(flate2::read::GzDecoder::new(
            fs::File::open(&backup_file).unwrap(),
        ))
        .entries()
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.path().ok().map(|p| p.to_string_lossy().into_owned()))
        .collect();
        assert!(
            !names.iter().any(|n| n.contains("docker-token")),
            "the backup carries the Docker token key: {names:?}"
        );

        let dst = tempfile::tempdir().unwrap();
        let restored = Storage::new_local(dst.path().join("data").to_str().unwrap());
        restore_backup(&restored, &backup_file, false)
            .await
            .unwrap();
        assert!(restored.get("raw/a/1.bin").await.is_ok());
        assert!(matches!(
            restored.get(&storage_key()).await,
            Err(crate::storage::StorageError::NotFound)
        ));
        let new = DockerTokens::load_or_create_in(&restored).await.unwrap();
        assert_eq!(
            new.verify(&signed, 1_000),
            None,
            "an old token still verifies"
        );
        let fresh = new.mint(&Grant::Anonymous, 1_000);
        assert_eq!(new.verify(&fresh, 1_000), Some(Grant::Anonymous));
        assert!(restored.get(&storage_key()).await.is_ok());
    }

    /// Tokens and the quarantine ledger are internal keys `list()` hides; a backup
    /// must carry them, and a restore onto a fresh node must bring back tokens that
    /// verify and the original first-seen times.
    #[tokio::test]
    async fn test_backup_restore_carries_tokens_and_quarantine_ledger() {
        use crate::digest_quarantine::{DigestStore, QuarantineStatus};
        use crate::tokens::{Role, TokenStore};
        use std::os::unix::fs::PermissionsExt;

        let src = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(src.path().join("data").to_str().unwrap());
        storage.put("raw/a/1.bin", b"artifact").await.unwrap();
        let raw = TokenStore::new(storage.clone())
            .create_token("ci", 30, Some("deploy".into()), Role::Write)
            .await
            .unwrap();
        let ledger = DigestStore::empty(storage.clone());
        let old = crate::datetime::now_unix() - 10 * 86400;
        ledger.record("docker", "sha256:aa", "registry-1.docker.io", Some(old));
        drop(ledger);
        // record writes from a spawned task.
        for _ in 0..500 {
            if storage
                .stat(".nora-quarantine/docker/sha256:aa")
                .await
                .is_some()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let backup_file = src.path().join("backup.tar.gz");
        let stats = create_backup(&storage, &backup_file).await.unwrap();
        assert_eq!(
            stats.artifact_count, 3,
            "the artifact, the token record and the ledger entry"
        );
        let mode = fs::metadata(&backup_file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "archive carries token hashes");

        // Fresh node: no tokens. It already re-recorded the digest with a fresh
        // first-seen, saw one more since the backup, and wrote its snapshot.
        let dst = tempfile::tempdir().unwrap();
        let restored = Storage::new_local(dst.path().join("data").to_str().unwrap());
        let fresh = DigestStore::empty(restored.clone());
        fresh.record("docker", "sha256:aa", "u", None);
        fresh.record("docker", "sha256:bb", "u", None);
        for _ in 0..500 {
            if restored
                .list_internal(".nora-quarantine/")
                .await
                .is_ok_and(|k| k.len() == 2)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        drop(fresh);
        assert_eq!(
            DigestStore::load(restored.clone(), "/nonexistent")
                .await
                .len(),
            2
        );

        let rstats = restore_backup(&restored, &backup_file, false)
            .await
            .unwrap();
        assert_eq!(rstats.artifact_count, 3);
        assert_eq!(rstats.local_files, 0);

        let (user, role) = TokenStore::new(restored.clone())
            .verify_token(&raw)
            .await
            .expect("restored token must verify");
        assert_eq!((user.as_str(), role), ("ci", Role::Write));

        let ledger = DigestStore::load(restored, "/nonexistent").await;
        assert_eq!(
            ledger.len(),
            2,
            "digests recorded since the backup are kept"
        );
        assert_eq!(
            ledger.check("docker", "sha256:aa", 86400),
            QuarantineStatus::Mature,
            "the backup's original first-seen wins"
        );
    }

    /// Write `key` and move its write time `days` back.
    async fn written_days_ago(root: &Path, storage: &Storage, key: &str, days: u64) {
        storage.put(key, b"package").await.unwrap();
        let then = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86400);
        File::options()
            .write(true)
            .open(root.join(key))
            .unwrap()
            .set_modified(then)
            .unwrap();
    }

    /// Whether an enforcing quarantine holds the cache hit on `key`, by the ledger `storage`
    /// loads at a start.
    async fn held_after_start(storage: &Storage, key: &str) -> bool {
        use crate::digest_quarantine::{cache_gate_dated, DigestStore, QuarantineMode};
        let store = DigestStore::load(storage.clone(), "/nonexistent").await;
        let data = storage.get(key).await.unwrap();
        cache_gate_dated(
            &store,
            storage,
            key,
            "nuget",
            &data,
            &QuarantineMode::Enforce,
            14 * 86400,
            None,
        )
        .await
        .is_some()
    }

    /// A copy the ledger forgot (cached more than 90 days ago) is dated by when the store
    /// wrote it. A restore writes it now: the archive carries the original time, so the
    /// restored copy is not held for a new TTL. An archive without write times restores as
    /// before.
    #[tokio::test]
    async fn a_restored_copy_keeps_its_write_time() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        let storage = Storage::new_local(root.to_str().unwrap());
        let key = "nuget/old/old.1.0.0.nupkg";
        written_days_ago(&root, &storage, key, 100).await;
        assert!(!held_after_start(&storage, key).await);

        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        let restored = Storage::new_local(dir.path().join("restored").to_str().unwrap());
        restore_backup(&restored, &backup_file, false)
            .await
            .unwrap();
        assert!(
            !held_after_start(&restored, key).await,
            "the restored copy is not held again"
        );
        assert!(
            !held_after_start(&restored, key).await,
            "nor after the next start"
        );

        // The same archive as an older release wrote it: no write times.
        let old = dir.path().join("old.tar.gz");
        {
            let mut archive = Archive::new(GzDecoder::new(File::open(&backup_file).unwrap()));
            let gz = GzEncoder::new(File::create(&old).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            for entry in archive.entries().unwrap() {
                let mut entry = entry.unwrap();
                let path = entry.path().unwrap().to_string_lossy().into_owned();
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                if path == "metadata.json" {
                    let mut meta: serde_json::Value = serde_json::from_slice(&data).unwrap();
                    meta.as_object_mut().unwrap().remove("write_times");
                    data = serde_json::to_vec(&meta).unwrap();
                }
                let mut header = entry.header().clone();
                header.set_size(data.len() as u64);
                header.set_cksum();
                tar.append_data(&mut header, &path, &data[..]).unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }
        let fresh = Storage::new_local(dir.path().join("fresh").to_str().unwrap());
        restore_backup(&fresh, &old, false).await.unwrap();
        assert!(
            held_after_start(&fresh, key).await,
            "an older archive restores as before"
        );
    }

    /// An archive from before the ledger moved to storage carries it as
    /// `.nora-local/quarantine.jsonl`: a restore writes it into storage, and its
    /// first-seen wins over the one the node recorded since.
    #[tokio::test]
    async fn test_restore_writes_a_legacy_ledger_into_storage() {
        use crate::digest_quarantine::{DigestStore, QuarantineStatus};

        let dir = tempfile::tempdir().unwrap();
        let old = crate::datetime::now_unix() - 10 * 86400;
        let body = format!(
            "{{\"registry\":\"docker\",\"digest\":\"sha256:aa\",\"first_seen\":{old},\"upstream\":\"u\"}}\n"
        );
        let archive_path = dir.path().join("legacy.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, ".nora-local/quarantine.jsonl", body.as_bytes())
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let fresh = DigestStore::empty(storage.clone());
        fresh.record("docker", "sha256:aa", "u", None);
        for _ in 0..500 {
            if storage
                .stat(".nora-quarantine/docker/sha256:aa")
                .await
                .is_some()
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let stats = restore_backup(&storage, &archive_path, false)
            .await
            .unwrap();
        assert_eq!((stats.artifact_count, stats.local_files), (0, 1));
        let ledger = DigestStore::load(storage, "/nonexistent").await;
        assert_eq!(
            ledger.check("docker", "sha256:aa", 86400),
            QuarantineStatus::Mature
        );
    }

    /// Local-state entries come from an archive: only flat token record names
    /// (and a legacy ledger) are written, anything else is refused.
    #[tokio::test]
    async fn restore_refuses_unexpected_local_state_entries() {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [
            (".nora-local/tokens/not-a-record.json", &b"{}"[..]),
            (".nora-local/tokens/0123456789abcdef.json", &b"garbage"[..]),
            (".nora-local/signing/nora.key", &b"key"[..]),
        ] {
            let archive_path = dir.path().join("crafted.tar.gz");
            {
                let gz =
                    GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
                let mut tar = tar::Builder::new(gz);
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                tar.append_data(&mut header, name, body).unwrap();
                tar.into_inner().unwrap().finish().unwrap();
            }
            let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
            restore_backup(&storage, &archive_path, false)
                .await
                .expect_err(name);
            let written = storage.list_internal(tokens::STORAGE_PREFIX).await.unwrap();
            assert!(written.is_empty(), "{name} wrote a token record");
            assert!(storage.list("").await.unwrap().is_empty(), "{name}");
        }
    }

    /// An archive from before tokens moved into storage carries them as
    /// `.nora-local/tokens/<16hex>.json`: restore puts them under the token prefix.
    #[tokio::test]
    async fn restore_brings_old_archive_tokens_into_storage() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let minted = Storage::new_local(dir.path().join("old").to_str().unwrap());
        let raw = TokenStore::new(minted.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let key = minted.list_internal(tokens::STORAGE_PREFIX).await.unwrap()[0].clone();
        let body = minted.get(&key).await.unwrap();
        let name = key.strip_prefix(tokens::STORAGE_PREFIX).unwrap();

        let archive_path = dir.path().join("old.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, format!(".nora-local/tokens/{name}"), &body[..])
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let stats = restore_backup(&storage, &archive_path, false)
            .await
            .unwrap();
        assert_eq!(stats.local_files, 1);
        let (user, _) = TokenStore::new(storage).verify_token(&raw).await.unwrap();
        assert_eq!(user, "ci");
    }

    /// A025: a store that holds token records decides which tokens exist. A restore of an
    /// older archive leaves out a record the store lacks (revoked since), and says so;
    /// an empty store gets every token, and `include_tokens` restores them all.
    #[tokio::test]
    async fn restore_does_not_bring_back_a_revoked_token() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let store = TokenStore::new(storage.clone());
        let revoked = store
            .create_token("ci", 30, None, Role::Write)
            .await
            .unwrap();
        let revoked_id = store.list_tokens("ci").await[0].file_id.clone();
        let kept = store
            .create_token("ci", 30, None, Role::Write)
            .await
            .unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        store.revoke_token(&revoked_id).await.unwrap();

        let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
        assert_eq!(stats.tokens_skipped, 1);
        let fresh = TokenStore::new(storage.clone());
        assert!(matches!(
            fresh.verify_token(&revoked).await,
            Err(TokenError::NotFound)
        ));
        fresh.verify_token(&kept).await.unwrap();

        let empty = Storage::new_local(dir.path().join("empty").to_str().unwrap());
        let stats = restore_backup(&empty, &backup_file, false).await.unwrap();
        assert_eq!(stats.tokens_skipped, 0);
        let fresh = TokenStore::new(empty);
        fresh.verify_token(&revoked).await.unwrap();
        fresh.verify_token(&kept).await.unwrap();

        let stats = restore_backup(&storage, &backup_file, true).await.unwrap();
        assert_eq!(stats.tokens_skipped, 0);
        TokenStore::new(storage)
            .verify_token(&revoked)
            .await
            .expect("--include-tokens restores every record");
    }

    /// A025, older archive: a `.nora-local/tokens/` record is left out too when the
    /// store already holds token records.
    #[tokio::test]
    async fn restore_skips_old_archive_tokens_when_the_store_has_tokens() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let minted = Storage::new_local(dir.path().join("old").to_str().unwrap());
        let raw = TokenStore::new(minted.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let key = minted.list_internal(tokens::STORAGE_PREFIX).await.unwrap()[0].clone();
        let body = minted.get(&key).await.unwrap();
        let name = key.strip_prefix(tokens::STORAGE_PREFIX).unwrap();
        let archive_path = dir.path().join("old.tar.gz");
        {
            let gz = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o600);
            header.set_cksum();
            tar.append_data(&mut header, format!(".nora-local/tokens/{name}"), &body[..])
                .unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let other = TokenStore::new(storage.clone())
            .create_token("ops", 30, None, Role::Read)
            .await
            .unwrap();

        let stats = restore_backup(&storage, &archive_path, false)
            .await
            .unwrap();
        assert_eq!((stats.tokens_skipped, stats.local_files), (1, 0));
        let fresh = TokenStore::new(storage);
        assert!(matches!(
            fresh.verify_token(&raw).await,
            Err(TokenError::NotFound)
        ));
        fresh.verify_token(&other).await.unwrap();
    }

    /// A025: a restore onto a store without token records that was cut short after some
    /// of them resumes on a rerun: the rest are written, not left out as revoked.
    #[tokio::test]
    async fn an_interrupted_restore_onto_an_empty_store_resumes() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        let store = TokenStore::new(src.clone());
        let first = store
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let second = store
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&src, &backup_file).await.unwrap();

        // What the cut-short run left: its marker and one of the two records.
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        cut_short(&storage, &backup_file, 1).await;

        let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
        assert_eq!(stats.tokens_skipped, 0);
        let fresh = TokenStore::new(storage.clone());
        fresh.verify_token(&first).await.unwrap();
        fresh.verify_token(&second).await.unwrap();
        assert!(
            storage.stat(RESTORE_MARKER).await.is_none(),
            "a finished restore drops its marker"
        );
    }

    /// Review R20: a token revoked after a failed restore stays revoked when a later plain
    /// restore resumes from the marker that one left: the revoke marked it, the resumed
    /// restore leaves its record out and counts it, and drops the marker.
    #[tokio::test]
    async fn a_revoke_after_an_unfinished_restore_keeps_the_token_revoked() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        let minted = TokenStore::new(src.clone());
        let revoked = minted
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let revoked_id = minted.list_tokens("ci").await[0].file_id.clone();
        let kept = minted
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&src, &backup_file).await.unwrap();

        // A restore that wrote every record and failed after: its marker stays.
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        cut_short(&storage, &backup_file, 2).await;
        TokenStore::new(storage.clone())
            .revoke_token(&revoked_id)
            .await
            .unwrap();

        let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
        assert_eq!(stats.tokens_skipped, 1);
        assert!(storage.stat(RESTORE_MARKER).await.is_none());
        let fresh = TokenStore::new(storage.clone());
        assert!(matches!(
            fresh.verify_token(&revoked).await,
            Err(TokenError::NotFound)
        ));
        fresh.verify_token(&kept).await.unwrap();

        // `--include-tokens` still brings it back.
        restore_backup(&storage, &backup_file, true).await.unwrap();
        TokenStore::new(storage)
            .verify_token(&revoked)
            .await
            .expect("--include-tokens restores every record");
    }

    /// Review R20: a revoke that leaves the store with no token record does not make it a
    /// fresh store: a plain restore of an archive that holds the record leaves it out.
    #[tokio::test]
    async fn a_store_emptied_by_a_revoke_keeps_the_token_revoked() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let store = TokenStore::new(storage.clone());
        let only = store
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let id = store.list_tokens("ci").await[0].file_id.clone();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        store.revoke_token(&id).await.unwrap();

        let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
        assert_eq!(stats.tokens_skipped, 1);
        assert!(matches!(
            TokenStore::new(storage.clone()).verify_token(&only).await,
            Err(TokenError::NotFound)
        ));
        // A store that never had it gets it.
        let fresh = Storage::new_local(dir.path().join("fresh").to_str().unwrap());
        restore_backup(&fresh, &backup_file, false).await.unwrap();
        TokenStore::new(fresh).verify_token(&only).await.unwrap();
    }

    /// Review R20: a revoked record that an earlier, failed run wrote back (its write raced
    /// the revoke) is dropped by the next plain restore, which leaves it out.
    #[tokio::test]
    async fn a_revoked_record_a_failed_restore_left_is_dropped_by_the_rerun() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        let raw = TokenStore::new(src.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&src, &backup_file).await.unwrap();
        let key = src.list_internal(tokens::STORAGE_PREFIX).await.unwrap()[0].clone();

        // What the failed run left: its marker, the revoke's mark and the record put back.
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        cut_short(&storage, &backup_file, 1).await;
        storage
            .put(&tokens::revoked_key(&key).unwrap(), b"")
            .await
            .unwrap();

        let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
        assert_eq!(stats.tokens_skipped, 1);
        assert!(matches!(
            TokenStore::new(storage).verify_token(&raw).await,
            Err(TokenError::NotFound)
        ));
    }

    /// Review R20: an archive taken between a revoke's mark and its delete holds both; a
    /// plain restore of it, even onto an empty store, ends without the record.
    #[tokio::test]
    async fn an_archive_with_a_record_and_its_revocation_mark_restores_it_revoked() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        let raw = TokenStore::new(src.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let key = src.list_internal(tokens::STORAGE_PREFIX).await.unwrap()[0].clone();
        src.put(&tokens::revoked_key(&key).unwrap(), b"")
            .await
            .unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&src, &backup_file).await.unwrap();

        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        restore_backup(&storage, &backup_file, false).await.unwrap();
        assert!(matches!(
            TokenStore::new(storage).verify_token(&raw).await,
            Err(TokenError::NotFound)
        ));
    }

    /// Review R20: a revoke that lands while a restore writes the record is seen right after
    /// the write, and the record is dropped again.
    #[tokio::test]
    async fn a_revoke_during_the_record_write_drops_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = format!("{}0123456789abcdef.json", tokens::STORAGE_PREFIX);
        let mark = tokens::revoked_key(&key).unwrap();
        let write = async {
            storage.put(&key, b"{}").await.unwrap();
            storage.put(&mark, b"").await.unwrap();
            Ok(())
        };
        assert!(!tokens::write_unless_revoked(&storage, &key, write)
            .await
            .unwrap());
        assert!(storage.stat(&key).await.is_none(), "the record stayed");
        // Marked before the write: never written.
        let write = async { Err::<(), String>("a revoked record was written".into()) };
        assert!(!tokens::write_unless_revoked(&storage, &key, write)
            .await
            .unwrap());
    }

    /// Review R20: an `--include-tokens` run finishes what a failed restore began, so it drops
    /// that restore's marker too; a later plain restore does not resume.
    #[tokio::test]
    async fn an_include_tokens_restore_drops_a_marker_a_failed_restore_left() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        TokenStore::new(src.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&src, &backup_file).await.unwrap();

        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        storage.put(RESTORE_MARKER, b"").await.unwrap();
        restore_backup(&storage, &backup_file, true).await.unwrap();
        assert!(
            storage.stat(RESTORE_MARKER).await.is_none(),
            "an --include-tokens restore left the marker"
        );
    }

    /// What a restore of `archive` cut short after `done` of its token records leaves: its
    /// marker and those records. Returns every record key of the archive, in its order.
    async fn cut_short(storage: &Storage, archive: &Path, done: usize) -> Vec<String> {
        let mut identity = ArchiveTokens::default();
        let mut records = Vec::new();
        let file = File::open(archive).unwrap();
        for entry in Archive::new(GzDecoder::new(file)).entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            identity.entry(&path);
            if tokens::is_record_key(&path) {
                records.push((path, data));
            }
        }
        for (key, data) in records.iter().take(done) {
            storage.put(key, data).await.unwrap();
        }
        let progress = RestoreProgress {
            archive: identity.identity(),
            done,
        };
        put_progress(storage, &progress).await.unwrap();
        records.into_iter().map(|(key, _)| key).collect()
    }

    /// Review R46: a record an unfinished restore had written and that is gone since was
    /// revoked, also by a release that leaves no revocation mark. A rerun of an archive with
    /// the same token records leaves it out and writes the records the run had not reached; a
    /// marker of other token records or of an older release is not resumed, so the store's
    /// records decide.
    #[tokio::test]
    async fn an_unmarked_revoke_after_an_unfinished_restore_keeps_the_token_revoked() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        let minted = TokenStore::new(src.clone());
        // Record key -> raw token, one user each.
        let mut raw = std::collections::HashMap::new();
        for user in ["a", "b", "c"] {
            let token = minted
                .create_token(user, 30, None, Role::Read)
                .await
                .unwrap();
            let id = minted.list_tokens(user).await[0].file_id.clone();
            raw.insert(format!("{}{id}.json", tokens::STORAGE_PREFIX), token);
        }
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&src, &backup_file).await.unwrap();
        let other_file = dir.path().join("other.tar.gz");
        create_backup(&src, &other_file).await.unwrap();

        let other = serde_json::to_vec(&RestoreProgress {
            archive: "0".repeat(64),
            done: 2,
        })
        .unwrap();
        for (name, cut, marker, resumes) in [
            ("same archive", &backup_file, None, true),
            ("same token records", &other_file, None, true),
            ("other token records", &backup_file, Some(&other[..]), false),
            ("older release", &backup_file, Some(&b""[..]), false),
        ] {
            let storage = Storage::new_local(dir.path().join(name).to_str().unwrap());
            // Two of the three records done, then the first revoked without a mark.
            let order = cut_short(&storage, cut, 2).await;
            if let Some(marker) = marker {
                storage.put(RESTORE_MARKER, marker).await.unwrap();
            }
            let (revoked, kept, pending) = (&order[0], &order[1], &order[2]);
            storage.delete(revoked).await.unwrap();

            let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
            let fresh = TokenStore::new(storage.clone());
            assert!(
                matches!(
                    fresh.verify_token(&raw[revoked]).await,
                    Err(TokenError::NotFound)
                ),
                "{name}: a revoked token came back"
            );
            fresh.verify_token(&raw[kept]).await.unwrap();
            assert_eq!(
                fresh.verify_token(&raw[pending]).await.is_ok(),
                resumes,
                "{name}: the record the run had not reached"
            );
            assert_eq!(stats.tokens_skipped, if resumes { 1 } else { 2 }, "{name}");
            assert!(storage.stat(RESTORE_MARKER).await.is_none(), "{name}");
            if resumes {
                // The marker is gone: with the records lost too, the revoke still holds.
                storage.delete(kept).await.unwrap();
                storage.delete(pending).await.unwrap();
                restore_backup(&storage, &backup_file, false).await.unwrap();
                assert!(
                    matches!(
                        fresh.verify_token(&raw[revoked]).await,
                        Err(TokenError::NotFound)
                    ),
                    "{name}: a revoked token came back on the next restore"
                );
            }
        }
    }

    /// Review R65: `--include-tokens` writes a record, then deletes its token's revocation
    /// mark. A write that fails leaves the mark, so the token stays revoked, and once the run
    /// is done no mark of a token it brought back is left: a reader that takes any mark as a
    /// revoke (an older release's plain restore) keeps the record.
    #[tokio::test]
    async fn an_include_tokens_restore_drops_the_mark_only_after_the_record_is_in() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let store = TokenStore::new(storage.clone());
        let raw = store
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let id = store.list_tokens("ci").await[0].file_id.clone();
        let key = format!("{}{id}.json", tokens::STORAGE_PREFIX);
        let mark = tokens::revoked_key(&key).unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        store.revoke_token(&id).await.unwrap();

        let failed = async { Err::<(), String>("store down".into()) };
        assert!(tokens::write_unrevoked(&storage, &key, failed)
            .await
            .is_err());
        assert!(
            storage.stat(&mark).await.is_some(),
            "a failed write dropped the revocation"
        );

        restore_backup(&storage, &backup_file, true).await.unwrap();
        let listed = storage.list_internal(tokens::STORAGE_PREFIX).await.unwrap();
        assert!(
            !listed.contains(&mark),
            "the restored token is still marked"
        );
        let kept = drop_revoked_records(&storage, listed).await.unwrap();
        assert!(kept.contains(&key));
        TokenStore::new(storage)
            .verify_token(&raw)
            .await
            .expect("a token restored on purpose does not verify");
    }

    /// A restore marker names the archive's revocation marks too: a rerun with an archive of the
    /// same records but another mark does not resume, so the store's records decide and the
    /// record the cut-short run wrote stays.
    #[tokio::test]
    async fn a_marker_of_an_archive_with_other_marks_is_not_resumed() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        let minted = TokenStore::new(src.clone());
        for user in ["a", "b"] {
            minted
                .create_token(user, 30, None, Role::Read)
                .await
                .unwrap();
        }
        let plain = dir.path().join("plain.tar.gz");
        create_backup(&src, &plain).await.unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let order = cut_short(&storage, &plain, 1).await;
        src.put(&tokens::revoked_key(&order[0]).unwrap(), b"")
            .await
            .unwrap();
        let marked = dir.path().join("marked.tar.gz");
        create_backup(&src, &marked).await.unwrap();

        let stats = restore_backup(&storage, &marked, false).await.unwrap();
        assert!(
            storage.stat(&order[0]).await.is_some(),
            "a live record went"
        );
        assert_eq!(stats.tokens_skipped, 1);
        assert!(storage.stat(RESTORE_MARKER).await.is_none());
    }

    /// A plain restore drops a record whose mark it listed only while the mark is still there:
    /// `--include-tokens` may have written the record and removed the mark since the listing.
    #[tokio::test]
    async fn a_mark_removed_since_the_listing_keeps_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let key = format!("{}0123456789abcdef.json", tokens::STORAGE_PREFIX);
        let mark = tokens::revoked_key(&key).unwrap();
        storage.put(&key, b"{}").await.unwrap();
        storage.put(&mark, b"").await.unwrap();
        let listed = storage.list_internal(tokens::STORAGE_PREFIX).await.unwrap();
        storage.delete(&mark).await.unwrap();

        let kept = drop_revoked_records(&storage, listed).await.unwrap();
        assert!(kept.contains(&key));
        assert!(storage.stat(&key).await.is_some(), "the record was dropped");
    }

    /// A record beside a revocation mark is revoked, whatever cleanup a revoke or a restore
    /// did not finish, and whatever the mark's body.
    #[tokio::test]
    async fn a_record_beside_a_revoked_mark_does_not_verify() {
        use crate::tokens::{Role, TokenError, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let raw = TokenStore::new(storage.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let key = storage.list_internal(tokens::STORAGE_PREFIX).await.unwrap()[0].clone();
        let mark = tokens::revoked_key(&key).unwrap();
        for body in [&b""[..], b"a revoke", b"lifted"] {
            storage.put(&mark, body).await.unwrap();
            assert!(matches!(
                TokenStore::new(storage.clone()).verify_token(&raw).await,
                Err(TokenError::NotFound)
            ));
        }
    }

    /// A plain restore that writes records puts the archive's revocation marks first: a run
    /// that fails after a record never leaves it without the mark the archive holds for it.
    #[tokio::test]
    async fn a_plain_restore_writes_the_archives_marks_before_any_record() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let src = Storage::new_local(dir.path().join("src").to_str().unwrap());
        TokenStore::new(src.clone())
            .create_token("ci", 30, None, Role::Read)
            .await
            .unwrap();
        let key = src.list_internal(tokens::STORAGE_PREFIX).await.unwrap()[0].clone();
        let mark = tokens::revoked_key(&key).unwrap();
        let archive_path = dir.path().join("marked.tar.gz");
        {
            // The record before its mark, and an entry that fails the restore in between.
            let gz = GzEncoder::new(File::create(&archive_path).unwrap(), Compression::default());
            let mut tar = tar::Builder::new(gz);
            let body = src.get(&key).await.unwrap();
            for (path, data) in [
                (key.as_str(), &body[..]),
                (".nora-local/unknown", &b"x"[..]),
                (mark.as_str(), &b""[..]),
            ] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o600);
                header.set_cksum();
                tar.append_data(&mut header, path, data).unwrap();
            }
            tar.into_inner().unwrap().finish().unwrap();
        }
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        assert!(restore_backup(&storage, &archive_path, false)
            .await
            .is_err());
        assert!(
            storage.stat(&key).await.is_none(),
            "a marked record was written"
        );
        assert!(storage.stat(&mark).await.is_some());
    }

    /// Review R45: a revoked token that `--include-tokens` brought back stays through the
    /// next plain restore: its revocation mark went with the restore, also when the archive
    /// held the mark too.
    #[tokio::test]
    async fn a_token_restored_with_include_tokens_survives_a_later_plain_restore() {
        use crate::tokens::{Role, TokenStore};
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::new_local(dir.path().join("data").to_str().unwrap());
        let store = TokenStore::new(storage.clone());
        let raw = store
            .create_token("ci", 30, None, Role::Write)
            .await
            .unwrap();
        let id = store.list_tokens("ci").await[0].file_id.clone();
        store
            .create_token("ci", 30, None, Role::Write)
            .await
            .unwrap();
        let key = format!("{}{id}.json", tokens::STORAGE_PREFIX);
        let mark = tokens::revoked_key(&key).unwrap();
        let backup_file = dir.path().join("backup.tar.gz");
        create_backup(&storage, &backup_file).await.unwrap();
        // An archive taken between the revoke's mark and its delete.
        storage.put(&mark, b"").await.unwrap();
        let marked_file = dir.path().join("marked.tar.gz");
        create_backup(&storage, &marked_file).await.unwrap();
        storage.delete(&mark).await.unwrap();

        for archive in [&backup_file, &marked_file] {
            store.revoke_token(&id).await.unwrap();
            restore_backup(&storage, archive, true).await.unwrap();
            assert!(
                !tokens::marked_revoked(&storage, &key).await.unwrap(),
                "{archive:?}: still revoked"
            );
            let stats = restore_backup(&storage, &backup_file, false).await.unwrap();
            assert_eq!(stats.tokens_skipped, 0, "{archive:?}");
            TokenStore::new(storage.clone())
                .verify_token(&raw)
                .await
                .expect("a token restored on purpose was revoked again");
        }
        // A revoke after the restore holds as before.
        store.revoke_token(&id).await.unwrap();
        restore_backup(&storage, &backup_file, false).await.unwrap();
        assert!(matches!(
            TokenStore::new(storage).verify_token(&raw).await,
            Err(crate::tokens::TokenError::NotFound)
        ));
    }
}
