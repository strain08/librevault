//! Versioned archival for user files — enforces Rule 1 (never overwrite without archiving).
//!
//! Before any user file is overwritten by the assembler, `Archiver::archive` must be
//! called. The policy is configured per folder by the user:
//!
//! - [`ArchivePolicy::Trash`] (default) — moves the file into `.librevault/trash/` with
//!   a timestamp subdirectory, optionally expiring old versions by age.
//! - [`ArchivePolicy::Timestamp`] — renames the file in place as `<stem>.<ts>.<ext>`,
//!   optionally capping the number of versions kept.
//! - [`ArchivePolicy::NoArchive`] — discards the previous version without keeping a copy.
//!   **Use only when disk space is a concern and the user accepts the data-loss risk.**
//!
//! # Conflict copies are separate
//!
//! When both the local and remote sides have modified the same file concurrently (a
//! conflict), the assembler writes a *conflict copy* (`<stem>.conflicted.<ts>.<ext>`)
//! alongside the winning version so the user can compare and choose.  Conflict copies
//! are always created regardless of the archive policy — they are the UI's resolution
//! mechanism, not a versioning mechanism.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("I/O error for path {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("path {0:?} is outside the bucket root")]
    OutsideRoot(PathBuf),
}

/// Per-folder archive policy, set by the user in folder config.
#[derive(Clone, Debug)]
pub enum ArchivePolicy {
    /// Discard the previous version without keeping a copy.
    /// Acceptable when disk space is scarce; the user accepts that overwritten
    /// versions cannot be recovered from the archive (conflict copies are still
    /// created separately — see module docs).
    NoArchive,
    /// Move previous versions to `.librevault/trash/<rel_path>/<timestamp>`.
    /// `max_age_days = 0` keeps copies forever; set a value to expire old versions.
    Trash { max_age_days: u32 },
    /// Rename the previous version in place to `<stem>.<timestamp>.<ext>`.
    /// Keeps the old copy visible in the same directory as the live file.
    /// `max_versions = 0` keeps all versions.
    Timestamp { max_versions: u32 },
}

impl Default for ArchivePolicy {
    /// Default: trash archive, keep copies forever.
    fn default() -> Self {
        Self::Trash { max_age_days: 0 }
    }
}

/// Archives a single user file according to the configured policy.
///
/// Create one `Archiver` per bucket and hold it in an `Arc`.  All methods are
/// synchronous (no I/O outside the current call); call from `spawn_blocking` if
/// needed in async context.
pub struct Archiver {
    bucket_root: PathBuf,
    policy: ArchivePolicy,
}

impl Archiver {
    pub fn new(bucket_root: PathBuf, policy: ArchivePolicy) -> Self {
        Self { bucket_root, policy }
    }

    /// Archive `abs_path` according to the policy.
    ///
    /// If the file does not exist, returns `Ok(())` immediately (idempotent).
    pub fn archive(&self, abs_path: &Path) -> Result<(), ArchiveError> {
        if !abs_path.exists() {
            return Ok(());
        }
        match &self.policy {
            ArchivePolicy::NoArchive => self.no_archive(abs_path),
            ArchivePolicy::Trash { max_age_days } => {
                self.trash_archive(abs_path, *max_age_days)
            }
            ArchivePolicy::Timestamp { max_versions } => {
                self.timestamp_archive(abs_path, *max_versions)
            }
        }
    }

    fn no_archive(&self, abs_path: &Path) -> Result<(), ArchiveError> {
        fs::remove_file(abs_path).map_err(|e| io_err(abs_path, e))
    }

    // ── TrashArchive ──────────────────────────────────────────────────────────

    fn trash_archive(&self, abs_path: &Path, max_age_days: u32) -> Result<(), ArchiveError> {
        let rel = abs_path
            .strip_prefix(&self.bucket_root)
            .map_err(|_| ArchiveError::OutsideRoot(abs_path.to_owned()))?;

        let trash_dir = self
            .bucket_root
            .join(".librevault")
            .join("trash")
            .join(rel);
        fs::create_dir_all(&trash_dir).map_err(|e| io_err(&trash_dir, e))?;

        // Find a unique destination inside the trash dir (timestamp subdirectory).
        let dest = unique_path(&trash_dir, &timestamp_now(), None);
        fs::rename(abs_path, &dest).map_err(|e| io_err(abs_path, e))?;

        if max_age_days > 0 {
            self.cleanup_trash_age(&trash_dir, max_age_days);
        }
        Ok(())
    }

    fn cleanup_trash_age(&self, trash_dir: &Path, max_age_days: u32) {
        let cutoff =
            SystemTime::now() - Duration::from_secs(max_age_days as u64 * 86_400);
        let Ok(entries) = fs::read_dir(trash_dir) else { return };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(modified) = meta.modified() else { continue };
            if modified < cutoff {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    // ── TimestampArchive ──────────────────────────────────────────────────────

    fn timestamp_archive(&self, abs_path: &Path, max_versions: u32) -> Result<(), ArchiveError> {
        let parent = abs_path.parent().unwrap_or(Path::new("."));
        let stem = abs_path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let ext = abs_path
            .extension()
            .map(|e| e.to_string_lossy().into_owned());

        let dest = unique_path(parent, &stem, Some((&timestamp_now(), ext.as_deref())));
        fs::rename(abs_path, &dest).map_err(|e| io_err(abs_path, e))?;

        if max_versions > 0 {
            self.cleanup_timestamp_count(parent, &stem, ext.as_deref(), max_versions);
        }
        Ok(())
    }

    /// Remove oldest timestamped versions if the count exceeds `max_versions`.
    fn cleanup_timestamp_count(
        &self,
        dir: &Path,
        stem: &str,
        ext: Option<&str>,
        max_versions: u32,
    ) {
        let prefix = format!("{}.", stem);
        let suffix = ext.map(|e| format!(".{e}")).unwrap_or_default();

        let Ok(entries) = fs::read_dir(dir) else { return };
        let mut versions: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with(&prefix) && name.ends_with(&suffix) {
                    // Middle segment: everything between prefix and suffix.
                    let mid =
                        &name[prefix.len()..name.len() - suffix.len()];
                    // Accept YYYYMMDDTHHmmss with optional -N collision suffix.
                    if is_timestamp_segment(mid) {
                        return Some((mid.to_owned(), e.path()));
                    }
                }
                None
            })
            .collect();

        // Oldest first (lexicographic ISO timestamps sort correctly).
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        while versions.len() > max_versions as usize {
            let (_, path) = versions.remove(0);
            let _ = fs::remove_file(path);
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// `YYYYMMDDTHHmmss` — basic ISO 8601 combined, sortable, filesystem-safe.
fn timestamp_now() -> String {
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (y, mo, d) = days_to_ymd(secs / 86_400);
    let rem = secs % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    format!("{y:04}{mo:02}{d:02}T{h:02}{m:02}{s:02}")
}

/// Return `(year, month, day)` from days since the Unix epoch (1970-01-01).
/// Uses Howard Hinnant's civil-from-days algorithm.
fn days_to_ymd(z: u64) -> (u64, u64, u64) {
    let z = z as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u64, m as u64, d as u64)
}

/// Return true if `s` looks like `YYYYMMDDTHHmmss` (optionally `-N` suffix).
fn is_timestamp_segment(s: &str) -> bool {
    let base = if let Some(pos) = s.rfind('-') {
        let suffix = &s[pos + 1..];
        if suffix.chars().all(|c| c.is_ascii_digit()) {
            &s[..pos]
        } else {
            s
        }
    } else {
        s
    };
    base.len() == 15
        && base.is_char_boundary(8)
        && base.as_bytes()[8] == b'T'
        && base[..8].chars().all(|c| c.is_ascii_digit())
        && base[9..].chars().all(|c| c.is_ascii_digit())
}

/// Build a destination path that does not yet exist, appending `-N` if needed.
///
/// For `TrashArchive`: `base_dir/<ts>` where `base_dir` is the trash subdir and
/// `ts` is the timestamp; `ext_parts` is `None`.
///
/// For `TimestampArchive`: `parent/<stem>.<ts>[.<ext>]`; `ext_parts` is
/// `Some((ts, ext))`.
fn unique_path(
    dir: &Path,
    stem_or_ts: &str,
    ext_parts: Option<(&str, Option<&str>)>,
) -> PathBuf {
    let make_name = |n: u32| -> String {
        match ext_parts {
            None => {
                // TrashArchive: the "name" is just the timestamp.
                if n == 0 {
                    stem_or_ts.to_owned()
                } else {
                    format!("{stem_or_ts}-{n}")
                }
            }
            Some((ts, Some(ext))) => {
                if n == 0 {
                    format!("{stem_or_ts}.{ts}.{ext}")
                } else {
                    format!("{stem_or_ts}.{ts}-{n}.{ext}")
                }
            }
            Some((ts, None)) => {
                if n == 0 {
                    format!("{stem_or_ts}.{ts}")
                } else {
                    format!("{stem_or_ts}.{ts}-{n}")
                }
            }
        }
    };

    let mut n = 0u32;
    loop {
        let candidate = dir.join(make_name(n));
        if !candidate.exists() {
            return candidate;
        }
        n += 1;
    }
}

fn io_err(path: &Path, source: std::io::Error) -> ArchiveError {
    ArchiveError::Io { path: path.to_owned(), source }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    fn make_file(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, content).unwrap();
        p
    }

    #[test]
    fn no_archive_removes_file() {
        let tmp = TempDir::new().unwrap();
        let file = make_file(tmp.path(), "test.txt", b"hello");
        let archiver = Archiver::new(tmp.path().to_owned(), ArchivePolicy::NoArchive);
        archiver.archive(&file).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn no_archive_nonexistent_is_ok() {
        let tmp = TempDir::new().unwrap();
        let archiver = Archiver::new(tmp.path().to_owned(), ArchivePolicy::NoArchive);
        let result = archiver.archive(&tmp.path().join("ghost.txt"));
        assert!(result.is_ok());
    }

    #[test]
    fn trash_archive_moves_file() {
        let tmp = TempDir::new().unwrap();
        let file = make_file(tmp.path(), "doc.pdf", b"data");
        let archiver = Archiver::new(
            tmp.path().to_owned(),
            ArchivePolicy::Trash { max_age_days: 0 },
        );
        archiver.archive(&file).unwrap();

        // Original must be gone.
        assert!(!file.exists());

        // Exactly one entry in the trash subdirectory for this file.
        let trash_dir = tmp
            .path()
            .join(".librevault")
            .join("trash")
            .join("doc.pdf");
        let entries: Vec<_> = fs::read_dir(&trash_dir)
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1, "expected exactly one archived copy");
        assert_eq!(fs::read(entries[0].path()).unwrap(), b"data");
    }

    #[test]
    fn trash_archive_nested_file() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("sub")).unwrap();
        let file = make_file(&tmp.path().join("sub"), "note.md", b"notes");
        let archiver = Archiver::new(
            tmp.path().to_owned(),
            ArchivePolicy::Trash { max_age_days: 0 },
        );
        archiver.archive(&file).unwrap();
        assert!(!file.exists());

        let trash_dir = tmp
            .path()
            .join(".librevault")
            .join("trash")
            .join("sub")
            .join("note.md");
        assert!(fs::read_dir(&trash_dir).unwrap().next().is_some());
    }

    #[test]
    fn trash_archive_multiple_versions() {
        let tmp = TempDir::new().unwrap();
        let archiver = Archiver::new(
            tmp.path().to_owned(),
            ArchivePolicy::Trash { max_age_days: 0 },
        );

        // Archive the same filename twice (contents differ).
        for content in [b"v1" as &[u8], b"v2"] {
            let file = make_file(tmp.path(), "file.txt", content);
            archiver.archive(&file).unwrap();
        }

        let trash_dir = tmp
            .path()
            .join(".librevault")
            .join("trash")
            .join("file.txt");
        let count = fs::read_dir(&trash_dir).unwrap().flatten().count();
        assert_eq!(count, 2, "both versions should be in the trash");
    }

    #[test]
    fn timestamp_archive_renames_in_place() {
        let tmp = TempDir::new().unwrap();
        let file = make_file(tmp.path(), "report.txt", b"content");
        let archiver = Archiver::new(
            tmp.path().to_owned(),
            ArchivePolicy::Timestamp { max_versions: 0 },
        );
        archiver.archive(&file).unwrap();
        assert!(!file.exists());

        // A single file matching the pattern should exist in the same dir.
        let versioned: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with("report.") && name.ends_with(".txt")
            })
            .collect();
        assert_eq!(versioned.len(), 1);
        let name = versioned[0].file_name().to_string_lossy().into_owned();
        // Expect: report.<ts>.txt  where <ts> is 15 chars YYYYMMDDTHHmmss
        let mid = name.strip_prefix("report.").unwrap().strip_suffix(".txt").unwrap();
        assert!(is_timestamp_segment(mid), "middle segment {mid:?} should be a timestamp");
        assert_eq!(fs::read(versioned[0].path()).unwrap(), b"content");
    }

    #[test]
    fn timestamp_archive_no_extension() {
        let tmp = TempDir::new().unwrap();
        let file = make_file(tmp.path(), "Makefile", b"build");
        let archiver = Archiver::new(
            tmp.path().to_owned(),
            ArchivePolicy::Timestamp { max_versions: 0 },
        );
        archiver.archive(&file).unwrap();
        assert!(!file.exists());

        let versioned: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("Makefile."))
            .collect();
        assert_eq!(versioned.len(), 1);
    }

    #[test]
    fn timestamp_archive_max_versions_trims_oldest() {
        let tmp = TempDir::new().unwrap();
        let archiver = Archiver::new(
            tmp.path().to_owned(),
            ArchivePolicy::Timestamp { max_versions: 2 },
        );

        // Pre-plant two old timestamped versions with ancient timestamps.
        for ts in ["19700101T000000", "19800101T000000"] {
            fs::write(tmp.path().join(format!("log.{ts}.txt")), ts).unwrap();
        }

        // Archive a third; cleanup should remove the oldest, leaving 2 total.
        let file = make_file(tmp.path(), "log.txt", b"new");
        archiver.archive(&file).unwrap();

        let count = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("log.") && n.ends_with(".txt")
            })
            .count();
        assert_eq!(count, 2, "should keep exactly max_versions=2 copies");
    }

    #[test]
    fn days_to_ymd_epoch() {
        assert_eq!(days_to_ymd(0), (1970, 1, 1));
    }

    #[test]
    fn days_to_ymd_known_date() {
        // 2024-03-15 = 19797 days since epoch
        assert_eq!(days_to_ymd(19797), (2024, 3, 15));
    }
}
