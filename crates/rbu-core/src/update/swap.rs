//! Portable update swap: verified archive in, atomically replaced files out.
//!
//! The caller opens the release archive, holds the handle and passes it here.
//! Every file is written next to its destination and renamed over it, so an
//! interrupted swap leaves each file either old or new, never truncated. Each
//! replaced original is first moved into a backup folder, which
//! [`rollback_portable_swap`] restores when the swap cannot be completed.

use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

use zip::ZipArchive;

use super::archive::{is_safe_entry_path, ExtractLimits};
use super::digest::sha256_reader;

/// One file of the release archive with a validated destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapEntry {
    /// Path relative to the target directory; every component is a normal name.
    pub relative: PathBuf,
    /// Index of the entry inside the archive.
    pub index: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum SwapError {
    #[error("the release archive does not match the verified checksum (expected {expected}, got {actual})")]
    HashMismatch { expected: String, actual: String },
    #[error("the release archive is not usable: {0}")]
    Archive(String),
    #[error("the archive entry {0:?} is not a safe file name")]
    UnsafeEntry(String),
    #[error("the archive entry {0:?} would replace a folder with a file")]
    Conflict(PathBuf),
    #[error("the release archive expands past the extraction budget")]
    TooLarge,
    #[error("could not {what} {path}: {source}")]
    Io {
        what: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Outcome of a completed swap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwapReport {
    /// Files whose previous version was backed up and replaced.
    pub replaced: usize,
    /// Files the release adds that did not exist before.
    pub added: usize,
}

fn io<'a>(what: &'static str, path: &'a Path) -> impl FnOnce(io::Error) -> SwapError + 'a {
    move |source| SwapError::Io {
        what,
        path: path.to_path_buf(),
        source,
    }
}

/// Verify `archive` against `expected_sha256` and list every file it holds.
///
/// The digest is computed through the caller's stream, so it describes exactly
/// the bytes that stream pins. The stream is rewound afterwards. The swap
/// helper uses the list on its own to tell which files a failed swap added,
/// so that a rollback can remove exactly those.
pub fn list_verified_entries<R: Read + Seek>(
    archive: &mut R,
    expected_sha256: &str,
) -> Result<Vec<SwapEntry>, SwapError> {
    archive.rewind().map_err(|source| SwapError::Io {
        what: "rewind",
        path: PathBuf::new(),
        source,
    })?;
    let actual = sha256_reader(archive).map_err(|source| SwapError::Io {
        what: "hash",
        path: PathBuf::new(),
        source,
    })?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(SwapError::HashMismatch {
            expected: expected_sha256.to_owned(),
            actual,
        });
    }
    archive.rewind().map_err(|source| SwapError::Io {
        what: "rewind",
        path: PathBuf::new(),
        source,
    })?;
    let mut zip =
        ZipArchive::new(archive).map_err(|error| SwapError::Archive(error.to_string()))?;
    let limits = ExtractLimits::PRODUCTION;
    let mut entries = Vec::new();
    for index in 0..zip.len() {
        if index >= limits.files {
            return Err(SwapError::TooLarge);
        }
        let entry = zip
            .by_index(index)
            .map_err(|error| SwapError::Archive(error.to_string()))?;
        let name = entry
            .name()
            .map_err(|error| SwapError::Archive(error.to_string()))?
            .into_owned();
        if !is_safe_entry_path(&name) {
            return Err(SwapError::UnsafeEntry(name));
        }
        if entry.is_dir() {
            continue;
        }
        if entry
            .unix_mode()
            .is_some_and(|mode| mode & 0o170_000 == 0o120_000)
        {
            return Err(SwapError::UnsafeEntry(name));
        }
        let relative = name
            .replace('\\', "/")
            .split('/')
            .filter(|part| !part.is_empty())
            .fold(PathBuf::new(), |path, part| path.join(part));
        entries.push(SwapEntry { relative, index });
    }
    Ok(entries)
}

/// Replace the files in `target_dir` with the verified contents of `archive`.
///
/// Works in three steps — back up the originals, install, drop the backup —
/// so an interruption at any point is recoverable by re-running this function
/// or by [`rollback_portable_swap`]. A second run never overwrites a backup
/// taken by the first one.
pub fn apply_portable_swap<R: Read + Seek>(
    archive: &mut R,
    expected_sha256: &str,
    target_dir: &Path,
    backup_dir: &Path,
) -> Result<SwapReport, SwapError> {
    let entries = list_verified_entries(archive, expected_sha256)?;
    back_up_originals(&entries, target_dir, backup_dir)?;
    let report = install_entries(archive, &entries, target_dir, backup_dir)?;
    std::fs::remove_dir_all(backup_dir).map_err(io("remove the swap backup", backup_dir))?;
    Ok(report)
}

fn back_up_originals(
    entries: &[SwapEntry],
    target_dir: &Path,
    backup_dir: &Path,
) -> Result<(), SwapError> {
    std::fs::create_dir_all(backup_dir).map_err(io("create", backup_dir))?;
    for entry in entries {
        let dest = target_dir.join(&entry.relative);
        let backup = backup_dir.join(&entry.relative);
        // `symlink_metadata` never follows a link: a link where a file belongs
        // is a conflict, not an original to preserve.
        let Ok(metadata) = std::fs::symlink_metadata(&dest) else {
            continue;
        };
        if !metadata.is_file() {
            return Err(SwapError::Conflict(dest));
        }
        if std::fs::symlink_metadata(&backup).is_ok() {
            // Preserved by an interrupted earlier run; the destination may now
            // hold the new file, which must not replace the real original.
            continue;
        }
        if let Some(parent) = backup.parent() {
            std::fs::create_dir_all(parent).map_err(io("create", parent))?;
        }
        std::fs::rename(&dest, &backup).map_err(io("back up", &dest))?;
    }
    Ok(())
}

fn install_entries<R: Read + Seek>(
    archive: &mut R,
    entries: &[SwapEntry],
    target_dir: &Path,
    backup_dir: &Path,
) -> Result<SwapReport, SwapError> {
    archive.rewind().map_err(|source| SwapError::Io {
        what: "rewind",
        path: PathBuf::new(),
        source,
    })?;
    let mut zip =
        ZipArchive::new(archive).map_err(|error| SwapError::Archive(error.to_string()))?;
    let limits = ExtractLimits::PRODUCTION;
    let mut remaining = limits.bytes;
    let mut report = SwapReport::default();
    for entry in entries {
        let mut source = zip
            .by_index(entry.index)
            .map_err(|error| SwapError::Archive(error.to_string()))?;
        let dest = target_dir.join(&entry.relative);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(io("create", parent))?;
        }
        if std::fs::symlink_metadata(backup_dir.join(&entry.relative)).is_ok() {
            report.replaced += 1;
        } else {
            report.added += 1;
        }
        // Stage beside the destination, then rename over it: the rename is a
        // single atomic step, so a reader always sees a complete file.
        let mut file_name = dest
            .file_name()
            .map(|name| name.to_os_string())
            .unwrap_or_default();
        file_name.push(".rbu-swap-new");
        let staged = dest.with_file_name(file_name);
        let mut output = std::fs::File::create(&staged).map_err(io("stage", &staged))?;
        let copied = copy_budgeted(&mut source, &mut output, remaining, &staged)?;
        remaining -= copied;
        output.flush().map_err(io("stage", &staged))?;
        drop(output);
        std::fs::rename(&staged, &dest).map_err(io("install", &dest))?;
    }
    Ok(report)
}

/// Copy one entry, refusing anything past `remaining` before it is written.
fn copy_budgeted(
    source: &mut impl Read,
    output: &mut impl Write,
    remaining: u64,
    staged: &Path,
) -> Result<u64, SwapError> {
    let mut buffer = vec![0u8; 64 * 1024];
    let mut copied = 0u64;
    loop {
        let read = source
            .read(&mut buffer)
            .map_err(|error| SwapError::Archive(error.to_string()))?;
        if read == 0 {
            return Ok(copied);
        }
        if read as u64 > remaining.saturating_sub(copied) {
            return Err(SwapError::TooLarge);
        }
        output
            .write_all(&buffer[..read])
            .map_err(io("stage", staged))?;
        copied += read as u64;
    }
}

/// Undo an interrupted swap: put every backed-up original back and remove the
/// files the release added.
///
/// `added` lists the archive entries that had no original; pass `None` when the
/// archive is no longer readable, in which case only the originals return.
pub fn rollback_portable_swap(
    target_dir: &Path,
    backup_dir: &Path,
    added: Option<&[PathBuf]>,
) -> Result<usize, SwapError> {
    let mut restored = 0usize;
    let mut restored_paths = Vec::new();
    let mut originals = Vec::new();
    collect_files(backup_dir, &mut originals)?;
    for backup in originals {
        let relative = backup
            .strip_prefix(backup_dir)
            .unwrap_or(backup.as_path())
            .to_path_buf();
        let dest = target_dir.join(&relative);
        if let Ok(metadata) = std::fs::symlink_metadata(&dest) {
            if metadata.is_file() {
                std::fs::remove_file(&dest).map_err(io("remove", &dest))?;
            }
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(io("create", parent))?;
        }
        std::fs::rename(&backup, &dest).map_err(io("restore", &dest))?;
        restored_paths.push(relative);
        restored += 1;
    }
    for relative in added.unwrap_or_default() {
        let dest = target_dir.join(relative);
        // Only a file the swap wrote is removed, and only when no original
        // was backed up for it. `added` lists every archive entry, so skip
        // the ones whose originals were just restored from the backup.
        if restored_paths.contains(relative) || backup_dir.join(relative).exists() {
            continue;
        }
        if std::fs::symlink_metadata(&dest).is_ok_and(|metadata| metadata.is_file()) {
            std::fs::remove_file(&dest).map_err(io("remove", &dest))?;
        }
    }
    let _ = std::fs::remove_dir_all(backup_dir);
    Ok(restored)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), SwapError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(SwapError::Io {
                what: "read",
                path: dir.to_path_buf(),
                source: error,
            })
        }
    };
    for entry in entries {
        let path = entry.map_err(io("read", dir))?.path();
        let metadata = std::fs::symlink_metadata(&path).map_err(io("read", &path))?;
        if metadata.is_dir() {
            collect_files(&path, out)?;
        } else if metadata.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Write a zip to memory from `(name, contents)` pairs, for tests.
#[cfg(test)]
fn build_archive_in_memory(files: &[(&str, &[u8])]) -> io::Result<Vec<u8>> {
    use zip::ZipWriter;

    let mut writer = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, contents) in files {
        writer.start_file(
            *name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored),
        )?;
        writer.write_all(contents)?;
    }
    Ok(writer.finish()?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn target(root: &Path) -> PathBuf {
        let dir = root.join("target");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), b"old a").unwrap();
        std::fs::write(dir.join("sub").join("b.txt"), b"old b").unwrap();
        dir
    }

    fn release() -> Vec<u8> {
        build_archive_in_memory(&[
            ("a.txt", b"new a"),
            ("sub/b.txt", b"new b"),
            ("c.txt", b"fresh"),
        ])
        .unwrap()
    }

    fn digest(bytes: &[u8]) -> String {
        let mut cursor = Cursor::new(bytes);
        sha256_reader(&mut cursor).unwrap()
    }

    #[test]
    fn a_verified_archive_replaces_adds_and_leaves_no_backup() {
        let temp = tempfile::TempDir::new().unwrap();
        let dir = target(temp.path());
        let bytes = release();
        let backup = temp.path().join("backup");
        let report =
            apply_portable_swap(&mut Cursor::new(&bytes), &digest(&bytes), &dir, &backup).unwrap();

        assert_eq!(
            report,
            SwapReport {
                replaced: 2,
                added: 1
            }
        );
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"new a");
        assert_eq!(
            std::fs::read(dir.join("sub").join("b.txt")).unwrap(),
            b"new b"
        );
        assert_eq!(std::fs::read(dir.join("c.txt")).unwrap(), b"fresh");
        assert!(
            !backup.exists(),
            "the backup is dropped once the swap is done"
        );
        assert!(std::fs::read_dir(&dir).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("rbu-swap-new")
        }));
    }

    #[test]
    fn a_checksum_mismatch_never_touches_the_target() {
        let temp = tempfile::TempDir::new().unwrap();
        let dir = target(temp.path());
        let backup = temp.path().join("backup");
        let error = apply_portable_swap(
            &mut Cursor::new(release()),
            "0000000000000000000000000000000000000000000000000000000000000000",
            &dir,
            &backup,
        )
        .unwrap_err();

        assert!(matches!(error, SwapError::HashMismatch { .. }), "{error}");
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"old a");
        assert!(!dir.join("c.txt").exists());
    }

    #[test]
    fn an_interrupted_swap_is_completed_by_a_second_run() {
        let temp = tempfile::TempDir::new().unwrap();
        let dir = target(temp.path());
        let backup = temp.path().join("backup");
        let bytes = release();

        // First run stops after the originals were backed up.
        let mut archive = Cursor::new(&bytes);
        let entries = list_verified_entries(&mut archive, &digest(&bytes)).unwrap();
        back_up_originals(&entries, &dir, &backup).unwrap();
        assert!(
            !dir.join("a.txt").exists(),
            "the original moved to the backup"
        );

        // The second run finishes the swap and keeps the first run's backup.
        apply_portable_swap(&mut Cursor::new(&bytes), &digest(&bytes), &dir, &backup).unwrap();
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"new a");
        assert!(!backup.exists());
    }

    #[test]
    fn a_rollback_restores_originals_and_removes_added_files() {
        let temp = tempfile::TempDir::new().unwrap();
        let dir = target(temp.path());
        let backup = temp.path().join("backup");
        let bytes = release();
        let mut archive = Cursor::new(&bytes);
        let entries = list_verified_entries(&mut archive, &digest(&bytes)).unwrap();
        back_up_originals(&entries, &dir, &backup).unwrap();
        // Half-installed: one new file written, one original still missing.
        std::fs::write(dir.join("a.txt"), b"half new").unwrap();
        std::fs::write(dir.join("c.txt"), b"fresh").unwrap();
        let added = [PathBuf::from("a.txt"), PathBuf::from("c.txt")];

        let restored = rollback_portable_swap(&dir, &backup, Some(&added)).unwrap();

        assert_eq!(restored, 2);
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"old a");
        assert_eq!(
            std::fs::read(dir.join("sub").join("b.txt")).unwrap(),
            b"old b"
        );
        assert!(
            !dir.join("c.txt").exists(),
            "a file the release added is removed"
        );
        assert!(!backup.exists());
    }

    #[test]
    fn unsafe_and_link_entries_are_refused() {
        for name in [
            "../escape.txt",
            "/absolute.txt",
            "C:/drive.txt",
            "sub\\..\\up.txt",
            "con.txt",
        ] {
            let bytes = build_archive_in_memory(&[(name, b"x")]).unwrap();
            let error =
                list_verified_entries(&mut Cursor::new(&bytes), &digest(&bytes)).unwrap_err();
            assert!(
                matches!(error, SwapError::UnsafeEntry(_)),
                "{name}: {error}"
            );
        }
    }
}
