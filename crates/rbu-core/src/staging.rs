//! Private per-user staging for elevated handoffs and updater helpers.
//!
//! `%TEMP%` is shared with every process on the machine, so a predictable file
//! there can be pre-created, or replaced by a symlink, before RBU writes it.
//! Everything RBU stages lives under `%LOCALAPPDATA%\rbu` instead, and every
//! staged file is opened with `create_new`, which fails on an existing path
//! rather than following or truncating it.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// How many random names to try before giving up on a collision.
const CREATE_ATTEMPTS: u32 = 16;

/// `%LOCALAPPDATA%\rbu\staging`, private to this user.
pub fn staging_root() -> Option<PathBuf> {
    crate::paths::rbu_local_dir().map(|root| root.join("staging"))
}

/// `<prefix>-<unix seconds>-<token>`: the name of one per-operation folder.
///
/// Seconds alone do not make the name unique: two runs in the same second, or
/// a clock that stepped back, would build the same path and overwrite each
/// other's backup. The token is unguessable and never repeats, while the
/// timestamp keeps the folders readable and sorted.
pub fn run_directory_name(prefix: &str, unix_seconds: u64) -> String {
    format!("{prefix}-{unix_seconds}-{}", unique_token())
}

/// `%LOCALAPPDATA%\rbu\backups\<prefix>-<unix seconds>-<token>`.
pub fn backup_run_directory_at(local_appdata: &Path, prefix: &str, unix_seconds: u64) -> PathBuf {
    local_appdata
        .join("rbu")
        .join("backups")
        .join(run_directory_name(prefix, unix_seconds))
}

/// [`backup_run_directory_at`] for the current time.
pub fn backup_run_directory(local_appdata: &Path, prefix: &str) -> PathBuf {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    backup_run_directory_at(local_appdata, prefix, seconds)
}

/// Create and write a brand-new file whose name cannot be guessed in advance.
///
/// Returns the path of the file that was actually created. A name that already
/// exists — including a symlink squatting on it — is skipped, never followed.
pub fn write_new_staged_file(
    dir: &Path,
    prefix: &str,
    suffix: &str,
    contents: &[u8],
) -> io::Result<PathBuf> {
    write_new_staged_file_with(dir, prefix, suffix, contents, &mut |_| unique_token())
}

fn write_new_staged_file_with(
    dir: &Path,
    prefix: &str,
    suffix: &str,
    contents: &[u8],
    token: &mut dyn FnMut(u32) -> String,
) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    for attempt in 0..CREATE_ATTEMPTS {
        let path = dir.join(format!("{prefix}-{}{suffix}", token(attempt)));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(contents)?;
                file.flush()?;
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a unique staging file name",
    ))
}

/// Create a fresh directory under `parent` with an unguessable name.
pub fn create_staged_dir(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(parent)?;
    for _ in 0..CREATE_ATTEMPTS {
        let path = parent.join(format!("{prefix}-{}", unique_token()));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not reserve a unique staging directory",
    ))
}

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// A per-process random token: OS-seeded hasher keys plus a counter.
pub fn unique_token() -> String {
    use std::hash::{BuildHasher, Hasher};

    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(SEQUENCE.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    if let Ok(elapsed) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.write_u128(elapsed.as_nanos());
    }
    format!("{:016x}", hasher.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_staging_root_lives_under_local_appdata_not_temp() {
        let Some(root) = staging_root() else {
            return; // LOCALAPPDATA is unset outside a normal Windows session.
        };
        assert!(
            root.ends_with(Path::new("rbu").join("staging")),
            "unexpected staging root {}",
            root.display()
        );
        assert!(
            !root.starts_with(std::env::temp_dir()),
            "staging must not sit in the machine-shared temp directory"
        );
    }

    #[test]
    fn staged_files_get_distinct_names_and_contents() {
        let dir = tempfile::tempdir().unwrap();
        let first = write_new_staged_file(dir.path(), "restart", ".json", b"one").unwrap();
        let second = write_new_staged_file(dir.path(), "restart", ".json", b"two").unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read(&first).unwrap(), b"one");
        assert_eq!(fs::read(&second).unwrap(), b"two");
    }

    #[test]
    fn a_precreated_name_is_skipped_without_touching_the_squatter() {
        let dir = tempfile::tempdir().unwrap();
        let squatted = dir.path().join("apply-0000.ps1");
        fs::write(&squatted, b"squatter").unwrap();

        let mut names = ["0000", "0000", "beef"].into_iter();
        let path = write_new_staged_file_with(dir.path(), "apply", ".ps1", b"payload", &mut |_| {
            names.next().unwrap_or("beef").to_owned()
        })
        .unwrap();

        assert_eq!(path.file_name().unwrap(), "apply-beef.ps1");
        assert_eq!(fs::read(&squatted).unwrap(), b"squatter");
        assert_eq!(fs::read(&path).unwrap(), b"payload");
    }

    #[test]
    fn repeated_collisions_are_reported_instead_of_retried_forever() {
        let dir = tempfile::tempdir().unwrap();
        let squatted = dir.path().join("apply-same.ps1");
        fs::write(&squatted, b"squatter").unwrap();

        let error =
            write_new_staged_file_with(dir.path(), "apply", ".ps1", b"x", &mut |_| "same".into())
                .expect_err("every attempt collides");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&squatted).unwrap(), b"squatter");
    }

    #[test]
    fn staged_directories_are_fresh_each_time() {
        let dir = tempfile::tempdir().unwrap();
        let first = create_staged_dir(dir.path(), "update").unwrap();
        let second = create_staged_dir(dir.path(), "update").unwrap();
        assert_ne!(first, second);
        assert!(first.is_dir() && second.is_dir());
    }

    #[test]
    fn backup_run_directories_never_collide_for_the_same_second() {
        let root = Path::new(r"C:\Users\demo\AppData\Local");
        // A fixed clock: two runs in one second must still get two folders.
        let first = backup_run_directory_at(root, "uninstall", 1_700_000_000);
        let second = backup_run_directory_at(root, "uninstall", 1_700_000_000);
        assert_ne!(first, second);
        for path in [&first, &second] {
            assert_eq!(
                path.parent(),
                Some(root.join("rbu").join("backups").as_path())
            );
            let name = path.file_name().unwrap().to_string_lossy();
            assert!(name.starts_with("uninstall-1700000000-"), "{name}");
        }
        // A clock that stepped back reuses the second, never the folder.
        assert_ne!(
            backup_run_directory_at(root, "uninstall", 1_600_000_000),
            first
        );
    }

    #[cfg(windows)]
    #[test]
    fn refuses_a_precreated_symlink() {
        use std::os::windows::fs::symlink_file;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        fs::write(&target, b"original").unwrap();
        let link = dir.path().join("apply-feed.ps1");
        if symlink_file(&target, &link).is_err() {
            // Developer Mode is off; the file-squatter test covers the same path.
            return;
        }

        let error =
            write_new_staged_file_with(dir.path(), "apply", ".ps1", b"payload", &mut |_| {
                "feed".into()
            })
            .expect_err("a symlink must not be followed");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }
}
