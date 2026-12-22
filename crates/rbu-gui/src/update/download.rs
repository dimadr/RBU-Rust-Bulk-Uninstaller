//! Streaming download with the mandatory SHA-256 gate.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rbu_core::update::{
    expected_digest, parse_checksums, select_assets, sha256_file, InstallScope, UpdatePlan,
};
use rbu_win32::http::{http_download_with_progress, http_get, DownloadError};
use rbu_win32::StagingGuard;

use super::{current_version, UpdateInfo, UpdateTarget};

/// A release check caps the manifest; a checksum file is never large.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);
/// An installer or portable archive is capped so a broken server cannot fill the disk.
const MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug)]
pub enum PrepareError {
    /// The user asked to stop; nothing was verified or kept.
    Cancelled,
    Failed(String),
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(f, "Update cancelled"),
            Self::Failed(message) => write!(f, "{message}"),
        }
    }
}

/// A verified download that is ready to be applied.
#[derive(Clone, Debug)]
pub struct PreparedUpdate {
    pub plan: UpdatePlan,
    pub scope: InstallScope,
    pub target_dir: PathBuf,
    pub temp_dir: PathBuf,
    /// Verified installer or portable archive.
    pub payload: PathBuf,
    /// The SHA-256 the archive was verified against, for the swap helper to
    /// verify it a second time from the folder it copies it to.
    pub digest: String,
}

/// Download, checksum and stage the release asset for this copy.
///
/// Runs off the UI thread. Emits throttled byte progress through `progress`,
/// honours `cancel` between chunks, and leaves no unverified file behind.
pub fn prepare(
    info: &UpdateInfo,
    target: &UpdateTarget,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64, u64),
) -> Result<PreparedUpdate, PrepareError> {
    let version = info.latest.to_string();
    let plan = plan_for(info, target, &version)?;
    let file_name = asset_file_name(&plan)?;

    // Staging lives under %LOCALAPPDATA%\rbu, not the machine-shared %TEMP%,
    // and the folder name carries a per-call token so a squatter cannot
    // pre-create it (or a junction) ahead of the download.
    let staging_root = rbu_core::staging::staging_root()
        .ok_or_else(|| failed("could not resolve %LOCALAPPDATA% for update staging"))?;
    let temp_dir =
        rbu_core::staging::create_staged_dir(&staging_root, &format!("rbu-update-{version}"))
            .map_err(|error| {
                failed(format!(
                    "could not create the update staging folder: {error}"
                ))
            })?;
    // From here every `?`/early return drops the guard and removes the
    // staging directory; only the verified success path below disarms it.
    let staging_guard = StagingGuard::new(temp_dir.clone());

    let payload = temp_dir.join(&file_name);
    download_file(
        &plan.download.browser_download_url,
        &payload,
        cancel,
        &mut progress,
    )?;
    ensure_not_cancelled(cancel, &payload)?;

    // Any unverified byte is deleted, including the manifest being unusable:
    // returning the error drops `staging_guard`, which removes `temp_dir`.
    let digest = verify_download(&plan, &payload, &file_name)?;
    ensure_not_cancelled(cancel, &payload)?;

    staging_guard.keep();
    Ok(PreparedUpdate {
        plan,
        scope: target.scope,
        target_dir: target.dir.clone(),
        temp_dir,
        payload,
        digest,
    })
}

fn plan_for(
    info: &UpdateInfo,
    target: &UpdateTarget,
    version: &str,
) -> Result<UpdatePlan, PrepareError> {
    select_assets(&info.assets, version, target.arch, target.mode.asset_kind())
        .map_err(|error| failed(error.to_string()))
}

/// The asset name is used as a file name, so it must not carry a path.
fn asset_file_name(plan: &UpdatePlan) -> Result<String, PrepareError> {
    let name = plan.download.name.as_str();
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(char::is_control)
    {
        return Err(failed(format!("unexpected asset name {name:?}")));
    }
    Ok(name.to_owned())
}

fn verify_download(
    plan: &UpdatePlan,
    payload: &Path,
    file_name: &str,
) -> Result<String, PrepareError> {
    let expected = expected_digest_from(plan, file_name)?;
    let actual = sha256_file(payload)
        .map_err(|error| failed(format!("could not hash {}: {error}", payload.display())))?;
    verify_hashed(payload, file_name, &expected, &actual)?;
    Ok(actual.to_ascii_lowercase())
}

fn expected_digest_from(plan: &UpdatePlan, file_name: &str) -> Result<String, PrepareError> {
    let user_agent = format!("RBU/{}", current_version());
    let manifest_bytes = http_get(
        &plan.checksums.browser_download_url,
        &user_agent,
        DOWNLOAD_TIMEOUT,
        MAX_MANIFEST_BYTES,
    )
    .map_err(|error| failed(format!("could not download SHA256SUMS.txt: {error}")))?;
    let manifest = String::from_utf8(manifest_bytes)
        .map_err(|error| failed(format!("could not read SHA256SUMS.txt: {error}")))?;
    let entries = parse_checksums(&manifest);
    expected_digest(&entries, file_name)
        .map(str::to_owned)
        .ok_or_else(|| {
            failed(format!(
                "SHA256SUMS.txt does not list {file_name}; refusing to install an unverified download"
            ))
        })
}

fn download_file(
    url: &str,
    path: &Path,
    cancel: &AtomicBool,
    progress: &mut impl FnMut(u64, u64),
) -> Result<u64, PrepareError> {
    let mut total = 0u64;
    let mut last_emit = Instant::now();
    let written = http_download_with_progress(
        url,
        path,
        &format!("RBU/{}", current_version()),
        DOWNLOAD_TIMEOUT,
        MAX_ASSET_BYTES,
        || cancel.load(Ordering::Relaxed),
        |downloaded, reported_total| {
            total = reported_total;
            if downloaded == 0 {
                last_emit = Instant::now();
                progress(0, total);
            } else if last_emit.elapsed() >= PROGRESS_INTERVAL {
                last_emit = Instant::now();
                progress(downloaded, total);
            }
        },
    )
    .map_err(|error| match error {
        DownloadError::Cancelled => PrepareError::Cancelled,
        DownloadError::Win32(error) => failed(format!("download failed: {error}")),
    })?;
    // Final tick also tells the UI the download stage is over.
    progress(written, total);
    Ok(written)
}

fn ensure_not_cancelled(cancel: &AtomicBool, path: &Path) -> Result<(), PrepareError> {
    if !cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    let _ = fs::remove_file(path);
    Err(PrepareError::Cancelled)
}

/// Compare the expected digest against one computed from the file on disk.
fn verify_hashed(
    path: &Path,
    file_name: &str,
    expected: &str,
    actual: &str,
) -> Result<(), PrepareError> {
    if actual == expected {
        return Ok(());
    }
    let _ = fs::remove_file(path);
    Err(failed(format!(
        "SHA-256 mismatch for {file_name}: expected {expected}, got {actual}. \
         The download was deleted and nothing was installed."
    )))
}

fn failed(message: impl Into<String>) -> PrepareError {
    PrepareError::Failed(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_asset_names_that_carry_a_path() {
        let plan = |name: &str| UpdatePlan {
            version: "0.4.0".to_owned(),
            arch: rbu_core::update::Arch::X86_64,
            kind: rbu_core::update::AssetKind::Installer,
            download: rbu_core::update::ReleaseAsset {
                name: name.to_owned(),
                browser_download_url: "https://github.com/5wi5wi/rbu/releases/download/v0.4.0/x"
                    .to_owned(),
            },
            checksums: rbu_core::update::ReleaseAsset {
                name: "SHA256SUMS.txt".to_owned(),
                browser_download_url:
                    "https://github.com/5wi5wi/rbu/releases/download/v0.4.0/SHA256SUMS.txt"
                        .to_owned(),
            },
        };
        assert!(asset_file_name(&plan("rbu-0.4.0-x86_64-setup.exe")).is_ok());
        for name in [
            "../../evil.exe",
            "sub/evil.exe",
            "sub\\evil.exe",
            "",
            "evil\0.exe",
        ] {
            assert!(asset_file_name(&plan(name)).is_err(), "accepted {name:?}");
        }
    }

    #[test]
    fn cancelled_downloads_report_as_cancelled() {
        let cancel = AtomicBool::new(true);
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("partial.bin");
        std::fs::write(&path, b"partial").expect("write partial");
        assert!(matches!(
            ensure_not_cancelled(&cancel, &path),
            Err(PrepareError::Cancelled)
        ));
        assert!(!path.exists(), "cancelled download must be deleted");
    }

    #[test]
    fn matching_digest_passes_and_a_mismatch_deletes_the_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("rbu.zip");
        std::fs::write(&path, b"release bytes").expect("write payload");
        let expected = sha256_file(&path).expect("digest");

        verify_hashed(&path, "rbu.zip", &expected, &expected).expect("matching digest");
        assert!(path.exists(), "a verified file must stay");

        let error =
            verify_hashed(&path, "rbu.zip", &"0".repeat(64), &expected).expect_err("mismatch");
        assert!(
            matches!(&error, PrepareError::Failed(message) if message.contains("SHA-256 mismatch"))
        );
        assert!(!path.exists(), "an unverified file must be deleted");
    }

    #[test]
    fn staging_guard_removes_its_directory_on_drop() {
        let dir = tempfile::tempdir().expect("temp dir");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).expect("staging dir");

        {
            let _guard = StagingGuard::new(staging.clone());
            assert!(staging.exists());
        }

        assert!(
            !staging.exists(),
            "an armed guard must remove its directory"
        );
    }

    #[test]
    fn kept_staging_guard_leaves_its_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).expect("staging dir");

        StagingGuard::new(staging.clone()).keep();

        assert!(staging.exists(), "a kept guard must leave its directory");
    }

    #[test]
    fn cancellation_flow_removes_the_staging_directory() {
        let dir = tempfile::tempdir().expect("temp dir");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).expect("staging dir");

        let result = (|| -> Result<(), PrepareError> {
            let _guard = StagingGuard::new(staging.clone());
            let cancel = AtomicBool::new(true);
            ensure_not_cancelled(&cancel, &staging.join("payload.bin"))?;
            Ok(())
        })();

        assert!(matches!(result, Err(PrepareError::Cancelled)));
        assert!(!staging.exists(), "a cancelled flow must remove staging");
    }
}
