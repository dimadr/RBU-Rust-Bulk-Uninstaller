//! Applying a verified update to the running copy.

use rbu_core::update::AssetKind;
use rbu_win32::UpdateLaunchError;

use super::PreparedUpdate;

/// Start the update that replaces this copy.
///
/// The caller must flush state and exit afterwards: the installer replaces the
/// binaries it owns, and the portable helper waits for this process to end
/// before it copies over locked executables.
pub fn apply_update(prepared: &PreparedUpdate, elevated: bool) -> Result<(), String> {
    match prepared.plan.kind {
        AssetKind::Installer => launch_installer(prepared, elevated),
        AssetKind::Portable => launch_portable(prepared, elevated),
    }
}

/// Wording for a failed handoff. A dismissed UAC prompt is a retryable state, not
/// a dead end, so it says so explicitly.
pub(crate) fn launch_error_message(error: UpdateLaunchError) -> String {
    match error {
        UpdateLaunchError::Cancelled => {
            "Administrator approval was cancelled. Choose Retry to install the update.".to_owned()
        }
        UpdateLaunchError::Failed(message) => message,
    }
}

fn launch_installer(prepared: &PreparedUpdate, elevated: bool) -> Result<(), String> {
    // rbu-win32 owns the decision: an all-users update from an unelevated process
    // goes through ShellExecuteExW + `runas` so Windows raises the UAC prompt
    // instead of CreateProcess failing with ERROR_ELEVATION_REQUIRED.
    rbu_win32::launch_installer_checked(&prepared.payload, prepared.scope, elevated)
        .map(drop)
        .map_err(launch_error_message)
}

fn launch_portable(prepared: &PreparedUpdate, elevated: bool) -> Result<(), String> {
    if prepared.scope == rbu_core::update::InstallScope::Machine && !elevated {
        return Err(
            "This copy lives under Program Files. Restart RBU as administrator to update it."
                .to_owned(),
        );
    }
    let gui = prepared.target_dir.join("rbu-gui.exe");
    // The helper is a copy of this binary that waits for this process to exit,
    // verifies the archive again from a folder nobody else can write to, and
    // only then replaces files. On error `PreparedUpdate` stays with the
    // caller for a retry; on success the helper removes the staging folder.
    rbu_win32::prepare_portable_swap(
        &prepared.payload,
        &prepared.digest,
        &prepared.target_dir,
        Some(&gui),
        vec![prepared.temp_dir.clone()],
        elevated,
    )
    .map_err(|error| format!("could not stage the file update: {error}"))?
    .launch()
    .map_err(|error| format!("could not start the file update: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::update::{Arch, ReleaseAsset};
    use rbu_win32::UpdateLaunchError;
    use std::path::PathBuf;

    #[test]
    fn a_cancelled_prompt_is_retryable_not_fatal() {
        let message = launch_error_message(UpdateLaunchError::Cancelled);
        assert!(message.contains("cancelled"));
        assert!(
            message.contains("Retry"),
            "the update modal must offer a retry: {message}"
        );
    }

    #[test]
    fn other_failures_keep_their_detail() {
        assert_eq!(
            launch_error_message(UpdateLaunchError::Failed("could not start".into())),
            "could not start"
        );
    }

    fn prepared(scope: rbu_core::update::InstallScope) -> PreparedUpdate {
        PreparedUpdate {
            plan: rbu_core::update::UpdatePlan {
                version: "0.5.0".into(),
                arch: Arch::X86_64,
                kind: AssetKind::Portable,
                download: ReleaseAsset {
                    name: "rbu.zip".into(),
                    browser_download_url: "https://example.invalid/rbu.zip".into(),
                },
                checksums: ReleaseAsset {
                    name: "SHA256SUMS.txt".into(),
                    browser_download_url: "https://example.invalid/SHA256SUMS.txt".into(),
                },
            },
            scope,
            target_dir: PathBuf::from(r"C:\RBU"),
            temp_dir: PathBuf::from(r"C:\Temp\rbu-update"),
            payload: PathBuf::from(r"C:\Temp\rbu-update\rbu.zip"),
            digest: "0".repeat(64),
        }
    }

    #[test]
    fn an_all_users_copy_needs_elevation_before_anything_is_staged() {
        let error = launch_portable(&prepared(rbu_core::update::InstallScope::Machine), false)
            .expect_err("unelevated machine-scope update must stop here");
        assert!(error.contains("Program Files"), "{error}");
    }
}
