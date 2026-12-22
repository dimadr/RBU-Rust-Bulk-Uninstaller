//! Update checking and the verified in-app update flow.

mod apply;
mod download;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

use rbu_core::update::{
    detect_install_mode, detect_scope, parse_latest_release, valid_release_url, Arch, InstallMode,
    InstallScope, RELEASE_API_URL,
};
pub use rbu_core::update::{UpdateInfo, Version};

pub use apply::apply_update;
pub use download::{prepare, PrepareError, PreparedUpdate};

const MAX_BODY_BYTES: u64 = 512 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);

/// Where this copy lives, which decides what an update replaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateTarget {
    pub arch: Arch,
    pub mode: InstallMode,
    pub scope: InstallScope,
    pub dir: PathBuf,
}

impl UpdateTarget {
    /// Short label for the modal, e.g. `Installer (x64)`.
    pub fn label(&self) -> String {
        format!(
            "{} ({})",
            match self.mode {
                InstallMode::Installed => "Installer",
                InstallMode::Portable => "Portable",
            },
            match self.arch {
                Arch::X86_64 => "x64",
                Arch::Aarch64 => "ARM64",
            }
        )
    }
}

/// Detect architecture, install mode and install scope of this copy.
pub fn detect_target() -> Result<UpdateTarget, String> {
    let exe = std::env::current_exe()
        .map_err(|error| format!("could not locate rbu-gui.exe: {error}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "rbu-gui.exe has no parent folder".to_owned())?
        .to_path_buf();
    let arch = Arch::detect().map_err(|error| error.to_string())?;
    let mode = detect_install_mode(&dir);
    let roots: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    let root_refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    let scope = detect_scope(&dir, &root_refs);
    Ok(UpdateTarget {
        arch,
        mode,
        scope,
        dir,
    })
}

pub fn current_version() -> Version {
    #[cfg(debug_assertions)]
    if let Some(overridden) = std::env::var("RBU_TEST_CURRENT_VERSION")
        .ok()
        .and_then(|raw| Version::parse(&raw))
    {
        return overridden;
    }
    Version::parse(env!("CARGO_PKG_VERSION")).expect("rbu-gui version is valid SemVer")
}

/// `Ok(None)` means the feed is fine and this copy is current. Anything
/// else is an error the user gets to see: a feed that cannot be read, or
/// one that does not describe a stable release, must not pass for "up to date".
fn check(current: Version) -> Result<Option<UpdateInfo>, String> {
    let user_agent = format!("RBU/{current}");
    let body = rbu_win32::http::http_get(RELEASE_API_URL, &user_agent, TIMEOUT, MAX_BODY_BYTES)
        .map_err(|error| format!("could not reach the release feed: {error}"))?;
    let body = String::from_utf8(body)
        .map_err(|error| format!("the release feed was not valid UTF-8: {error}"))?;
    parse_latest_release(&body, current).map_err(|error| error.to_string())
}

/// What the background check came back with.
#[derive(Debug, Clone)]
pub enum UpdateCheck {
    Available(UpdateInfo),
    /// The feed could not be read or does not describe a trustworthy stable
    /// release. It is shown rather than swallowed, so a missing update notice
    /// is never mistaken for being up to date.
    Failed(String),
}

pub fn spawn_check(ctx: egui::Context) -> Receiver<UpdateCheck> {
    let (tx, rx) = channel();
    let current = current_version();
    std::thread::spawn(move || {
        let outcome = match check(current) {
            Ok(Some(info)) => UpdateCheck::Available(info),
            Ok(None) => return,
            Err(message) => {
                tracing::debug!("update check failed: {message}");
                UpdateCheck::Failed(message)
            }
        };
        if tx.send(outcome).is_ok() {
            ctx.request_repaint();
        }
    });
    rx
}

/// A note about the last portable update, shown once on the first frame.
static SWAP_NOTE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub(crate) fn stash_swap_note(message: String) {
    *SWAP_NOTE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(message);
}

pub(crate) fn take_swap_note() -> Option<String> {
    SWAP_NOTE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
}

pub fn open_release(ctx: &egui::Context, url: &str) {
    if !valid_release_url(url) {
        tracing::debug!("refusing to open invalid release URL");
        return;
    }
    ctx.open_url(egui::OpenUrl::new_tab(url));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_labels_name_the_install_mode_and_architecture() {
        let target = |mode, arch| UpdateTarget {
            arch,
            mode,
            scope: InstallScope::PerUser,
            dir: PathBuf::from(r"C:\RBU"),
        };
        assert_eq!(
            target(InstallMode::Installed, Arch::X86_64).label(),
            "Installer (x64)"
        );
        assert_eq!(
            target(InstallMode::Portable, Arch::Aarch64).label(),
            "Portable (ARM64)"
        );
    }
}
