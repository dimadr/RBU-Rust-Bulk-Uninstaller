//! Reboot-scheduled deletion is switched off.
//!
//! `MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT)` writes a path
//! string into the kernel's pending-rename list, which is replayed at boot
//! under `SYSTEM` with nobody watching. Between the request and the reboot
//! anything on that path can be replaced — a junction where a folder was —
//! and the delete then lands on whatever is there, with no object identity to
//! check against. Until a mechanism exists that can bind an entry to the
//! object it was meant for, [`Win32RebootDeleter`] refuses every request.

use std::path::Path;

use rbu_core::ports::{RebootDeleteError, RebootDeleter};

/// Refuses every request; kept so callers have one platform object to build.
#[derive(Debug, Clone, Copy, Default)]
pub struct Win32RebootDeleter;

impl Win32RebootDeleter {
    pub fn new() -> Self {
        Self
    }
}

impl RebootDeleter for Win32RebootDeleter {
    fn schedule(&self, path: &Path) -> Result<(), RebootDeleteError> {
        Err(RebootDeleteError::disabled(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::ports::RebootDeleteErrorKind;

    #[test]
    fn every_path_is_refused_as_disabled_and_nothing_is_queued() {
        let temp = tempfile::TempDir::new().expect("temp dir");
        let file = temp.path().join("locked.dll");
        std::fs::write(&file, b"dll").expect("write fixture");

        let error = Win32RebootDeleter::new()
            .schedule(&file)
            .expect_err("reboot deletion is switched off");
        assert_eq!(error.kind, RebootDeleteErrorKind::Disabled);
        assert!(!error.is_elevation_required());
        assert_eq!(std::fs::read(&file).expect("file untouched"), b"dll");
    }

    #[test]
    fn a_relative_path_is_refused_too_without_being_touched() {
        let error = Win32RebootDeleter::new()
            .schedule(Path::new(r"relative\file.exe"))
            .expect_err("nothing is queued, whatever the path");
        assert_eq!(error.kind, RebootDeleteErrorKind::Disabled);
    }
}
