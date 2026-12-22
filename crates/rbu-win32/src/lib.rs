//! Safe Win32/WinRT adapters for rbu-core ports.
//!
//! Every raw API call lives in this crate. `rbu-core` and the UI crates stay
//! free of `unsafe`.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod appx;
pub mod appx_remover;
pub mod browser;
mod com;
pub mod elevation;
pub mod error;
pub mod file_dialog;
pub mod http;
pub mod icon;
pub mod job;
pub mod known_folders;
pub mod monitor;
pub mod msi;
pub mod process;
pub mod reboot;
pub mod recycle;
pub mod regedit;
pub mod registry;
pub mod restart_manager;
pub mod restore;
pub mod shortcut;
pub mod signature;
pub mod startup;
pub mod update;

mod winrt;

mod notify {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{
        FlashWindowEx, GetForegroundWindow, GetWindowThreadProcessId, FLASHWINFO, FLASHW_TIMERNOFG,
        FLASHW_TRAY, MB_OK,
    };

    /// Which completion cues a finished run should produce.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct NotifyDecision {
        pub flash: bool,
        pub chime: bool,
    }

    /// Decide the completion cues from run outcomes.
    ///
    /// Dry runs and runs that finished nothing stay silent. Failed items are
    /// still completion: they never suppress a requested flash or chime.
    pub fn should_notify(
        dry_run: bool,
        finished_count: usize,
        failed_count: usize,
        flash_enabled: bool,
        chime_enabled: bool,
    ) -> NotifyDecision {
        let _ = failed_count;
        if dry_run || finished_count == 0 {
            NotifyDecision {
                flash: false,
                chime: false,
            }
        } else {
            NotifyDecision {
                flash: flash_enabled,
                chime: chime_enabled,
            }
        }
    }

    // `MessageBeep` ships in user32 but the windows crate places its binding
    // behind `Win32_System_Diagnostics_Debug`, which this crate does not
    // enable. A direct declaration keeps the feature set (and Cargo.toml)
    // untouched. `uType` is a `UINT`; MB_OK is defined as 0.
    #[link(name = "user32")]
    extern "system" {
        fn MessageBeep(u_type: u32) -> i32;
    }

    /// Flash the taskbar button and/or play the standard completion chime.
    ///
    /// A zero `hwnd` skips the flash; the chime is independent of the window.
    /// FFI failures are ignored: notifications never fail a run.
    pub fn notify_uninstall_complete(hwnd: isize, flash: bool, chime: bool) {
        if flash && hwnd != 0 {
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd: HWND(hwnd as *mut std::ffi::c_void),
                dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
                uCount: 1,
                dwTimeout: 0,
            };
            // SAFETY: `info` is a live, stack-allocated FLASHWINFO on a 64-bit
            // aligned boundary; `cbSize` is set from `size_of` so Windows knows
            // the exact layout, and `&info` stays valid for the whole call.
            // `FlashWindowEx` copies the struct and does not retain the pointer.
            // `hwnd` is passed by value as an opaque handle to Windows, which
            // validates it and returns FALSE for a stale/invalid handle; the
            // result is deliberately ignored, so no panic crosses the FFI.
            let _ = unsafe { FlashWindowEx(&info) };
        }

        if chime {
            // SAFETY: `MessageBeep` takes a plain `UINT` (MB_OK == 0) by value,
            // has no pointer arguments or preconditions, and merely returns a
            // BOOL that we ignore. No Rust lifetime or validity invariant can
            // be violated by this call.
            let _ = unsafe { MessageBeep(MB_OK.0) };
        }
    }

    /// Return the foreground window handle as a raw `isize` if it belongs to
    /// this process, otherwise 0.
    ///
    /// Keeps window-handle details inside `rbu-win32`; callers pass the result
    /// to [`notify_uninstall_complete`] without depending on a window crate.
    pub fn current_process_window_handle() -> isize {
        // SAFETY: `GetForegroundWindow` takes no arguments, has no
        // preconditions, returns a borrowed HWND by value, and never retains
        // Rust state; the handle is only read/validated in this call.
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.0.is_null() {
            return 0;
        }
        let mut pid = 0u32;
        // SAFETY: `hwnd` comes from `GetForegroundWindow` and is passed by
        // value; Windows validates it (it may already be stale, in which case
        // the call returns 0). `&mut pid` is a writable u32 living for the
        // duration of the call. The returned thread id is checked before we
        // use `pid`, so an invalid handle yields 0 rather than a bad result.
        let thread_id = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
        // SAFETY: `GetCurrentProcessId` takes no arguments and has no
        // preconditions; it just returns a u32 for this process.
        let current_pid = unsafe { GetCurrentProcessId() };
        if thread_id != 0 && pid == current_pid {
            hwnd.0 as isize
        } else {
            0
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dry_run_suppresses_everything() {
            assert_eq!(
                should_notify(true, 3, 0, true, true),
                NotifyDecision {
                    flash: false,
                    chime: false
                }
            );
        }

        #[test]
        fn zero_finished_suppresses_everything() {
            assert_eq!(
                should_notify(false, 0, 2, true, true),
                NotifyDecision {
                    flash: false,
                    chime: false
                }
            );
        }

        #[test]
        fn flash_only() {
            assert_eq!(
                should_notify(false, 1, 0, true, false),
                NotifyDecision {
                    flash: true,
                    chime: false
                }
            );
        }

        #[test]
        fn chime_only() {
            assert_eq!(
                should_notify(false, 1, 0, false, true),
                NotifyDecision {
                    flash: false,
                    chime: true
                }
            );
        }

        #[test]
        fn both_cues() {
            assert_eq!(
                should_notify(false, 2, 0, true, true),
                NotifyDecision {
                    flash: true,
                    chime: true
                }
            );
        }

        #[test]
        fn failures_still_notify() {
            assert_eq!(
                should_notify(false, 2, 3, true, true),
                NotifyDecision {
                    flash: true,
                    chime: true
                }
            );
        }

        #[test]
        fn disabled_both() {
            assert_eq!(
                should_notify(false, 2, 0, false, false),
                NotifyDecision {
                    flash: false,
                    chime: false
                }
            );
        }

        #[test]
        fn zero_hwnd_and_no_cues_is_a_silent_noop() {
            // No flash (hwnd == 0) and no chime: no sound on the test machine.
            notify_uninstall_complete(0, true, false);
            notify_uninstall_complete(0, false, false);
        }

        #[test]
        fn current_process_window_handle_returns_zero_or_valid_handle() {
            let handle = current_process_window_handle();
            // A handle is either 0 (no foreground window for this process) or
            // a positive pointer-sized value; no invalid state is observable.
            assert!(handle >= 0);
        }
    }
}

pub use notify::{
    current_process_window_handle, notify_uninstall_complete, should_notify, NotifyDecision,
};

pub use appx::Win32AppxPackages;
pub use appx_remover::Win32AppxRemover;
pub use elevation::Win32Elevation;
pub use error::Win32Error;
pub use file_dialog::{save_export_file, ExportFileFormat};
pub use icon::{IconImage, Win32IconExtractor};
pub use known_folders::{desktop_directory, Win32KnownFolders};
pub use monitor::{centered_position, primary_work_area, rect_is_on_any_monitor, ScreenRect};
pub use msi::Win32MsiProducts;
pub use process::{
    launch_disk_cleanup, spawn_detached, system32_executable, window_target_at,
    window_target_under_cursor, Win32ProcessLauncher, WindowTarget, WindowTargetError,
};
pub use reboot::Win32RebootDeleter;
pub use recycle::Win32FileRemover;
pub use regedit::{
    import_registry_backups, open_regedit_at, RegistryImport, RegistryImportFailure,
};
pub use registry::{Win32Registry, Win32RegistryWriter};
pub use restart_manager::Win32ProcessControl;
pub use restore::Win32RestorePoint;
pub use shortcut::Win32ShortcutResolver;
pub use signature::Win32SignatureVerifier;
pub use startup::{scheduled_task_location, scheduled_task_scope, Win32StartupStore};
pub use update::{
    cleanup_stale_machine_swaps, cleanup_stale_update_temp, cleanup_stale_update_temp_in,
    installer_arguments, installer_launch, launch_installer, launch_installer_checked,
    portable_swap_startup, prepare_portable_swap, take_swap_result, InstallerLaunch, StagingGuard,
    Startup, SwapJournal, SwapResult, SwapState, UpdateLaunchError, PORTABLE_WAIT_SECONDS,
    SWAP_PREFIX, SWAP_SWITCH, TEMP_PREFIX,
};
