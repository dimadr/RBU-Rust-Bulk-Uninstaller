//! Process launcher backed by a Windows Job Object.

use std::collections::BTreeMap;
use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rbu_core::command::{
    program_search_directories, resolve_bare_program, BareProgram, CommandSpec,
};
use rbu_core::runner::{ProcessLauncher, ProcessOutcome, RunnerError, RunningProcess};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, HANDLE, HWND, POINT};
use windows::Win32::System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW};
use windows::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows::Win32::System::Threading::{
    CreateProcessW, GetCurrentProcessId, GetExitCodeProcess, OpenProcess,
    QueryFullProcessImageNameW, ResumeThread, TerminateProcess, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetCursorPos, GetWindowTextW, GetWindowThreadProcessId, WindowFromPoint, GA_ROOT,
};

use crate::error::Win32Error;
use crate::job::Win32Job;

/// Creates uninstaller processes in a kill-on-close job object.
#[derive(Debug, Clone, Copy, Default)]
pub struct Win32ProcessLauncher;

impl ProcessLauncher for Win32ProcessLauncher {
    fn launch(&self, command: &CommandSpec) -> Result<Box<dyn RunningProcess>, RunnerError> {
        launch(command).map_err(|error| RunnerError::launch(error.to_string()))
    }
}

fn launch(command: &CommandSpec) -> Result<Box<dyn RunningProcess>, Win32Error> {
    let program = resolve_program(&command.program, command.owner_roots.as_deref())?;
    let program_wide = wide(&program.to_string_lossy());
    let mut command_line = wide(&command.command_line());
    let current_directory = command
        .working_directory
        .as_deref()
        .filter(|path| path.is_dir())
        .map(|path| wide(&path.to_string_lossy()));
    let current_directory_ptr = current_directory
        .as_ref()
        .map_or(PCWSTR::null(), |path| PCWSTR(path.as_ptr()));
    // An explicit environment replaces the child's whole block, so merge the
    // inherited variables with this command's overrides. Empty overrides keep
    // the legacy behavior (NULL => child inherits our environment).
    let environment_block = (!command.env.is_empty())
        .then(|| build_environment_block(&command.env, inherited_environment()));
    let environment_ptr = environment_block
        .as_ref()
        .map(|block| block.as_ptr().cast::<c_void>());

    // Create the job before spawning so a job failure cannot leak a child.
    let job = Win32Job::create()?;

    let startup = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process_info = PROCESS_INFORMATION::default();

    // SAFETY: both UTF-16 buffers are null-terminated and outlive the call. The
    // startup and process-information pointers are valid for the duration of
    // the call and the returned handles are owned below. When present,
    // `environment_ptr` points into `environment_block`, which stays alive
    // until this call returns; the block is a double-NUL-terminated UTF-16
    // buffer built with CREATE_UNICODE_ENVIRONMENT set. The parent environment
    // is only read, never modified.
    unsafe {
        CreateProcessW(
            PCWSTR(program_wide.as_ptr()),
            Some(PWSTR(command_line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            environment_ptr,
            current_directory_ptr,
            &startup,
            &mut process_info,
        )?;
    }

    let process = OwnedHandle(process_info.hProcess);
    let thread = OwnedHandle(process_info.hThread);
    // Declared after the owned handles so it drops first on error paths,
    // terminating the still-suspended child while `process` is still open.
    let mut guard = SuspendedProcessGuard::new(process.0, |handle| {
        // SAFETY: the handle is live and owned by the caller for the whole
        // guard lifetime; terminating it only ends the suspended child this
        // call created. The guard never closes the handle itself.
        unsafe {
            let _ = TerminateProcess(handle, 1);
        }
    });
    job.assign(process.0)?;

    // SAFETY: the thread handle was returned by CreateProcessW and remains
    // valid until the owned handle is closed.
    if unsafe { ResumeThread(thread.0) } == u32::MAX {
        return Err(Win32Error::last());
    }

    guard.disarm();
    Ok(Box::new(Win32RunningProcess {
        process,
        job,
        pid: process_info.dwProcessId,
    }))
}

/// Terminates a still-suspended child on drop unless [`Self::disarm`]ed.
///
/// The guard does not own or close the process handle: the caller's
/// `OwnedHandle` remains the sole owner. The termination callback is
/// injectable so tests can assert drop/disarm behaviour with a fake instead
/// of a real process; production passes a closure calling `TerminateProcess`.
struct SuspendedProcessGuard<F>
where
    F: FnOnce(HANDLE),
{
    process: HANDLE,
    terminate: Option<F>,
}

impl<F> SuspendedProcessGuard<F>
where
    F: FnOnce(HANDLE),
{
    fn new(process: HANDLE, terminate: F) -> Self {
        Self {
            process,
            terminate: Some(terminate),
        }
    }

    fn disarm(&mut self) {
        self.terminate.take();
    }
}

impl<F> Drop for SuspendedProcessGuard<F>
where
    F: FnOnce(HANDLE),
{
    fn drop(&mut self) {
        if let Some(terminate) = self.terminate.take() {
            terminate(self.process);
        }
    }
}

struct Win32RunningProcess {
    process: OwnedHandle,
    job: Win32Job,
    pid: u32,
}

// SAFETY: both handles are process-wide kernel objects; ownership moves to the
// queue thread, which is the only thread that waits on or terminates them.
unsafe impl Send for Win32RunningProcess {}

impl RunningProcess for Win32RunningProcess {
    fn id(&self) -> u32 {
        self.pid
    }

    fn wait(&mut self, timeout: Duration) -> Result<ProcessOutcome, RunnerError> {
        if !self
            .job
            .wait_until_empty(timeout)
            .map_err(|error| RunnerError::wait(error.to_string()))?
        {
            return Ok(ProcessOutcome::TimedOut);
        }

        let mut code = 0u32;
        // SAFETY: the process handle is owned by this value and remains valid.
        unsafe { GetExitCodeProcess(self.process.0, &mut code) }
            .map_err(|error| RunnerError::wait(error.to_string()))?;
        Ok(ProcessOutcome::Exited(code as i32))
    }

    fn terminate(&mut self) -> Result<(), RunnerError> {
        self.job
            .terminate(1)
            .map_err(|error| RunnerError::terminate(error.to_string()))
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is uniquely owned by this value and is closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

const DEFAULT_PATHEXT: &str = ".EXE;.CMD;.BAT;.COM";

/// Locate the program a command starts.
///
/// A path with a directory is taken as written. A bare name goes through
/// [`resolve_bare_program`]: `%SystemRoot%\System32`, then `PATH`, and with
/// `owner_roots` the first match must also sit in the Windows directory or in
/// one of those folders. The Windows directory comes from the system, not
/// from `SystemRoot`, so a rewritten variable cannot make a folder trusted.
fn resolve_program(program: &Path, owner_roots: Option<&[PathBuf]>) -> Result<PathBuf, Win32Error> {
    if program.components().count() > 1 {
        return Ok(program.to_path_buf());
    }
    let windows_dir = windows_directory();
    let directories =
        program_search_directories(windows_dir.as_deref(), std::env::var_os("PATH").as_deref());
    match resolve_bare_program(
        program,
        &directories,
        &pathext_extensions(),
        owner_roots,
        windows_dir.as_deref(),
        |candidate| candidate.is_file(),
    ) {
        BareProgram::Trusted(candidate) => Ok(candidate),
        BareProgram::Untrusted(candidate) => Err(Win32Error::Message(format!(
            "refusing to start '{}': it is outside the Windows directory and every folder that owns this command",
            candidate.display()
        ))),
        BareProgram::NotFound => Err(Win32Error::Message(format!(
            "cannot resolve executable '{}'",
            program.display()
        ))),
    }
}

/// The Windows directory as the system reports it, without its terminator.
fn windows_directory() -> Option<PathBuf> {
    const MAX_PATH: usize = 260;
    let mut buffer = vec![0u16; MAX_PATH + 1];
    // SAFETY: the buffer is live and `MAX_PATH + 1` units long for the call.
    // The return value is the number of units written, without the terminator;
    // a longer value (or 0) means the directory did not fit or was not read.
    let len = unsafe { GetWindowsDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 || len > MAX_PATH {
        return None;
    }
    buffer.truncate(len);
    Some(PathBuf::from(OsString::from_wide(&buffer)))
}

fn pathext_extensions() -> Vec<String> {
    pathext_extensions_from(std::env::var("PATHEXT").ok().as_deref())
}

fn pathext_extensions_from(raw: Option<&str>) -> Vec<String> {
    let mut extensions: Vec<String> = Vec::new();
    for part in raw.unwrap_or(DEFAULT_PATHEXT).split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let extension = if part.starts_with('.') {
            part.to_string()
        } else {
            format!(".{part}")
        };
        if !extensions
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&extension))
        {
            extensions.push(extension);
        }
    }
    if extensions.is_empty() {
        return DEFAULT_PATHEXT
            .split(';')
            .map(std::string::ToString::to_string)
            .collect();
    }
    extensions
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Build a `CreateProcessW` environment block from inherited variables plus
/// per-command overrides (case-insensitive on Windows) as UTF-16 `KEY=VALUE`
/// entries, sorted by key and terminated by a double NUL.
///
/// Hidden per-drive entries (`=C:=C:\...`) supplied by
/// [`inherited_environment`] are preserved. Non-Unicode values, malformed keys
/// and any key/value containing NUL are skipped so the block stays well-formed.
/// The parent environment is never modified.
fn build_environment_block(
    overrides: &BTreeMap<String, String>,
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<u16> {
    // Windows compares variable names case-insensitively. Folding to uppercase
    // also gives the Unicode-order sort key required by CreateProcessW; the
    // value keeps the original key spelling so the child sees familiar names.
    let mut merged: BTreeMap<Vec<u16>, (String, String)> = BTreeMap::new();
    for (key, value) in inherited {
        let (Some(key), Some(value)) = (key.to_str(), value.to_str()) else {
            continue;
        };
        if !valid_inherited_key(key) || value.contains('\0') {
            continue;
        }
        merged.insert(env_key_fold(key), (key.to_owned(), value.to_owned()));
    }
    for (key, value) in overrides {
        if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
            continue;
        }
        merged.insert(env_key_fold(key), (key.clone(), value.clone()));
    }

    let mut block = Vec::new();
    for (original_key, value) in merged.into_values() {
        block.extend(original_key.encode_utf16());
        block.push(b'=' as u16);
        block.extend(value.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn env_key_fold(key: &str) -> Vec<u16> {
    key.to_uppercase().encode_utf16().collect()
}

fn valid_inherited_key(key: &str) -> bool {
    if key.is_empty() || key.contains('\0') {
        return false;
    }
    match key.strip_prefix('=') {
        // Windows' hidden per-drive variables look like `=C:`.
        Some(rest) => !rest.is_empty() && !rest.contains('='),
        None => !key.contains('='),
    }
}

/// Raw process environment straight from Win32 so hidden `=C:=...` entries are
/// not lost by `std::env::vars_os` (which skips names beginning with `=`).
fn inherited_environment() -> Vec<(OsString, OsString)> {
    // SAFETY: GetEnvironmentStringsW takes no arguments and returns either a
    // null pointer or a process-owned, double-NUL-terminated UTF-16 block.
    let block = unsafe { GetEnvironmentStringsW() };
    if block.0.is_null() {
        return Vec::new();
    }
    let block = EnvironmentBlock(block.0);
    let mut length = 0usize;
    loop {
        // SAFETY: Windows guarantees the block ends in two NUL units; scanning
        // stops at that pair and never steps beyond it.
        let unit = unsafe { *block.0.add(length) };
        if unit == 0 {
            // SAFETY: the first NUL of the terminating pair is at `length`,
            // so the second is the next allocated unit in the same block.
            if unsafe { *block.0.add(length + 1) } == 0 {
                break;
            }
        }
        length += 1;
    }
    // SAFETY: `length` counts initialized UTF-16 units before the double NUL
    // in the live environment block owned by `block`.
    let units = unsafe { std::slice::from_raw_parts(block.0, length) };
    parse_environment_units(units)
}

struct EnvironmentBlock(*mut u16);

impl Drop for EnvironmentBlock {
    fn drop(&mut self) {
        // SAFETY: `self.0` is the non-null original pointer returned by
        // GetEnvironmentStringsW and is freed exactly once here.
        let _ = unsafe { FreeEnvironmentStringsW(PCWSTR(self.0)) };
    }
}

fn parse_environment_units(units: &[u16]) -> Vec<(OsString, OsString)> {
    let mut entries = Vec::new();
    let mut start = 0usize;
    while start < units.len() {
        let end = units[start..]
            .iter()
            .position(|&unit| unit == 0)
            .map_or(units.len(), |offset| start + offset);
        if end == start {
            break;
        }
        let entry = &units[start..end];
        let separator = if entry[0] == b'=' as u16 {
            // Hidden per-drive entry: `=C:=C:\Windows`.
            entry[1..]
                .iter()
                .position(|&unit| unit == b'=' as u16)
                .map(|offset| offset + 1)
        } else {
            entry.iter().position(|&unit| unit == b'=' as u16)
        };
        if let Some(separator) = separator {
            entries.push((
                OsString::from_wide(&entry[..separator]),
                OsString::from_wide(&entry[separator + 1..]),
            ));
        }
        start = end + 1;
    }
    entries
}

/// Resolve a bare executable name under `%SystemRoot%\System32`.
pub fn system32_executable(name: &str) -> Result<PathBuf, Win32Error> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(Win32Error::Message(format!(
            "invalid System32 executable name '{name}'"
        )));
    }

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let candidate = Path::new(&root).join("System32").join(name);
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(Win32Error::Message(format!(
            "{} was not found under {}",
            name,
            candidate.parent().unwrap_or(Path::new("")).display()
        )))
    }
}

/// Start Disk Cleanup detached; does not wait for it to exit.
pub fn launch_disk_cleanup() -> Result<PathBuf, Win32Error> {
    let exe = system32_executable("cleanmgr.exe")?;
    std::process::Command::new(&exe).spawn()?;
    Ok(exe)
}

/// `DETACHED_PROCESS`: no inherited console; `CREATE_NO_WINDOW`: no console at
/// all; `CREATE_NEW_PROCESS_GROUP`: Ctrl+C in the parent never reaches it.
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Start `program` so it outlives this process, and return its id.
///
/// The updater replaces the running binaries, so it must survive RBU exiting and
/// must never inherit RBU's console.
pub fn spawn_detached(program: &Path, arguments: &[&std::ffi::OsStr]) -> Result<u32, Win32Error> {
    spawn_detached_in(program, arguments, None)
}

/// [`spawn_detached`] with a working directory of the caller's choosing.
pub(crate) fn spawn_detached_in(
    program: &Path,
    arguments: &[&std::ffi::OsStr],
    directory: Option<&Path>,
) -> Result<u32, Win32Error> {
    use std::os::windows::process::CommandExt;

    let mut command = std::process::Command::new(program);
    command
        .args(arguments)
        .creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    if let Some(directory) = directory {
        command.current_dir(directory);
    }
    Ok(command.spawn()?.id())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::command::CommandArgument;
    use rbu_core::util::{normalize_path_key, path_is_within};

    #[test]
    fn maps_access_denied_to_access_denied_error() {
        assert_eq!(
            map_open_process_error(0x8007_0005_u32 as i32),
            WindowTargetError::AccessDenied
        );
        assert_eq!(map_open_process_error(5), WindowTargetError::AccessDenied);
    }

    #[test]
    fn maps_other_open_errors_to_win32_code() {
        assert_eq!(
            map_open_process_error(0x8007_0002_u32 as i32),
            WindowTargetError::Win32(2)
        );
        assert_eq!(map_open_process_error(87), WindowTargetError::Win32(87));
    }

    #[test]
    fn normalizes_facility_win32_hresult_codes() {
        assert_eq!(normalize_win32_code(0x8007_0005_u32 as i32), 5);
        assert_eq!(normalize_win32_code(2), 2);
    }

    #[test]
    fn truncates_utf16_at_nul_and_len() {
        let buf = [b'H' as u16, b'i' as u16, 0, b'!' as u16];
        assert_eq!(utf16_to_string_lossy(&buf, 8), "Hi");
        assert_eq!(utf16_to_string_lossy(&buf, 2), "Hi");
        assert_eq!(utf16_to_string_lossy(&buf, 1), "H");
        assert_eq!(utf16_to_string_lossy(&buf, 0), "");
    }

    #[test]
    fn window_target_types_are_debug_clone_eq() {
        let target = WindowTarget {
            pid: 42,
            exe_path: std::path::PathBuf::from(r"C:\Windows\System32\notepad.exe"),
            title: "Untitled".to_owned(),
        };
        let cloned = target.clone();
        assert_eq!(target, cloned);
        assert!(format!("{target:?}").contains("notepad.exe"));
        assert_eq!(WindowTargetError::NoWindow, WindowTargetError::NoWindow);
        assert_eq!(
            WindowTargetError::QueryPathFailed(5),
            WindowTargetError::QueryPathFailed(5)
        );
    }

    #[test]
    fn null_window_has_no_top_level_root() {
        assert!(top_level_window(HWND::default()).0.is_null());
    }

    #[test]
    fn resolves_bare_executable_from_system32() {
        let resolved = resolve_program(Path::new("cmd.exe"), None).expect("cmd.exe should resolve");
        assert!(resolved.is_file());
    }

    #[test]
    fn resolves_bare_name_through_pathext() {
        // Synthesized WinGet/Scoop/Chocolatey commands carry no extension.
        let resolved = resolve_program(Path::new("cmd"), None).expect("PATHEXT should resolve cmd");
        assert!(resolved.is_file());
        assert!(
            resolved
                .file_name()
                .unwrap()
                .to_string_lossy()
                .eq_ignore_ascii_case("cmd.exe"),
            "resolved {}",
            resolved.display()
        );
    }

    #[test]
    fn system32_is_trusted_under_any_ownership_policy() {
        let elsewhere = tempfile::tempdir().unwrap();
        let roots = [elsewhere.path().to_path_buf()];
        let resolved = resolve_program(Path::new("cmd.exe"), Some(&roots))
            .expect("the Windows directory is always trusted");
        assert!(resolved.is_file());
        assert!(
            path_is_within(
                &normalize_path_key(&resolved),
                &normalize_path_key(&windows_directory().expect("Windows directory is known"))
            ),
            "resolved {}",
            resolved.display()
        );
    }

    #[test]
    fn the_windows_directory_comes_from_the_system_not_the_environment() {
        let directory = windows_directory().expect("GetWindowsDirectoryW works in a session");
        assert!(directory.is_dir(), "{}", directory.display());
        assert!(directory.join("System32").is_dir());
    }

    #[test]
    fn candidate_names_only_expand_extensionless_programs() {
        let bare = rbu_core::command::candidate_names(Path::new("winget"), &pathext_extensions());
        assert!(bare
            .iter()
            .any(|name| name.to_string_lossy().eq_ignore_ascii_case("winget.exe")));
        assert!(bare
            .iter()
            .any(|name| name.to_string_lossy().eq_ignore_ascii_case("winget.cmd")));
        assert_eq!(
            rbu_core::command::candidate_names(Path::new("winget.exe"), &pathext_extensions()),
            vec![PathBuf::from("winget.exe")]
        );
    }

    #[test]
    fn pathext_defaults_and_normalizes() {
        assert_eq!(
            pathext_extensions_from(None),
            vec![".EXE", ".CMD", ".BAT", ".COM"]
        );
        assert_eq!(
            pathext_extensions_from(Some("exe;.BAT;;.exe")),
            vec![".exe", ".BAT"],
            "each extension is dotted and duplicates are dropped"
        );
    }

    #[test]
    fn system32_executable_stays_under_system32() {
        let resolved = system32_executable("cmd.exe").expect("cmd.exe should resolve");
        let root = Path::new(&std::env::var("SystemRoot").unwrap()).join("System32");
        assert!(resolved.starts_with(&root));
        assert!(resolved.is_file());
    }

    #[test]
    fn system32_executable_rejects_path_components() {
        for name in [
            "",
            "..\\cmd.exe",
            "sub/cmd.exe",
            "sub\\cmd.exe",
            "../cmd.exe",
        ] {
            assert!(
                system32_executable(name).is_err(),
                "{name} should be rejected"
            );
        }
    }

    #[test]
    fn suspended_guard_terminates_on_drop_without_disarm() {
        use std::cell::Cell;
        use std::rc::Rc;

        let terminated = Rc::new(Cell::new(0usize));
        let seen = Rc::clone(&terminated);
        let fake = HANDLE(0x1234usize as *mut std::ffi::c_void);
        {
            let _guard = SuspendedProcessGuard::new(fake, move |handle| {
                seen.set(handle.0 as usize);
            });
        }
        assert_eq!(terminated.get(), 0x1234, "guard should terminate on drop");
    }

    #[test]
    fn suspended_guard_does_not_terminate_after_disarm() {
        use std::cell::Cell;
        use std::rc::Rc;

        let terminated = Rc::new(Cell::new(false));
        let seen = Rc::clone(&terminated);
        let fake = HANDLE(0x5678usize as *mut std::ffi::c_void);
        {
            let mut guard = SuspendedProcessGuard::new(fake, move |_handle| {
                seen.set(true);
            });
            guard.disarm();
        }
        assert!(
            !terminated.get(),
            "disarmed guard must not terminate on drop"
        );
    }

    #[test]
    fn runs_process_and_reports_exit_code() {
        let launcher = Win32ProcessLauncher;
        let command = CommandSpec {
            program: PathBuf::from("cmd.exe"),
            arguments: vec![
                CommandArgument::Quoted("/C".to_string()),
                CommandArgument::Quoted("exit 7".to_string()),
            ],
            working_directory: None,
            env: Default::default(),
            owner_roots: None,
        };

        let mut process = launcher.launch(&command).expect("process should launch");
        let outcome = process
            .wait(Duration::from_secs(10))
            .expect("process should be waitable");
        assert_eq!(outcome, ProcessOutcome::Exited(7));
    }

    #[test]
    fn environment_block_merges_and_overrides_case_insensitively() {
        let inherited = [
            (OsString::from("PATH"), OsString::from(r"C:\base")),
            (OsString::from("RBU_X"), OsString::from("old")),
        ];
        let overrides = BTreeMap::from([
            ("rbu_x".to_string(), "new".to_string()),
            ("RBU_NEW".to_string(), "7".to_string()),
        ]);
        let block = build_environment_block(&overrides, inherited);
        let text = String::from_utf16(&block).expect("valid UTF-16");
        assert!(text.contains("PATH=C:\\base\0"));
        assert!(
            text.contains("rbu_x=new\0"),
            "override should replace inherited"
        );
        assert!(!text.contains("RBU_X=old"));
        assert!(text.contains("RBU_NEW=7\0"));
        assert!(text.ends_with("\0\0"), "double-NUL terminated");
    }

    #[test]
    fn environment_block_skips_malformed_entries() {
        let inherited = [
            (OsString::from("BAD=KEY"), OsString::from("x")),
            (OsString::from("HAS\0NUL"), OsString::from("x")),
            (OsString::from("VAL"), OsString::from("a\0b")),
            (OsString::from(""), OsString::from("x")),
        ];
        let overrides = BTreeMap::from([("GOOD".to_string(), "yes".to_string())]);
        let block = build_environment_block(&overrides, inherited);
        let mut expected = wide("GOOD=yes");
        expected.push(0);
        assert_eq!(block, expected);
    }

    #[test]
    fn environment_block_preserves_hidden_drive_entries_and_sorts_case_insensitively() {
        let raw: Vec<u16> = "B=2\0=C:=C:\\Users\\alpha\0A=1\0".encode_utf16().collect();
        let inherited = parse_environment_units(&raw);
        assert_eq!(inherited[1].0, OsString::from("=C:"));
        assert_eq!(inherited[1].1, OsString::from(r"C:\Users\alpha"));

        let overrides = BTreeMap::from([("a".to_string(), "override".to_string())]);
        let block = build_environment_block(&overrides, inherited);
        let text = String::from_utf16(&block).expect("valid UTF-16");
        assert!(
            text.contains("=C:=C:\\Users\\alpha\0"),
            "hidden per-drive entry was lost: {text:?}"
        );
        assert!(
            text.starts_with("=C:=C:\\Users\\alpha\0a=override\0B=2\0"),
            "keys are not in Windows case-insensitive order: {text:?}"
        );
        assert!(text.ends_with("\0\0"), "double-NUL terminated");
    }

    #[test]
    fn environment_block_with_no_valid_entries_is_still_double_nul_terminated() {
        let overrides = BTreeMap::from([("BAD=KEY".to_string(), "x".to_string())]);
        let block = build_environment_block(&overrides, std::iter::empty());
        assert_eq!(block, vec![0, 0]);
    }

    #[test]
    fn invalid_override_does_not_remove_a_valid_inherited_value() {
        let inherited = [(
            OsString::from("PATH"),
            OsString::from(r"C:\Windows\System32"),
        )];
        let overrides = BTreeMap::from([("path".to_string(), "bad\0value".to_string())]);
        let block = build_environment_block(&overrides, inherited);
        let text = String::from_utf16(&block).expect("valid UTF-16");
        assert_eq!(text, "PATH=C:\\Windows\\System32\0\0");
    }

    #[test]
    fn runs_process_with_overridden_environment() {
        let launcher = Win32ProcessLauncher;
        let command = CommandSpec {
            program: PathBuf::from("cmd.exe"),
            arguments: vec![
                CommandArgument::Quoted("/C".to_string()),
                CommandArgument::Quoted("exit %RBU_ENV_TEST%".to_string()),
            ],
            working_directory: None,
            env: BTreeMap::from([("RBU_ENV_TEST".to_string(), "7".to_string())]),
            owner_roots: None,
        };

        let mut process = launcher.launch(&command).expect("process should launch");
        let outcome = process
            .wait(Duration::from_secs(10))
            .expect("process should be waitable");
        assert_eq!(outcome, ProcessOutcome::Exited(7));
    }
}

/// A visible top-level-ish window resolved from a screen point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowTarget {
    pub pid: u32,
    pub exe_path: PathBuf,
    pub title: String,
}

/// Failure resolving the window under a screen point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowTargetError {
    NoWindow,
    OwnProcess,
    AccessDenied,
    QueryPathFailed(u32),
    Win32(u32),
}

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        // SAFETY: `ProcessHandle` owns a live process handle returned by
        // `OpenProcess`; dropping it closes the handle exactly once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Worker-thread only. Resolves the top-level window under the current cursor.
///
/// Uses `GetCursorPos -> WindowFromPoint -> GetAncestor(GA_ROOT) ->
/// GetWindowThreadProcessId -> QueryFullProcessImageNameW`.
pub fn window_target_under_cursor() -> Result<WindowTarget, WindowTargetError> {
    let mut point = POINT::default();
    // SAFETY: `point` is a valid writable POINT for the duration of the call.
    unsafe { GetCursorPos(&mut point) }.map_err(win32_last_error)?;
    window_target_at((point.x, point.y))
}

/// Resolve the window at explicit physical screen coordinates (physical pixels).
pub fn window_target_at(point: (i32, i32)) -> Result<WindowTarget, WindowTargetError> {
    let hwnd = top_level_window(window_from_physical_point(point));
    if hwnd.0.is_null() {
        return Err(WindowTargetError::NoWindow);
    }
    let mut pid = 0u32;
    // SAFETY: `hwnd` is a non-null top-level handle derived from
    // `WindowFromPoint` (possibly invalid by the time we use it; Windows
    // validates the handle and we check the returned thread/PID), and `pid`
    // points to a writable u32 for the call.
    let thread_id = unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    if thread_id == 0 || pid == 0 {
        return Err(win32_last_error(windows::core::Error::from_thread()));
    }
    if pid == current_process_id() {
        return Err(WindowTargetError::OwnProcess);
    }

    let handle = open_process_query_limited(pid)?;
    let exe_path = query_process_image_path(handle.0)?;
    let title = window_text(hwnd);
    Ok(WindowTarget {
        pid,
        exe_path,
        title,
    })
}

fn window_from_physical_point(point: (i32, i32)) -> HWND {
    let (x, y) = point;
    // SAFETY: `WindowFromPoint` reads the POINT value and returns an HWND (or
    // null) without retaining pointers.
    unsafe { WindowFromPoint(POINT { x, y }) }
}

/// Resolve a child window hit by `WindowFromPoint` to its top-level root so the
/// title and process come from the app window, not an inner control.
fn top_level_window(hwnd: HWND) -> HWND {
    if hwnd.0.is_null() {
        return hwnd;
    }
    // SAFETY: `hwnd` is a window handle returned by `WindowFromPoint`;
    // `GetAncestor` only reads it and returns null when the root is unavailable.
    let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
    if root.0.is_null() {
        hwnd
    } else {
        root
    }
}

fn current_process_id() -> u32 {
    // SAFETY: `GetCurrentProcessId` has no preconditions.
    unsafe { GetCurrentProcessId() }
}

fn open_process_query_limited(pid: u32) -> Result<ProcessHandle, WindowTargetError> {
    // SAFETY: requesting limited query access for another process is valid for
    // any PID; on failure Windows returns an error and no handle is leaked.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|error| map_open_process_error(error.code().0))?;
    Ok(ProcessHandle(handle))
}

fn query_process_image_path(handle: HANDLE) -> Result<PathBuf, WindowTargetError> {
    let mut buffer = vec![0u16; 32_768];
    let mut len = buffer.len() as u32;
    // SAFETY: `handle` is a valid process handle owned by `ProcessHandle`;
    // `buffer` is writable for `len` UTF-16 code units and `len` points to a
    // writable u32 initialized with that capacity.
    unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(|error| {
        WindowTargetError::QueryPathFailed(normalize_win32_code(error.code().0) as u32)
    })?;
    let text = utf16_to_string_lossy(&buffer, len as usize);
    Ok(PathBuf::from(text))
}

fn window_text(hwnd: HWND) -> String {
    let mut buffer = vec![0u16; 512];
    // SAFETY: `hwnd` is an HWND value; `buffer` is writable for its length and
    // the call writes at most `buffer.len()` UTF-16 code units including NUL.
    let copied = unsafe { GetWindowTextW(hwnd, &mut buffer) };
    if copied <= 0 {
        return String::new();
    }
    utf16_to_string_lossy(&buffer, copied as usize)
}

fn utf16_to_string_lossy(buffer: &[u16], len: usize) -> String {
    let bounded = len.min(buffer.len());
    let slice = &buffer[..bounded];
    let end = slice.iter().position(|ch| *ch == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

fn map_open_process_error(code: i32) -> WindowTargetError {
    let code = normalize_win32_code(code);
    if code == ERROR_ACCESS_DENIED.0 as i32 {
        WindowTargetError::AccessDenied
    } else {
        WindowTargetError::Win32(code as u32)
    }
}

fn win32_last_error(error: windows::core::Error) -> WindowTargetError {
    let code = normalize_win32_code(error.code().0);
    if code == 0 {
        WindowTargetError::NoWindow
    } else {
        WindowTargetError::Win32(code as u32)
    }
}

fn normalize_win32_code(raw: i32) -> i32 {
    let unsigned = raw as u32;
    if (unsigned & 0xFFFF_0000) == 0x8007_0000 {
        (unsigned & 0xFFFF) as i32
    } else {
        raw
    }
}
