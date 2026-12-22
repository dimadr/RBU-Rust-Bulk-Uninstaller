//! Handing a verified update to Inno Setup, or swapping a portable copy.

use std::ffi::{OsStr, OsString};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rbu_core::ports::{ElevationError, ElevationService};
use rbu_core::update::{
    apply_portable_swap, list_verified_entries, rollback_portable_swap, InstallScope,
};
use serde::{Deserialize, Serialize};

use crate::elevation::Win32Elevation;
use crate::error::Win32Error;
use crate::process::spawn_detached;
use crate::recycle;

/// How long the swap helper waits for the process that scheduled it to exit.
pub const PORTABLE_WAIT_SECONDS: u32 = 60;

/// Every updater staging entry RBU creates starts with this prefix.
///
/// The updater owns this namespace inside the private staging root:
/// `rbu-update-<version>-<token>` download folders and the `apply-<pid>-<token>.ps1`
/// helpers earlier versions left behind. Anything else there is left alone.
pub const TEMP_PREFIX: &str = "rbu-update-";

/// Prefix of the PowerShell helpers earlier versions left behind.
pub const APPLY_PREFIX: &str = "apply-";

/// Prefix of the folders the portable-swap helper works in.
pub const SWAP_PREFIX: &str = "rbu-swap-";

/// The command-line switch that turns an RBU binary into the swap helper.
pub const SWAP_SWITCH: &str = "--rbu-portable-swap";

const JOURNAL_VERSION: u32 = 1;
const JOURNAL_FILE: &str = "journal.json";
const RESULT_FILE: &str = "result.json";
const HELPER_FILE: &str = "helper.exe";
const PAYLOAD_FILE: &str = "payload.zip";
const BACKUP_DIR: &str = "rbu-swap-backup";

/// A swap folder written to in that time may still belong to a helper at work.
const FRESH_SWAP: Duration = Duration::from_secs(60 * 60);

/// How an installer must be started for the detected install scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallerLaunch {
    /// Launch directly: RBU already has the rights it needs.
    Direct,
    /// All-users install from an unelevated process: `ShellExecuteExW` with the
    /// `runas` verb so Windows raises a normal UAC prompt.
    Elevated,
}

/// Decide the launch path for an installer update.
///
/// A per-user install is always launched unelevated, even when RBU happens to be
/// running as administrator, so the update keeps writing to the same hive.
pub fn installer_launch(scope: InstallScope, elevated: bool) -> InstallerLaunch {
    match scope {
        InstallScope::PerUser => InstallerLaunch::Direct,
        InstallScope::Machine if elevated => InstallerLaunch::Direct,
        InstallScope::Machine => InstallerLaunch::Elevated,
    }
}

/// Why an installer update could not be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateLaunchError {
    /// The user dismissed the UAC prompt; the update is retryable as-is.
    Cancelled,
    Failed(String),
}

impl std::fmt::Display for UpdateLaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("Administrator approval was cancelled"),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl From<Win32Error> for UpdateLaunchError {
    fn from(error: Win32Error) -> Self {
        Self::Failed(format!("could not start the installer: {error}"))
    }
}

impl From<ElevationError> for UpdateLaunchError {
    fn from(error: ElevationError) -> Self {
        match error {
            ElevationError::Cancelled => Self::Cancelled,
            other => Self::Failed(format!("could not start the installer: {other}")),
        }
    }
}

/// Inno Setup switches for an in-place update: silent, close and reopen RBU,
/// never reboot, and the same install scope so the update does not duplicate the
/// installation next to the existing one.
pub fn installer_arguments(scope: InstallScope) -> Vec<&'static str> {
    vec![
        "/SILENT",
        "/CLOSEAPPLICATIONS",
        "/RESTARTAPPLICATIONS",
        "/NORESTART",
        match scope {
            InstallScope::Machine => "/ALLUSERS",
            InstallScope::PerUser => "/CURRENTUSER",
        },
    ]
}

/// Start the verified installer and return its process id.
///
/// The caller exits afterwards so Inno Setup can replace the binaries it owns.
pub fn launch_installer(setup: &Path, scope: InstallScope) -> Result<u32, Win32Error> {
    let arguments = installer_arguments(scope);
    let arguments: Vec<&OsStr> = arguments.iter().map(OsStr::new).collect();
    spawn_detached(setup, &arguments)
}

/// Launch a verified installer, raising UAC for an all-users update when RBU is
/// unelevated.
///
/// The elevated path goes through `ShellExecuteExW` + `runas` rather than
/// `CreateProcess`, because only the shell verb raises the consent prompt. A
/// dismissed prompt returns [`UpdateLaunchError::Cancelled`] so the update modal
/// can stay open and offer a retry instead of exiting.
pub fn launch_installer_checked(
    setup: &Path,
    scope: InstallScope,
    elevated: bool,
) -> Result<Option<u32>, UpdateLaunchError> {
    match installer_launch(scope, elevated) {
        InstallerLaunch::Direct => Ok(Some(launch_installer(setup, scope)?)),
        InstallerLaunch::Elevated => {
            let arguments: Vec<String> = installer_arguments(scope)
                .into_iter()
                .map(str::to_owned)
                .collect();
            Win32Elevation::new()
                .spawn_elevated(setup, &arguments)
                .map_err(UpdateLaunchError::from)?;
            // The elevated process handle is owned by the shell handoff, not RBU.
            Ok(None)
        }
    }
}

/// Whether a staging entry is updater-owned.
///
/// Strict prefix match: `rbu-update-old`, `apply-1-abc.ps1` and `rbu-swap-abc`
/// match; `rbu-update`, `apply-`, `rbu-swap` and `xrbu-update-1` do not.
pub fn is_update_temp_entry(name: &str) -> bool {
    let owned = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty())
    };
    owned(TEMP_PREFIX) || owned(APPLY_PREFIX) || owned(SWAP_PREFIX)
}

/// Remove leftover updater staging from earlier runs.
///
/// Best effort by design: a locked or in-use entry is skipped silently, and the
/// count of removed entries is returned for logging. Entries that are not updater
/// staging are never touched, and the helper script belonging to `current_pid` is
/// kept so a running apply is not disturbed. A swap folder written to in the
/// last hour is kept too: its helper may still be at work.
pub fn cleanup_stale_update_temp_in(root: &Path, current_pid: u32) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let own_script_prefix = format!("{APPLY_PREFIX}{current_pid}-");
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_update_temp_entry(name) || name.starts_with(&own_script_prefix) {
            continue;
        }
        let path = entry.path();
        if name.starts_with(SWAP_PREFIX) && is_fresh_swap_folder(&path) {
            continue;
        }
        let ok = match entry.file_type() {
            Ok(kind) if kind.is_dir() => std::fs::remove_dir_all(&path).is_ok(),
            Ok(_) => std::fs::remove_file(&path).is_ok(),
            Err(_) => false,
        };
        if ok {
            removed += 1;
        }
    }
    removed
}

/// Whether anything in a swap folder was written recently.
fn is_fresh_swap_folder(path: &Path) -> bool {
    let fresh = SystemTime::now()
        .checked_sub(FRESH_SWAP)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    [JOURNAL_FILE, RESULT_FILE, HELPER_FILE, PAYLOAD_FILE]
        .iter()
        .filter_map(|name| std::fs::metadata(path.join(name)).ok())
        .any(|metadata| metadata.modified().is_ok_and(|modified| modified >= fresh))
}

/// Remove leftover updater staging from the private `%LOCALAPPDATA%` root.
pub fn cleanup_stale_update_temp() -> usize {
    let Some(root) = rbu_core::staging::staging_root() else {
        return 0;
    };
    cleanup_stale_update_temp_in(&root, std::process::id())
}

/// Remove leftover updater staging from `%ProgramData%`, where elevated
/// swaps work.
pub fn cleanup_stale_machine_swaps() -> usize {
    let Some(root) = std::env::var_os("ProgramData").map(PathBuf::from) else {
        return 0;
    };
    cleanup_stale_update_temp_in(&root, std::process::id())
}

/// Removes its directory on drop unless [`keep`](Self::keep) was called, so
/// every early return in an update flow cleans up its staging directory while
/// a successful handoff (installer or swap helper) keeps it.
pub struct StagingGuard {
    dir: PathBuf,
    armed: bool,
}

impl StagingGuard {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, armed: true }
    }

    /// Disarm the guard: the caller (or the detached helper) owns the directory now.
    pub fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

// ------------------------------------------------------- portable swap helper

/// Where a portable swap stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapState {
    /// Staged by the updating process; the helper has not touched the target.
    Prepared,
    /// The helper is replacing files; a journal left here means it died.
    Applying,
    /// Over, one way or the other: applied, or put back after a failure.
    Done,
}

/// Everything the helper needs, written by the updating process and read by the
/// helper after that process is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapJournal {
    pub version: u32,
    pub state: SwapState,
    /// The release archive, beside the journal.
    pub payload: PathBuf,
    pub sha256: String,
    /// The portable RBU folder whose files are replaced.
    pub target: PathBuf,
    /// Inside the target, so that moving an original there is one rename.
    pub backup: PathBuf,
    /// The process the helper waits for before it touches the target.
    pub wait_pid: u32,
    /// What to start again once the swap is over.
    pub relaunch: Option<PathBuf>,
    /// Folders that only existed for the update.
    pub cleanup: Vec<PathBuf>,
}

/// What became of a portable swap, left behind for the next start to report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapResult {
    pub applied: bool,
    pub message: String,
}

impl SwapResult {
    fn failed(message: impl Into<String>) -> Self {
        Self {
            applied: false,
            message: message.into(),
        }
    }

    fn from_outcome(outcome: &Result<String, String>) -> Self {
        match outcome {
            Ok(message) => Self {
                applied: true,
                message: message.clone(),
            },
            Err(message) => Self::failed(message.clone()),
        }
    }
}

/// A swap staged for the helper; [`Self::launch`] starts it.
pub struct SwapHandoff {
    journal: PathBuf,
    helper: PathBuf,
}

/// Stage a portable update and hand it to a helper that outlives this process.
///
/// Windows keeps a running executable locked, so the files can only be swapped
/// once this process is gone. The helper is a copy of this very binary, started
/// with [`SWAP_SWITCH`], and it does the swap itself: it holds the payload open
/// against changes, hashes it again, and only then replaces files. The caller
/// must exit right after [`SwapHandoff::launch`].
pub fn prepare_portable_swap(
    payload: &Path,
    sha256: &str,
    target: &Path,
    relaunch: Option<&Path>,
    cleanup: Vec<PathBuf>,
    elevated: bool,
) -> Result<SwapHandoff, Win32Error> {
    let dir = new_swap_dir(elevated)?;
    let staged_payload = dir.join(PAYLOAD_FILE);
    std::fs::copy(payload, &staged_payload).map_err(Win32Error::Io)?;
    let helper = dir.join(HELPER_FILE);
    let exe = std::env::current_exe().map_err(Win32Error::Io)?;
    std::fs::copy(&exe, &helper).map_err(Win32Error::Io)?;
    let journal = SwapJournal {
        version: JOURNAL_VERSION,
        state: SwapState::Prepared,
        payload: staged_payload,
        sha256: sha256.trim().to_ascii_lowercase(),
        target: target.to_path_buf(),
        backup: target
            .join(BACKUP_DIR)
            .join(rbu_core::staging::unique_token()),
        wait_pid: std::process::id(),
        relaunch: relaunch.map(Path::to_path_buf),
        cleanup,
    };
    write_journal(&dir, &journal)?;
    Ok(SwapHandoff {
        journal: dir.join(JOURNAL_FILE),
        helper,
    })
}

/// Where the helper, the payload and the journal of one portable swap live.
///
/// Elevated runs get a folder directly under `%ProgramData%` with an access
/// list for `SYSTEM` and the administrators only, so no lesser account can
/// change the payload or the journal before the helper reads them. Unelevated
/// runs use the private per-user staging root. Either way the folder is
/// verified to be private before anything is put in it.
fn new_swap_dir(elevated: bool) -> Result<PathBuf, Win32Error> {
    let dir = if elevated {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .ok_or_else(|| Win32Error::Message("could not resolve %ProgramData%".into()))?;
        let dir = base.join(format!(
            "{SWAP_PREFIX}{}",
            rbu_core::staging::unique_token()
        ));
        recycle::create_dir_with(
            &dir,
            "O:BAG:SYD:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)",
        )?;
        dir
    } else {
        let base = rbu_core::staging::staging_root().ok_or_else(|| {
            Win32Error::Message("could not resolve %LOCALAPPDATA% for the updater".into())
        })?;
        rbu_core::staging::create_staged_dir(&base, SWAP_PREFIX).map_err(Win32Error::Io)?
    };
    let held = recycle::open_read_control(&dir)?;
    recycle::verify_private(held.raw(), recycle::user_sid()?, true)?;
    Ok(dir)
}

/// The journal at `path`; `Ok(None)` when there is none.
fn read_journal(path: &Path) -> Result<Option<SwapJournal>, Win32Error> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let journal: SwapJournal = serde_json::from_slice(&bytes).map_err(|error| {
        Win32Error::Message(format!("{} is not readable: {error}", path.display()))
    })?;
    if journal.version != JOURNAL_VERSION {
        return Err(Win32Error::Message(format!(
            "{} was written by another version of RBU",
            path.display()
        )));
    }
    Ok(Some(journal))
}

/// Write the journal through a sibling file, so a reader never sees half of
/// it and a crash leaves either the old or the new state on disk.
fn write_journal(dir: &Path, journal: &SwapJournal) -> Result<(), Win32Error> {
    let path = dir.join(JOURNAL_FILE);
    let temporary = dir.join("journal.pending");
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|error| Win32Error::Message(error.to_string()))?;
    std::fs::write(&temporary, bytes).map_err(Win32Error::Io)?;
    std::fs::rename(&temporary, &path).map_err(Win32Error::Io)
}

/// The roots the swap helper may have left folders in.
fn swap_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = rbu_core::staging::staging_root().into_iter().collect();
    roots.extend(std::env::var_os("ProgramData").map(PathBuf::from));
    roots
}

/// The swap folders under `roots`.
fn swap_folders(roots: &[PathBuf]) -> Vec<PathBuf> {
    roots
        .iter()
        .filter_map(|root| std::fs::read_dir(root).ok())
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(SWAP_PREFIX))
        })
        .collect()
}

/// The swap journals that were left unfinished by a helper that died.
///
/// A journal that changed in the last few minutes may still belong to a
/// helper at work in another process, and is left to that helper.
fn pending_journals_in(roots: &[PathBuf]) -> Vec<PathBuf> {
    const STALE_JOURNAL: Duration = Duration::from_secs(5 * 60);
    let stale = SystemTime::now()
        .checked_sub(STALE_JOURNAL)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    swap_folders(roots)
        .into_iter()
        .map(|dir| dir.join(JOURNAL_FILE))
        .filter(|journal| {
            std::fs::metadata(journal)
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified < stale)
        })
        .filter(|journal| {
            read_journal(journal)
                .ok()
                .flatten()
                .is_some_and(|journal| journal.state != SwapState::Done)
        })
        .collect()
}

/// The helper's journal path in a command line, if this is the helper.
fn helper_switch<'a>(arguments: impl IntoIterator<Item = &'a OsStr>) -> Option<PathBuf> {
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == SWAP_SWITCH {
            return arguments.next().map(PathBuf::from);
        }
    }
    None
}

/// What [`portable_swap_startup`] decided this process has to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Startup {
    /// This process ran as the swap helper; there is nothing more for it to do.
    Helper,
    /// An interrupted swap is being undone by a helper; show the message and exit.
    Resume(String),
    /// An interrupted swap cannot be taken care of from here; show the message
    /// and go on.
    Blocked(String),
    /// Nothing to do before a normal start.
    Nothing,
}

/// Run before anything else at start: act as the swap helper when asked to, and
/// otherwise pick up a swap an earlier run did not finish.
pub fn portable_swap_startup() -> Result<Startup, Win32Error> {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    if let Some(journal) = helper_switch(arguments.iter().map(|arg| arg.as_os_str())) {
        let _ = swap_or_rollback(&journal);
        return Ok(Startup::Helper);
    }
    Ok(resume_interrupted_swap())
}

/// The outcome of the last portable swap, once; the file that held it goes.
pub fn take_swap_result() -> Option<SwapResult> {
    take_swap_result_in(&swap_roots())
}

fn take_swap_result_in(roots: &[PathBuf]) -> Option<SwapResult> {
    for path in swap_folders(roots) {
        let result = path.join(RESULT_FILE);
        let Ok(bytes) = std::fs::read(&result) else {
            continue;
        };
        let Ok(found) = serde_json::from_slice::<SwapResult>(&bytes) else {
            continue;
        };
        let _ = std::fs::remove_file(&result);
        return Some(found);
    }
    None
}

fn write_result(journal_path: &Path, result: &SwapResult) {
    let Some(dir) = journal_path.parent() else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec(result) else {
        return;
    };
    let _ = std::fs::write(dir.join(RESULT_FILE), bytes);
}

/// Hand an unfinished swap back to a helper, after making it wait for this
/// process to exit.
fn resume_interrupted_swap() -> Startup {
    let Some(journal_path) = pending_journals_in(&swap_roots()).into_iter().next() else {
        return Startup::Nothing;
    };
    let Some(dir) = journal_path.parent() else {
        return Startup::Nothing;
    };
    let Ok(Some(mut journal)) = read_journal(&journal_path) else {
        return Startup::Nothing;
    };
    let machine = std::env::var_os("ProgramData")
        .is_some_and(|base| journal_path.starts_with(Path::new(&base)));
    if machine && !Win32Elevation::new().is_elevated() {
        return Startup::Blocked(format!(
            "The update of {} was interrupted and has to be undone by an elevated RBU; start RBU as administrator.",
            journal.target.display()
        ));
    }
    let helper = dir.join(HELPER_FILE);
    if !helper.is_file() {
        let copied = std::env::current_exe()
            .map_err(Win32Error::Io)
            .and_then(|exe| std::fs::copy(&exe, &helper).map_err(Win32Error::Io));
        if copied.is_err() {
            return Startup::Blocked(format!(
                "The update of {} was interrupted and its helper could not be restored; the originals are kept in {}.",
                journal.target.display(),
                journal.backup.display()
            ));
        }
    }
    journal.wait_pid = std::process::id();
    if write_journal(dir, &journal).is_err() {
        return Startup::Nothing;
    }
    if spawn_helper(&helper, &journal_path).is_err() {
        return Startup::Blocked(format!(
            "The update of {} was interrupted and the helper could not be started; the originals are kept in {}.",
            journal.target.display(),
            journal.backup.display()
        ));
    }
    Startup::Resume(format!(
        "The update of {} was interrupted; the previous version is being restored and RBU will start again.",
        journal.target.display()
    ))
}

impl SwapHandoff {
    /// Start the helper. The caller exits right after.
    pub fn launch(self) -> Result<(), Win32Error> {
        spawn_helper(&self.helper, &self.journal)
    }
}

/// Start the helper, holding its image against replacement until it runs.
///
/// The copy sits in a folder of this user, so a lesser process might try to
/// swap the file between the copy and the start. The handle denies that: the
/// file can neither be written nor renamed while it is held.
fn spawn_helper(helper: &Path, journal: &Path) -> Result<(), Win32Error> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(helper)
        .map_err(Win32Error::Io)?;
    let arguments = [OsStr::new(SWAP_SWITCH), journal.as_os_str()];
    spawn_detached(helper, &arguments)?;
    drop(lock);
    Ok(())
}

/// Run the swap a journal describes, to a result the next start can report.
fn swap_or_rollback(journal_path: &Path) -> SwapResult {
    let result = run_swap_or_rollback(journal_path);
    write_result(journal_path, &result);
    result
}

fn run_swap_or_rollback(journal_path: &Path) -> SwapResult {
    let Some(dir) = journal_path.parent() else {
        return SwapResult::failed("the swap journal has no folder");
    };
    let mut journal = match read_journal(journal_path) {
        Ok(Some(journal)) => journal,
        Ok(None) => return SwapResult::failed("the swap journal is gone"),
        Err(error) => return SwapResult::failed(error.to_string()),
    };
    wait_for_exit(journal.wait_pid, PORTABLE_WAIT_SECONDS);
    let held = match recycle::pin_directory(&journal.target) {
        Ok(held) => held,
        Err(error) => {
            return SwapResult::failed(format!(
                "{} cannot be updated: {error}",
                journal.target.display()
            ));
        }
    };
    let outcome = match journal.state {
        SwapState::Prepared => apply(&mut journal, dir),
        SwapState::Applying => rollback(&journal, "the previous run was interrupted"),
        SwapState::Done => Ok("already finished".to_string()),
    };
    drop(held);
    remove_empty_backup_parent(&journal.backup);
    journal.state = SwapState::Done;
    let _ = write_journal(dir, &journal);
    let result = SwapResult::from_outcome(&outcome);
    for folder in &journal.cleanup {
        let _ = std::fs::remove_dir_all(folder);
    }
    let _ = std::fs::remove_file(&journal.payload);
    let _ = std::fs::remove_file(journal_path);
    if let Some(relaunch) = &journal.relaunch {
        let arguments: [&OsStr; 0] = [];
        if let Err(error) =
            crate::process::spawn_detached_in(relaunch, &arguments, Some(&journal.target))
        {
            tracing::warn!(
                %error,
                program = %relaunch.display(),
                "could not restart RBU after the update"
            );
        }
    }
    result
}

/// Drop the per-swap backup parent once it is empty; other tokens in it, if
/// any, keep the folder alive.
fn remove_empty_backup_parent(backup: &Path) {
    let Some(parent) = backup.parent() else {
        return;
    };
    if parent.file_name().and_then(|name| name.to_str()) == Some(BACKUP_DIR) {
        let _ = std::fs::remove_dir(parent);
    }
}

/// Apply the verified payload; on any failure put the previous version back.
fn apply(journal: &mut SwapJournal, dir: &Path) -> Result<String, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

    // The payload is held against writing and deleting from the moment it is
    // opened until the swap is over: what gets hashed is what gets installed.
    let payload = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(&journal.payload)
        .map_err(|error| format!("could not open the update payload: {error}"))?;
    let mut archive = BufReader::new(&payload);
    journal.state = SwapState::Applying;
    write_journal(dir, journal).map_err(|error| error.to_string())?;
    match apply_portable_swap(
        &mut archive,
        &journal.sha256,
        &journal.target,
        &journal.backup,
    ) {
        Ok(report) => Ok(format!(
            "updated: {} file(s) replaced, {} added",
            report.replaced, report.added
        )),
        Err(error) => {
            let added = added_entries(&mut archive, &journal.sha256);
            match rollback_portable_swap(
                &journal.target,
                &journal.backup,
                added.as_deref(),
            ) {
                Ok(restored) => Err(format!(
                    "the update could not be applied ({error}); the previous version was put back ({restored} file(s))"
                )),
                Err(rollback) => Err(format!(
                    "the update could not be applied ({error}) and the previous version could not be fully restored ({rollback}); the originals are kept in {}",
                    journal.backup.display()
                )),
            }
        }
    }
}

/// Undo a swap that was under way, as far as the backup allows.
fn rollback(journal: &SwapJournal, why: &str) -> Result<String, String> {
    let added = std::fs::File::open(&journal.payload)
        .ok()
        .and_then(|file| added_entries(&mut BufReader::new(file), &journal.sha256));
    match rollback_portable_swap(&journal.target, &journal.backup, added.as_deref()) {
        Ok(restored) => Err(format!(
            "{why}: the previous version was put back ({restored} file(s)); run the update again"
        )),
        Err(error) => Err(format!(
            "{why} and the previous version could not be fully restored ({error}); the originals are kept in {}",
            journal.backup.display()
        )),
    }
}

/// The archive entries that had no original, for a rollback to remove.
fn added_entries(
    archive: &mut (impl std::io::Read + std::io::Seek),
    sha256: &str,
) -> Option<Vec<PathBuf>> {
    let entries = list_verified_entries(archive, sha256).ok()?;
    Some(entries.into_iter().map(|entry| entry.relative).collect())
}

/// Block for up to `= seconds` until the process `pid` is gone.
fn wait_for_exit(pid: u32, seconds: u32) {
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if pid == 0 {
        return;
    }
    // SAFETY: only a synchronize right is asked for; the handle, if any, is
    // owned below and closed once.
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) };
    let Ok(process) = process else {
        return;
    };
    let process = recycle::OwnedHandle(process);
    // SAFETY: the handle is live and carries `SYNCHRONIZE`.
    unsafe { WaitForSingleObject(process.raw(), seconds * 1000) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn installer_switch_set_matches_the_scope() {
        let per_user = installer_arguments(InstallScope::PerUser);
        assert_eq!(
            per_user[..4],
            [
                "/SILENT",
                "/CLOSEAPPLICATIONS",
                "/RESTARTAPPLICATIONS",
                "/NORESTART"
            ]
        );
        assert_eq!(per_user[4], "/CURRENTUSER");
        assert_eq!(installer_arguments(InstallScope::Machine)[4], "/ALLUSERS");
    }

    #[test]
    fn elevation_decision_matrix_covers_scope_and_token() {
        assert_eq!(
            installer_launch(InstallScope::PerUser, false),
            InstallerLaunch::Direct
        );
        assert_eq!(
            installer_launch(InstallScope::PerUser, true),
            InstallerLaunch::Direct
        );
        assert_eq!(
            installer_launch(InstallScope::Machine, true),
            InstallerLaunch::Direct
        );
        assert_eq!(
            installer_launch(InstallScope::Machine, false),
            InstallerLaunch::Elevated
        );
    }

    #[test]
    fn elevated_all_users_install_passes_the_expected_switch_set() {
        let arguments = installer_arguments(InstallScope::Machine);
        assert_eq!(
            arguments,
            vec![
                "/SILENT",
                "/CLOSEAPPLICATIONS",
                "/RESTARTAPPLICATIONS",
                "/NORESTART",
                "/ALLUSERS",
            ]
        );
        assert!(arguments.contains(&"/ALLUSERS"));
        assert!(!installer_arguments(InstallScope::PerUser).contains(&"/ALLUSERS"));
    }

    #[test]
    fn cancellation_display_is_retryable_wording() {
        let cancelled = UpdateLaunchError::from(ElevationError::Cancelled);
        assert_eq!(cancelled, UpdateLaunchError::Cancelled);
        assert_eq!(
            cancelled.to_string(),
            "Administrator approval was cancelled"
        );
        let failed = UpdateLaunchError::from(ElevationError::Failed("boom".into()));
        assert!(matches!(failed, UpdateLaunchError::Failed(_)));
    }

    #[test]
    fn temp_prefix_is_strict() {
        for name in [
            "rbu-update-0.4.0",
            "rbu-update-apply-1234.ps1",
            "rbu-update-x",
            "apply-1234-abcd.ps1",
            "rbu-swap-0123abcd",
        ] {
            assert!(is_update_temp_entry(name), "rejected {name:?}");
        }
        for name in [
            "rbu-update-",
            "rbu-update",
            "xrbu-update-1",
            "apply-",
            "rbu-swap-",
            "rbu-swap",
            "rbu-restart-1.json",
            "rbu-signature-cache",
            "unrelated.tmp",
            "",
        ] {
            assert!(!is_update_temp_entry(name), "accepted {name:?}");
        }
    }

    #[test]
    fn stale_temp_cleanup_only_touches_updater_staging() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        std::fs::create_dir(root.join("rbu-update-0.3.1-abc")).expect("old staging dir");
        std::fs::write(root.join("rbu-update-0.3.1-abc").join("staged.zip"), b"x")
            .expect("staged payload");
        std::fs::create_dir(root.join("rbu-update-0.3.2-def")).expect("newer staging dir");
        std::fs::write(root.join("apply-999-dead.ps1"), b"# helper").expect("old helper");
        // Kept: the current process helper, another RBU family, and a stranger.
        std::fs::write(root.join("apply-4242-beef.ps1"), b"# ours").expect("own helper");
        std::fs::write(root.join("rbu-restart-1.json"), b"{}").expect("restart handoff");
        std::fs::create_dir(root.join("not-rbu")).expect("foreign dir");
        std::fs::write(root.join("rbu-update"), b"no dash").expect("near miss file");
        // A swap folder from an interrupted run is past work; one written to in
        // this hour may still have its helper running.
        let old_swap = root.join("rbu-swap-dead");
        std::fs::create_dir(&old_swap).expect("old swap folder");
        std::fs::write(old_swap.join(HELPER_FILE), b"old").expect("old helper");
        let fresh_swap = root.join("rbu-swap-live");
        std::fs::create_dir(&fresh_swap).expect("fresh swap folder");
        std::fs::write(fresh_swap.join(HELPER_FILE), b"new").expect("fresh helper");
        let old = SystemTime::now() - Duration::from_secs(2 * 24 * 60 * 60);
        std::fs::File::options()
            .write(true)
            .open(old_swap.join(HELPER_FILE))
            .expect("open")
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .expect("age the old helper");

        let removed = cleanup_stale_update_temp_in(root, 4242);

        assert_eq!(
            removed, 4,
            "two staging dirs, the stale helper, the old swap"
        );
        assert!(!old_swap.exists(), "a swap folder past work is removed");
        assert!(
            fresh_swap.exists(),
            "a fresh swap folder is left to its helper"
        );
        assert!(!root.join("rbu-update-0.3.1-abc").exists());
        assert!(!root.join("rbu-update-0.3.2-def").exists());
        assert!(!root.join("apply-999-dead.ps1").exists());
        assert!(
            root.join("apply-4242-beef.ps1").exists(),
            "the running helper must survive"
        );
        assert!(root.join("rbu-restart-1.json").exists());
        assert!(root.join("not-rbu").exists());
        assert!(root.join("rbu-update").exists());
    }

    #[test]
    fn stale_temp_cleanup_is_harmless_without_a_temp_dir() {
        let temp = tempfile::tempdir().expect("temp dir");
        let missing = temp.path().join("no-such-directory");
        assert_eq!(cleanup_stale_update_temp_in(&missing, 1), 0);
    }

    #[test]
    fn staging_guard_removes_its_directory_on_drop() {
        let temp = tempfile::tempdir().expect("temp dir");
        let staging = temp.path().join("staging");
        std::fs::create_dir_all(staging.join("nested")).expect("staging dir");
        std::fs::write(staging.join("nested").join("payload"), b"x").expect("payload");

        drop(StagingGuard::new(staging.clone()));

        assert!(
            !staging.exists(),
            "an armed guard must remove its directory"
        );
    }

    #[test]
    fn kept_staging_guard_leaves_its_directory() {
        let temp = tempfile::tempdir().expect("temp dir");
        let staging = temp.path().join("staging");
        std::fs::create_dir_all(&staging).expect("staging dir");

        StagingGuard::new(staging.clone()).keep();

        assert!(staging.exists(), "a kept guard must leave its directory");
    }

    // ------------------------------------------------------ the swap helper

    fn zip_with(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, body) in files {
            writer
                .start_file(
                    *name,
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored),
                )
                .expect("start entry");
            writer.write_all(body).expect("write entry");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    fn sha256_of(bytes: &[u8]) -> String {
        rbu_core::update::sha256_reader(&mut std::io::Cursor::new(bytes)).expect("hash")
    }

    /// A swap folder holding a payload, next to a target with `app.txt` in it.
    fn staged_swap(
        temp: &Path,
        state: SwapState,
        payload: &[u8],
        sha256: &str,
    ) -> (PathBuf, PathBuf, PathBuf) {
        let dir = temp.join("rbu-swap-test");
        let target = temp.join("RBU");
        std::fs::create_dir(&dir).expect("swap dir");
        std::fs::create_dir(&target).expect("target dir");
        std::fs::write(dir.join(PAYLOAD_FILE), payload).expect("payload");
        let journal = SwapJournal {
            version: JOURNAL_VERSION,
            state,
            payload: dir.join(PAYLOAD_FILE),
            sha256: sha256.to_string(),
            target: target.clone(),
            backup: target.join(BACKUP_DIR).join("test"),
            wait_pid: 0,
            relaunch: None,
            cleanup: Vec::new(),
        };
        let journal_path = dir.join(JOURNAL_FILE);
        write_journal(&dir, &journal).expect("write journal");
        (dir, target, journal_path)
    }

    fn read_result(dir: &Path) -> SwapResult {
        let bytes = std::fs::read(dir.join(RESULT_FILE)).expect("result file");
        serde_json::from_slice(&bytes).expect("result json")
    }

    #[test]
    fn the_helper_switch_is_recognized_only_with_a_journal() {
        let switch = OsStr::new(SWAP_SWITCH);
        let journal = OsString::from(r"C:\swap\journal.json");
        let found = helper_switch([OsStr::new("--verbose"), switch, journal.as_os_str()]);
        assert_eq!(found, Some(PathBuf::from(r"C:\swap\journal.json")));
        assert_eq!(helper_switch([switch]), None);
        assert_eq!(helper_switch([OsStr::new("list")]), None);
    }

    #[test]
    fn the_journal_is_written_whole_and_read_back() {
        let temp = tempfile::tempdir().expect("temp dir");
        let journal = SwapJournal {
            version: JOURNAL_VERSION,
            state: SwapState::Prepared,
            payload: temp.path().join(PAYLOAD_FILE),
            sha256: "abc".into(),
            target: temp.path().join("target"),
            backup: temp.path().join("backup"),
            wait_pid: 17,
            relaunch: None,
            cleanup: vec![temp.path().join("staging")],
        };
        write_journal(temp.path(), &journal).expect("write");
        assert_eq!(
            read_journal(&temp.path().join(JOURNAL_FILE)).expect("read"),
            Some(journal)
        );
        assert!(
            !temp.path().join("journal.pending").exists(),
            "the sibling file is renamed away"
        );
        assert_eq!(
            read_journal(&temp.path().join("missing.json")).expect("read"),
            None
        );
    }

    #[test]
    fn a_prepared_journal_applies_the_verified_payload() {
        let temp = tempfile::tempdir().expect("temp dir");
        let payload = zip_with(&[("app.txt", b"v2"), ("sub/new.dll", b"n")]);
        let (dir, target, journal_path) = staged_swap(
            temp.path(),
            SwapState::Prepared,
            &payload,
            &sha256_of(&payload),
        );
        std::fs::write(target.join("app.txt"), b"v1").expect("original");

        let result = swap_or_rollback(&journal_path);

        assert!(result.applied, "{}", result.message);
        assert_eq!(
            std::fs::read(target.join("app.txt")).expect("installed"),
            b"v2"
        );
        assert_eq!(
            std::fs::read(target.join("sub").join("new.dll")).expect("added"),
            b"n"
        );
        assert!(
            !target.join(BACKUP_DIR).exists(),
            "the backup goes once the swap is over"
        );
        assert!(!journal_path.exists(), "a finished swap leaves no journal");
        assert_eq!(read_result(&dir), result);
    }

    #[test]
    fn a_payload_that_does_not_match_its_digest_changes_nothing() {
        let temp = tempfile::tempdir().expect("temp dir");
        let payload = zip_with(&[("app.txt", b"v2"), ("new.dll", b"n")]);
        let (dir, target, journal_path) = staged_swap(
            temp.path(),
            SwapState::Prepared,
            &payload,
            "0000notthedigest",
        );
        std::fs::write(target.join("app.txt"), b"v1").expect("original");

        let result = swap_or_rollback(&journal_path);

        assert!(!result.applied);
        assert!(result.message.contains("checksum"), "{}", result.message);
        assert_eq!(
            std::fs::read(target.join("app.txt")).expect("untouched"),
            b"v1"
        );
        assert!(!target.join("new.dll").exists());
        assert!(!target.join(BACKUP_DIR).exists());
        assert_eq!(read_result(&dir), result);
    }

    /// The helper died between replacing files and finishing: the next start
    /// must bring the previous version back and remove what was added.
    #[test]
    fn an_interrupted_swap_is_rolled_back() {
        let temp = tempfile::tempdir().expect("temp dir");
        let payload = zip_with(&[("app.txt", b"v2"), ("new.dll", b"n")]);
        let sha256 = sha256_of(&payload);
        let (dir, target, journal_path) =
            staged_swap(temp.path(), SwapState::Applying, &payload, &sha256);
        let backup = target.join(BACKUP_DIR).join("test");
        std::fs::create_dir_all(&backup).expect("backup dir");
        std::fs::write(backup.join("app.txt"), b"v1").expect("original in the backup");
        std::fs::write(target.join("app.txt"), b"v2").expect("half-swapped file");
        std::fs::write(target.join("new.dll"), b"n").expect("file the swap added");

        let result = swap_or_rollback(&journal_path);

        assert!(!result.applied);
        assert!(result.message.contains("put back"), "{}", result.message);
        assert_eq!(
            std::fs::read(target.join("app.txt")).expect("restored"),
            b"v1"
        );
        assert!(
            !target.join("new.dll").exists(),
            "the added file is removed"
        );
        assert!(!target.join(BACKUP_DIR).exists());
        assert!(!journal_path.exists());
        assert_eq!(read_result(&dir), result);
    }

    #[test]
    fn the_result_is_reported_once() {
        let temp = tempfile::tempdir().expect("temp dir");
        let folder = temp.path().join("rbu-swap-result");
        std::fs::create_dir(&folder).expect("swap folder");
        write_result(
            &folder.join(JOURNAL_FILE),
            &SwapResult {
                applied: true,
                message: "updated".into(),
            },
        );
        let roots = [temp.path().to_path_buf()];
        let expected = SwapResult {
            applied: true,
            message: "updated".into(),
        };
        assert_eq!(take_swap_result_in(&roots), Some(expected));
        assert_eq!(take_swap_result_in(&roots), None);
    }

    #[test]
    fn an_unfinished_stale_journal_is_resumed_and_a_fresh_one_left_alone() {
        let temp = tempfile::tempdir().expect("temp dir");
        let journal = SwapJournal {
            version: JOURNAL_VERSION,
            state: SwapState::Applying,
            payload: temp.path().join("payload.zip"),
            sha256: "abc".into(),
            target: temp.path().join("target"),
            backup: temp.path().join("backup"),
            wait_pid: 0,
            relaunch: None,
            cleanup: Vec::new(),
        };
        let stale = temp.path().join("rbu-swap-stale");
        let fresh = temp.path().join("rbu-swap-fresh");
        let finished = temp.path().join("rbu-swap-done");
        for folder in [&stale, &fresh, &finished] {
            std::fs::create_dir(folder).expect("folder");
        }
        write_journal(&stale, &journal).expect("journal");
        write_journal(&fresh, &journal).expect("journal");
        write_journal(
            &finished,
            &SwapJournal {
                state: SwapState::Done,
                ..journal.clone()
            },
        )
        .expect("journal");
        let old = SystemTime::now() - Duration::from_secs(10 * 60);
        std::fs::File::options()
            .write(true)
            .open(stale.join(JOURNAL_FILE))
            .expect("open")
            .set_times(std::fs::FileTimes::new().set_modified(old))
            .expect("age the journal");

        let pending = pending_journals_in(&[temp.path().to_path_buf()]);

        assert_eq!(pending, vec![stale.join(JOURNAL_FILE)]);
    }

    #[test]
    fn a_locked_payload_cannot_be_written_through_another_handle() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

        let temp = tempfile::tempdir().expect("temp dir");
        let payload = temp.path().join("payload.zip");
        std::fs::write(&payload, b"zip").expect("payload");
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&payload)
            .expect("hold");
        let mut reader = BufReader::new(&held);
        let mut first = [0u8; 3];
        reader
            .read_exact(&mut first)
            .expect("read through the handle");
        assert_eq!(&first, b"zip");

        assert!(
            std::fs::write(&payload, b"evil").is_err(),
            "the held payload must not be writable elsewhere"
        );
        assert!(
            std::fs::rename(&payload, temp.path().join("moved.zip")).is_err(),
            "the held payload must not be renameable elsewhere"
        );
        drop(reader);
        drop(held);
    }
}
