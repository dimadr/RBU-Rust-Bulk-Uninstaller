use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rbu_core::paths::SystemPaths;
use rbu_core::runner::{
    AppxRemover, LockingProcess, ProcessControl, ProcessLauncher, ProcessOutcome, QueueControl,
    QueueEvent, QueueItemStatus, RunnerDeps, RunnerError, RunningProcess, Sleeper,
    UninstallOptions, UninstallQueue,
};
use rbu_core::{
    AppEntry, AppSource, CommandSpec, InstallerType, RealFileSystem, RegistryError, RegistryHive,
    RegistryKey, RegistryRawValue, RegistryReader, RegistryValue, RegistryView, RestorePointError,
    RestorePointService,
};

#[derive(Clone)]
enum Behavior {
    Exit(i32),
    ExitAndRemove { code: i32, path: PathBuf },
    Timeout,
    LaunchError,
}

struct FakeLauncher {
    behaviors: Mutex<VecDeque<Behavior>>,
    launched: Mutex<Vec<String>>,
    specs: Mutex<Vec<CommandSpec>>,
    active: Arc<AtomicUsize>,
    max_active: Arc<AtomicUsize>,
    delay: Duration,
}

impl FakeLauncher {
    fn new(behaviors: impl IntoIterator<Item = Behavior>) -> Arc<Self> {
        Arc::new(Self {
            behaviors: Mutex::new(behaviors.into_iter().collect()),
            launched: Mutex::new(Vec::new()),
            specs: Mutex::new(Vec::new()),
            active: Arc::new(AtomicUsize::new(0)),
            max_active: Arc::new(AtomicUsize::new(0)),
            delay: Duration::ZERO,
        })
    }

    fn with_delay(self: Arc<Self>, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            behaviors: Mutex::new(self.behaviors.lock().unwrap().drain(..).collect()),
            launched: Mutex::new(Vec::new()),
            specs: Mutex::new(Vec::new()),
            active: Arc::new(AtomicUsize::new(0)),
            max_active: Arc::new(AtomicUsize::new(0)),
            delay,
        })
    }

    fn commands(&self) -> Vec<String> {
        self.launched.lock().unwrap().clone()
    }

    /// Every launched command, with the folders that own its program.
    fn specs(&self) -> Vec<CommandSpec> {
        self.specs.lock().unwrap().clone()
    }
}

impl ProcessLauncher for FakeLauncher {
    fn launch(&self, command: &CommandSpec) -> Result<Box<dyn RunningProcess>, RunnerError> {
        self.launched
            .lock()
            .unwrap()
            .push(command.command_line().to_string());
        self.specs.lock().unwrap().push(command.clone());
        let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(current, Ordering::SeqCst);
        let behavior = self
            .behaviors
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Behavior::Exit(0));
        if matches!(&behavior, Behavior::LaunchError) {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return Err(RunnerError::Launch("launch failed".into()));
        }
        Ok(Box::new(FakeProcess {
            active: self.active.clone(),
            behavior,
            delay: self.delay,
            done: false,
        }))
    }
}

struct FakeProcess {
    active: Arc<AtomicUsize>,
    behavior: Behavior,
    delay: Duration,
    done: bool,
}

impl RunningProcess for FakeProcess {
    fn id(&self) -> u32 {
        1
    }

    fn wait(&mut self, _timeout: Duration) -> Result<ProcessOutcome, RunnerError> {
        if self.done {
            return Ok(ProcessOutcome::Exited(0));
        }
        std::thread::sleep(self.delay);
        match &self.behavior {
            Behavior::Exit(code) => {
                self.done = true;
                self.active.fetch_sub(1, Ordering::SeqCst);
                Ok(ProcessOutcome::Exited(*code))
            }
            Behavior::ExitAndRemove { code, path } => {
                let _ = std::fs::remove_file(path);
                self.done = true;
                self.active.fetch_sub(1, Ordering::SeqCst);
                Ok(ProcessOutcome::Exited(*code))
            }
            Behavior::Timeout => Ok(ProcessOutcome::TimedOut),
            Behavior::LaunchError => unreachable!("a failed launch never yields a process"),
        }
    }

    fn terminate(&mut self) -> Result<(), RunnerError> {
        self.done = true;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
}

impl Drop for FakeProcess {
    fn drop(&mut self) {
        if !self.done {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

struct FakeRestore {
    calls: AtomicUsize,
    fail: bool,
}

impl FakeRestore {
    fn ok() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            fail: false,
        })
    }

    fn failing() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            fail: true,
        })
    }
}

impl RestorePointService for FakeRestore {
    fn create(&self, _description: &str) -> Result<(), RestorePointError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(RestorePointError::new(5))
        } else {
            Ok(())
        }
    }
}

struct FakeControl {
    locks: Vec<LockingProcess>,
    uninspectable: bool,
    killed: Mutex<Vec<u32>>,
}

impl FakeControl {
    fn empty() -> Arc<Self> {
        Arc::new(Self {
            locks: Vec::new(),
            uninspectable: false,
            killed: Mutex::new(Vec::new()),
        })
    }

    fn locking(pid: u32) -> Arc<Self> {
        Arc::new(Self {
            locks: vec![LockingProcess {
                pid,
                name: "locker.exe".to_string(),
            }],
            uninspectable: false,
            killed: Mutex::new(Vec::new()),
        })
    }

    /// Lock inspection itself fails, as it does when Restart Manager is unavailable.
    fn uninspectable() -> Arc<Self> {
        Arc::new(Self {
            locks: Vec::new(),
            uninspectable: true,
            killed: Mutex::new(Vec::new()),
        })
    }
}

impl ProcessControl for FakeControl {
    fn find_locking(&self, _path: &Path) -> Result<Vec<LockingProcess>, RunnerError> {
        if self.uninspectable {
            return Err(RunnerError::wait("restart manager unavailable".to_string()));
        }
        Ok(self.locks.clone())
    }

    fn terminate(&self, pid: u32) -> Result<(), RunnerError> {
        self.killed.lock().unwrap().push(pid);
        Ok(())
    }
}

struct FakeAppx {
    removed: Mutex<Vec<String>>,
}

impl FakeAppx {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            removed: Mutex::new(Vec::new()),
        })
    }
}

impl AppxRemover for FakeAppx {
    fn remove(&self, package_full_name: &str) -> Result<(), RunnerError> {
        self.removed
            .lock()
            .unwrap()
            .push(package_full_name.to_string());
        Ok(())
    }
}

struct NoSleep;

impl Sleeper for NoSleep {
    fn sleep(&self, _duration: Duration) {}
}

struct FakeRegistry {
    present: Mutex<HashSet<RegistryKey>>,
}

impl FakeRegistry {
    fn empty() -> Arc<Self> {
        Arc::new(Self {
            present: Mutex::new(HashSet::new()),
        })
    }

    fn with_key(self: Arc<Self>, key: RegistryKey) -> Arc<Self> {
        self.present.lock().unwrap().insert(key);
        self
    }
}

impl RegistryReader for FakeRegistry {
    fn subkeys(&self, key: &RegistryKey) -> Result<Vec<String>, RegistryError> {
        if self.present.lock().unwrap().contains(key) {
            Ok(Vec::new())
        } else {
            Err(RegistryError::new(2, "key not found"))
        }
    }

    fn values(&self, _key: &RegistryKey) -> Result<Vec<RegistryValue>, RegistryError> {
        Ok(Vec::new())
    }

    fn raw_values(&self, _key: &RegistryKey) -> Result<Vec<RegistryRawValue>, RegistryError> {
        Ok(Vec::new())
    }
}

fn deps(
    launcher: Arc<dyn ProcessLauncher>,
    restore_points: Arc<dyn RestorePointService>,
    process_control: Arc<dyn ProcessControl>,
    appx_remover: Arc<dyn AppxRemover>,
) -> RunnerDeps {
    deps_with_registry(
        launcher,
        restore_points,
        process_control,
        appx_remover,
        FakeRegistry::empty(),
    )
}

fn deps_with_registry(
    launcher: Arc<dyn ProcessLauncher>,
    restore_points: Arc<dyn RestorePointService>,
    process_control: Arc<dyn ProcessControl>,
    appx_remover: Arc<dyn AppxRemover>,
    registry: Arc<dyn RegistryReader>,
) -> RunnerDeps {
    RunnerDeps {
        launcher,
        restore_points,
        process_control,
        appx_remover,
        registry,
        fs: Arc::new(RealFileSystem),
        sleeper: Arc::new(NoSleep),
        elevated: false,
        paths: SystemPaths::default(),
    }
}

fn app(
    dir: &Path,
    id: &str,
    installer_type: InstallerType,
    source: AppSource,
    quiet: bool,
) -> AppEntry {
    let exe = dir.join(format!("{id}.exe"));
    std::fs::write(&exe, b"MZ").unwrap();
    let mut entry = AppEntry::new(id, id, source);
    entry.installer_type = installer_type;
    entry.install_location = Some(dir.to_path_buf());
    entry.uninstall_string = Some(format!("\"{}\" /uninstall", exe.display()));
    if quiet {
        entry.quiet_uninstall_string = Some(format!("\"{}\" /S", exe.display()));
    }
    entry
}

fn chromium_app(dir: &Path, id: &str) -> AppEntry {
    let exe = dir.join("setup.exe");
    std::fs::write(&exe, b"MZ").unwrap();
    let command = format!("\"{}\" --uninstall", exe.display());
    let mut entry = AppEntry::new(id, id, AppSource::Registry);
    entry.installer_type = InstallerType::Unknown;
    entry.install_location = Some(dir.to_path_buf());
    entry.uninstall_string = Some(command.clone());
    entry.quiet_uninstall_string = Some(command);
    entry
}

fn uninstall_key(id: &str) -> RegistryKey {
    RegistryKey::new(
        RegistryHive::Hkcu,
        RegistryView::Native64,
        format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{id}"),
    )
}

fn run(
    apps: Vec<AppEntry>,
    options: UninstallOptions,
    deps: RunnerDeps,
) -> rbu_core::runner::QueueSummary {
    let (queue, events) = UninstallQueue::new(apps, options, deps);
    let summary = queue.run();
    drop(events);
    summary
}

fn base_options() -> UninstallOptions {
    UninstallOptions {
        create_restore_point: false,
        retry_delay: Duration::ZERO,
        ..UninstallOptions::default()
    }
}

#[test]
fn dry_run_spawns_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([]);
    let restore = FakeRestore::ok();
    let options = UninstallOptions {
        dry_run: true,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            restore.clone(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::DryRun);
    assert!(launcher.commands().is_empty());
    assert_eq!(restore.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn launch_failure_does_not_invent_an_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        base_options(),
        deps(
            FakeLauncher::new([Behavior::LaunchError]),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(
        summary.results[0].exit_code, None,
        "a launch that never produced a process has no exit code"
    );
}

#[test]
fn quiet_success_creates_restore_point() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0)]);
    let restore = FakeRestore::ok();
    let options = UninstallOptions {
        create_restore_point: true,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            restore.clone(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 1);
    assert_eq!(summary.results[0].exit_code, Some(0));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(restore.calls.load(Ordering::SeqCst), 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(launcher.commands()[0].ends_with(" /S"));
}

#[test]
fn custom_quiet_override_appends_tokenized_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0)]);
    let mut options = UninstallOptions {
        create_restore_point: false,
        ..base_options()
    };
    options.quiet_overrides.insert(
        "demo".into(),
        r#"/VERYSILENT /DIR="C:\Program Files\Demo""#.into(),
    );
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Unknown,
            AppSource::Registry,
            false,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 1);
    let command = &launcher.commands()[0];
    assert!(
        command.ends_with(r#"/uninstall /VERYSILENT "/DIR=C:\Program Files\Demo""#),
        "override tokens are appended as argv entries: {command}"
    );
}

#[test]
fn custom_quiet_override_is_scoped_to_its_app_and_to_quiet_mode() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0)]);
    let mut options = UninstallOptions {
        create_restore_point: false,
        quiet: false,
        ..base_options()
    };
    options
        .quiet_overrides
        .insert("solo".into(), "/VERYSILENT".into());
    run(
        vec![app(
            dir.path(),
            "solo",
            InstallerType::Unknown,
            AppSource::Registry,
            false,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert!(
        launcher.commands()[0].ends_with("/uninstall"),
        "a quiet override must not leak into an interactive run"
    );

    let launcher = FakeLauncher::new([Behavior::Exit(0)]);
    let mut options = UninstallOptions {
        create_restore_point: false,
        ..base_options()
    };
    options
        .quiet_overrides
        .insert("someone-else".into(), "/VERYSILENT".into());
    run(
        vec![app(
            dir.path(),
            "solo",
            InstallerType::Unknown,
            AppSource::Registry,
            false,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert!(
        !launcher.commands()[0].contains("/VERYSILENT"),
        "an override keyed to a different app must not apply"
    );
}

#[test]
fn whitespace_quiet_override_preserves_interactive_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(1), Behavior::Exit(1), Behavior::Exit(1)]);
    let mut options = base_options();
    assert!(options.quiet, "test requires quiet mode");
    options.quiet_overrides.insert("demo".into(), "   ".into());
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Unknown,
            AppSource::Registry,
            false,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(
        summary.results[0].attempts, 1,
        "a whitespace-only override must not flip the interactive fallback to a retryable silent run"
    );
    assert_eq!(launcher.commands().len(), 1);
    assert!(
        launcher.commands()[0].ends_with(" /uninstall"),
        "no override tokens should be appended: {}",
        launcher.commands()[0]
    );
}

#[test]
fn reboot_exit_code_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(3010)]);
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Msi,
            AppSource::Msi,
            true,
        )],
        base_options(),
        deps(
            launcher,
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.reboot_required(), 1);
    assert_eq!(summary.results[0].status, QueueItemStatus::RebootRequired);
}

#[test]
fn chromium_exit_19_is_success_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(19)]);
    let summary = run(
        vec![chromium_app(dir.path(), "chromium")],
        base_options(),
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results.len(), 1);
    assert_eq!(summary.results[0].status, QueueItemStatus::Succeeded);
    assert_eq!(summary.results[0].exit_code, Some(19));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
}

#[test]
fn chromium_exit_29_requires_reboot() {
    let dir = tempfile::tempdir().unwrap();
    let summary = run(
        vec![chromium_app(dir.path(), "chromium")],
        base_options(),
        deps(
            FakeLauncher::new([Behavior::Exit(29)]),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::RebootRequired);
    assert_eq!(summary.results[0].exit_code, Some(29));
    assert_eq!(summary.reboot_required(), 1);
}

#[test]
fn chromium_exit_21_is_cancelled_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(21), Behavior::Exit(0)]);
    let summary = run(
        vec![chromium_app(dir.path(), "chromium")],
        base_options(),
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Cancelled);
    assert_eq!(summary.results[0].exit_code, Some(21));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
}

#[test]
fn nonzero_exit_after_verified_removal_succeeds_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("helium.exe");
    let launcher = FakeLauncher::new([Behavior::ExitAndRemove {
        code: 20,
        path: exe,
    }]);
    let summary = run(
        vec![app(
            dir.path(),
            "helium",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        base_options(),
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results.len(), 1);
    assert_eq!(summary.results[0].status, QueueItemStatus::Succeeded);
    assert_eq!(summary.results[0].exit_code, Some(20));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert_eq!(summary.succeeded(), 1);
    assert_eq!(summary.failed(), 0);
    let message = summary.results[0].message.as_deref().unwrap_or("");
    assert!(
        message.contains("code 20") && message.contains("removed"),
        "warning must explain the verified removal: {message}"
    );
}

#[test]
fn chromium_exit_20_with_removed_registry_and_exe_succeeds_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let key = uninstall_key("chromium");
    let exe = dir.path().join("setup.exe");
    let launcher = FakeLauncher::new([Behavior::ExitAndRemove {
        code: 20,
        path: exe,
    }]);
    let mut entry = chromium_app(dir.path(), "chromium");
    entry.registry_key = Some(key.clone());
    let summary = run(
        vec![entry],
        base_options(),
        deps_with_registry(
            launcher,
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
            FakeRegistry::empty(),
        ),
    );
    assert_eq!(summary.results.len(), 1);
    assert_eq!(summary.results[0].status, QueueItemStatus::Succeeded);
    assert_eq!(summary.results[0].exit_code, Some(20));
    assert!(summary.results[0]
        .message
        .as_deref()
        .unwrap_or("")
        .contains("removed"));
    assert_eq!(summary.succeeded(), 1);
}

#[test]
fn chromium_exit_20_still_installed_stays_failed_with_diagnostic() {
    let dir = tempfile::tempdir().unwrap();
    let options = UninstallOptions {
        max_retries: 0,
        ..base_options()
    };
    let summary = run(
        vec![chromium_app(dir.path(), "chromium")],
        options,
        deps(
            FakeLauncher::new([Behavior::Exit(20)]),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(summary.results[0].exit_code, Some(20));
    assert_eq!(summary.failed(), 1);
    let message = summary.results[0].message.as_deref().unwrap_or("");
    assert!(
        message.contains("UNINSTALL_FAILED (20)"),
        "Chromium diagnostic must name UNINSTALL_FAILED (20): {message}"
    );
}

#[test]
fn chromium_exit_20_with_registry_key_still_present_stays_failed() {
    let dir = tempfile::tempdir().unwrap();
    let key = uninstall_key("chromium");
    let exe = dir.path().join("setup.exe");
    let launcher = FakeLauncher::new([Behavior::ExitAndRemove {
        code: 20,
        path: exe,
    }]);
    let registry = FakeRegistry::empty().with_key(key.clone());
    let mut entry = chromium_app(dir.path(), "chromium");
    entry.registry_key = Some(key);
    let summary = run(
        vec![entry],
        UninstallOptions {
            max_retries: 0,
            ..base_options()
        },
        deps_with_registry(
            launcher,
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
            registry,
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(summary.failed(), 1);
    assert!(summary.results[0]
        .message
        .as_deref()
        .unwrap_or("")
        .contains("UNINSTALL_FAILED (20)"));
}

#[test]
fn msi_lane_runs_one_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0), Behavior::Exit(0)])
        .with_delay(Duration::from_millis(30));
    let options = UninstallOptions {
        parallel_non_msi: 2,
        ..base_options()
    };
    let summary = run(
        vec![
            app(
                dir.path(),
                "first",
                InstallerType::Msi,
                AppSource::Msi,
                true,
            ),
            app(
                dir.path(),
                "second",
                InstallerType::Msi,
                AppSource::Msi,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 2);
    assert_eq!(launcher.max_active.load(Ordering::SeqCst), 1);
}

#[test]
fn non_msi_lane_runs_in_parallel() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0), Behavior::Exit(0)])
        .with_delay(Duration::from_millis(60));
    let options = UninstallOptions {
        parallel_non_msi: 2,
        ..base_options()
    };
    let summary = run(
        vec![
            app(
                dir.path(),
                "first",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "second",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 2);
    assert_eq!(launcher.max_active.load(Ordering::SeqCst), 2);
}

#[test]
fn retries_msi_busy_then_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(1618), Behavior::Exit(0)]);
    let options = UninstallOptions {
        max_retries: 2,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Msi,
            AppSource::Msi,
            true,
        )],
        options,
        deps(
            launcher,
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 1);
    assert_eq!(summary.results[0].attempts, 2);
}

#[test]
fn unelevated_msi_1603_is_not_retried() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(1603), Behavior::Exit(0)]);
    let options = UninstallOptions {
        max_retries: 2,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Msi,
            AppSource::Msi,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(summary.results[0]
        .message
        .as_deref()
        .unwrap_or_default()
        .contains("cannot elevate"));
}

#[test]
fn interactive_cancel_is_not_retried() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(1223), Behavior::Exit(0)]);
    let options = UninstallOptions {
        max_retries: 2,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Nsis,
            AppSource::Registry,
            false,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Cancelled);
    assert_eq!(summary.results[0].exit_code, Some(1223));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
}

#[test]
fn restore_failure_aborts_before_launch() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([]);
    let restore = FakeRestore::failing();
    let options = UninstallOptions {
        create_restore_point: true,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Msi,
            AppSource::Msi,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            restore,
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert!(summary.aborted);
    assert!(launcher.commands().is_empty());
    // An aborted batch must still identify the applications it cancelled.
    assert_eq!(summary.results.len(), 1);
    assert_eq!(summary.results[0].app_id, "demo");
    assert_eq!(summary.results[0].display_name, "demo");
    assert_eq!(summary.results[0].status, QueueItemStatus::Cancelled);
}

#[test]
fn skip_current_is_consumed_even_when_the_app_is_already_skipped() {
    use rbu_core::runner::QueueControl;

    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0)]);
    let options = base_options();
    let (queue, events) = UninstallQueue::new(
        vec![
            app(
                dir.path(),
                "one",
                InstallerType::InnoSetup,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "two",
                InstallerType::InnoSetup,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    events
        .control
        .send(QueueControl::SkipApp {
            app_id: "one".into(),
        })
        .unwrap();
    events.control.send(QueueControl::SkipCurrent).unwrap();

    let summary = queue.run();
    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    assert_eq!(
        summary.results[1].status,
        QueueItemStatus::Succeeded,
        "the one-shot skip must not leak onto the next application"
    );
    assert_eq!(launcher.commands().len(), 1);
}

#[test]
fn timeout_marks_item_timed_out() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Timeout]);
    let options = UninstallOptions {
        timeout: Duration::from_millis(1),
        max_retries: 0,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::TimedOut);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(launcher.commands().len(), 1);
}

#[test]
fn timeout_retry_emits_no_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Timeout, Behavior::Timeout]);
    let options = UninstallOptions {
        timeout: Duration::from_millis(1),
        max_retries: 1,
        ..base_options()
    };
    let (queue, events) = UninstallQueue::new(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let summary = queue.run();
    let events: Vec<QueueEvent> = events.events.try_iter().collect();

    let retrying: Vec<Option<i32>> = events
        .iter()
        .filter_map(|event| match event {
            QueueEvent::AppRetrying { exit_code, .. } => Some(*exit_code),
            _ => None,
        })
        .collect();
    assert_eq!(retrying, [None], "a timeout retry has no real exit code");
    assert_eq!(summary.results[0].status, QueueItemStatus::TimedOut);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(summary.results[0].attempts, 2);
    assert_eq!(launcher.commands().len(), 2);
}

/// Run one app whose process never exits, send `control` once it has started,
/// and return the summary plus the launcher observations.
fn run_midrun_control(
    control: QueueControl,
) -> (rbu_core::runner::QueueSummary, Arc<FakeLauncher>) {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Timeout]);
    let options = UninstallOptions {
        timeout: Duration::from_secs(60),
        max_retries: 0,
        ..base_options()
    };
    let (queue, events) = UninstallQueue::new(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let handle = std::thread::spawn(move || queue.run());
    loop {
        match events.events.recv_timeout(Duration::from_secs(5)) {
            Ok(QueueEvent::AppStarted { .. }) => break,
            Ok(_) => continue,
            Err(error) => panic!("queue did not start: {error}"),
        }
    }
    events.control.send(control).unwrap();
    let summary = handle.join().unwrap();
    (summary, launcher)
}

#[test]
fn midrun_skip_current_skips_without_exit_code() {
    let (summary, launcher) = run_midrun_control(QueueControl::SkipCurrent);
    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(summary.results[0].message.as_deref(), Some("skipped"));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(!summary.aborted);
}

#[test]
fn midrun_abort_cancels_without_exit_code() {
    let (summary, launcher) = run_midrun_control(QueueControl::Abort);
    assert_eq!(summary.results[0].status, QueueItemStatus::Cancelled);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(summary.results[0].message.as_deref(), Some("queue aborted"));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(summary.aborted);
}

/// Run one app until it reaches a retry wait, send `control`, and return the
/// summary plus the launcher observations.
fn run_control_during_retry(
    behavior: Behavior,
    options: UninstallOptions,
    control: QueueControl,
) -> (rbu_core::runner::QueueSummary, Arc<FakeLauncher>) {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([behavior]);
    let (queue, events) = UninstallQueue::new(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let handle = std::thread::spawn(move || queue.run());
    loop {
        match events.events.recv_timeout(Duration::from_secs(5)) {
            Ok(QueueEvent::AppRetrying { .. }) => break,
            Ok(_) => continue,
            Err(error) => panic!("queue did not reach retry wait: {error}"),
        }
    }
    events.control.send(control).unwrap();
    let summary = handle.join().unwrap();
    (summary, launcher)
}

#[test]
fn retry_wait_skip_current_skips_without_exit_code() {
    let options = UninstallOptions {
        max_retries: 2,
        retry_delay: Duration::from_secs(60),
        ..base_options()
    };
    let (summary, launcher) =
        run_control_during_retry(Behavior::Exit(1), options, QueueControl::SkipCurrent);
    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(summary.results[0].message.as_deref(), Some("skipped"));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(!summary.aborted);
}

#[test]
fn retry_wait_skip_app_skips_without_exit_code() {
    let options = UninstallOptions {
        timeout: Duration::from_millis(1),
        max_retries: 1,
        retry_delay: Duration::from_secs(60),
        ..base_options()
    };
    let (summary, launcher) = run_control_during_retry(
        Behavior::Timeout,
        options,
        QueueControl::SkipApp {
            app_id: "demo".into(),
        },
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(!summary.aborted);
}

#[test]
fn retry_wait_abort_cancels_without_exit_code() {
    let options = UninstallOptions {
        max_retries: 2,
        retry_delay: Duration::from_secs(60),
        ..base_options()
    };
    let (summary, launcher) =
        run_control_during_retry(Behavior::Exit(1), options, QueueControl::Abort);
    assert_eq!(summary.results[0].status, QueueItemStatus::Cancelled);
    assert_eq!(summary.results[0].exit_code, None);
    assert_eq!(summary.results[0].message.as_deref(), Some("queue aborted"));
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(launcher.commands().len(), 1);
    assert!(summary.aborted);
}

#[test]
fn appx_package_is_removed_by_full_name() {
    let mut entry = AppEntry::new("appx:Demo_1.0_x64__abc", "Demo", AppSource::AppX);
    entry.installer_type = InstallerType::AppX;
    let appx = FakeAppx::new();
    let summary = run(
        vec![entry],
        base_options(),
        deps(
            FakeLauncher::new([]),
            FakeRestore::ok(),
            FakeControl::empty(),
            appx.clone(),
        ),
    );
    assert_eq!(summary.succeeded(), 1);
    assert_eq!(
        appx.removed.lock().unwrap().as_slice(),
        ["Demo_1.0_x64__abc"]
    );
}

#[test]
fn steam_protocol_is_skipped() {
    let mut entry = AppEntry::new("steam:730", "CS2", AppSource::Steam);
    entry.installer_type = InstallerType::Steam;
    entry.uninstall_string = Some("steam://uninstall/730".to_string());
    let launcher = FakeLauncher::new([]);
    let summary = run(
        vec![entry],
        base_options(),
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    assert!(launcher.commands().is_empty());
}

#[test]
fn locking_process_is_terminated_when_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0)]);
    let control = FakeControl::locking(42);
    let options = UninstallOptions {
        auto_kill_locking_processes: true,
        ..base_options()
    };
    let summary = run(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher,
            FakeRestore::ok(),
            control.clone(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 1);
    assert_eq!(control.killed.lock().unwrap().as_slice(), [42]);
}

#[test]
fn a_program_relative_to_the_current_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for program in [
        r".\unins000.exe",
        r"bin\unins000.exe",
        "C:unins000.exe",
        r"\unins000.exe",
    ] {
        let mut entry = AppEntry::new("demo", "Demo", AppSource::Registry);
        entry.installer_type = InstallerType::InnoSetup;
        entry.install_location = Some(dir.path().to_path_buf());
        entry.uninstall_string = Some(program.to_string());
        entry.quiet_uninstall_string = Some(program.to_string());
        let launcher = FakeLauncher::new([]);
        let summary = run(
            vec![entry],
            UninstallOptions {
                quiet: true,
                ..base_options()
            },
            deps(
                launcher.clone(),
                FakeRestore::ok(),
                FakeControl::empty(),
                FakeAppx::new(),
            ),
        );
        let result = &summary.results[0];
        assert_eq!(result.status, QueueItemStatus::Skipped, "{program}");
        assert!(
            result
                .message
                .as_deref()
                .unwrap_or("")
                .contains("absolute path or a bare name"),
            "{program}: {:?}",
            result.message
        );
        assert!(launcher.commands().is_empty(), "{program}");
    }
}

#[test]
fn bare_uninstaller_names_carry_the_folders_that_own_them() {
    let dir = tempfile::tempdir().unwrap();
    let paths = SystemPaths {
        local_appdata: Some(dir.path().join("LocalAppData")),
        ..SystemPaths::default()
    };

    let mut winget = AppEntry::new("winget:Git.Git", "Git", AppSource::Winget);
    winget.installer_type = InstallerType::Winget;
    winget.uninstall_string = Some(r#"winget uninstall --id "Git.Git" --silent"#.into());
    winget.quiet_uninstall_string = winget.uninstall_string.clone();

    let mut registry = AppEntry::new("demo", "Demo", AppSource::Registry);
    registry.installer_type = InstallerType::Unknown;
    registry.install_location = Some(dir.path().join("Demo"));
    registry.uninstall_string = Some("msiexec.exe /X{GUID}".into());
    registry.quiet_uninstall_string = registry.uninstall_string.clone();

    let launcher = FakeLauncher::new([]);
    let summary = run(
        vec![winget, registry],
        UninstallOptions {
            quiet: true,
            ..base_options()
        },
        RunnerDeps {
            paths,
            ..deps(
                launcher.clone(),
                FakeRestore::ok(),
                FakeControl::empty(),
                FakeAppx::new(),
            )
        },
    );
    assert_eq!(summary.results.len(), 2);
    assert!(summary
        .results
        .iter()
        .all(|result| result.status == QueueItemStatus::Succeeded));

    let specs = launcher.specs();
    let winget = specs
        .iter()
        .find(|spec| {
            spec.program
                .to_string_lossy()
                .eq_ignore_ascii_case("winget")
        })
        .expect("winget was launched");
    assert_eq!(
        winget.owner_roots.as_deref(),
        Some([dir.path().join(r"LocalAppData\Microsoft\WindowsApps")].as_slice())
    );
    let msiexec = specs
        .iter()
        .find(|spec| {
            spec.program
                .to_string_lossy()
                .eq_ignore_ascii_case("msiexec.exe")
        })
        .expect("msiexec was launched");
    assert_eq!(
        msiexec.owner_roots.as_deref(),
        Some([dir.path().join("Demo")].as_slice())
    );
}

#[test]
fn missing_uninstaller_is_skipped() {
    let mut entry = AppEntry::new("demo", "Demo", AppSource::Registry);
    entry.installer_type = InstallerType::InnoSetup;
    entry.uninstall_string = Some(r"C:\missing\unins000.exe".to_string());
    let launcher = FakeLauncher::new([]);
    let summary = run(
        vec![entry],
        base_options(),
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    assert!(launcher.commands().is_empty());
}

#[test]
fn lock_inspection_failure_reports_one_terminal_event() {
    // This path used to announce a skip twice (a separate skip event plus the
    // finished event), which made the wizard count one app as two. The queue
    // must emit exactly one terminal event per app.
    let dir = tempfile::tempdir().unwrap();
    let (queue, events) = UninstallQueue::new(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::InnoSetup,
            AppSource::Registry,
            true,
        )],
        base_options(),
        deps(
            FakeLauncher::new([]),
            FakeRestore::ok(),
            FakeControl::uninspectable(),
            FakeAppx::new(),
        ),
    );
    let summary = queue.run();
    let events: Vec<QueueEvent> = events.events.try_iter().collect();

    assert_eq!(summary.results[0].status, QueueItemStatus::Skipped);
    let finished = events
        .iter()
        .filter(|event| matches!(event, QueueEvent::AppFinished { .. }))
        .count();
    assert_eq!(finished, 1, "exactly one terminal event per app");
    let message = summary.results[0].message.clone().unwrap_or_default();
    assert!(
        message.contains("could not inspect locking processes"),
        "reason should survive on the finished result: {message}"
    );
}

// ---------------------------------------------------------------------------
// Phase 4 queue ordering, retry/terminate controls, concurrency, and hooks.
// ---------------------------------------------------------------------------

struct RealSleeper;

impl Sleeper for RealSleeper {
    fn sleep(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

#[derive(Clone)]
struct Rule {
    needle: &'static str,
    delay: Duration,
    code: i32,
    block_until_terminated: bool,
}

struct RuleLauncher {
    rules: Vec<Rule>,
    launched: Mutex<Vec<String>>,
    terminated: Arc<AtomicUsize>,
}

struct RuleProcess {
    delay: Duration,
    code: i32,
    block_until_terminated: bool,
    done: bool,
    terminated: Arc<AtomicUsize>,
}

impl RuleLauncher {
    fn new(rules: Vec<Rule>) -> Arc<Self> {
        Arc::new(Self {
            rules,
            launched: Mutex::new(Vec::new()),
            terminated: Arc::new(AtomicUsize::new(0)),
        })
    }

    fn launched_count(&self, needle: &str) -> usize {
        self.launched
            .lock()
            .unwrap()
            .iter()
            .filter(|command| command.contains(needle))
            .count()
    }
}

impl ProcessLauncher for RuleLauncher {
    fn launch(&self, command: &CommandSpec) -> Result<Box<dyn RunningProcess>, RunnerError> {
        let line = command.command_line();
        self.launched.lock().unwrap().push(line.clone());
        let rule = self
            .rules
            .iter()
            .find(|rule| line.contains(rule.needle))
            .cloned()
            .unwrap_or(Rule {
                needle: "",
                delay: Duration::ZERO,
                code: 0,
                block_until_terminated: false,
            });
        Ok(Box::new(RuleProcess {
            delay: rule.delay,
            code: rule.code,
            block_until_terminated: rule.block_until_terminated,
            done: false,
            terminated: self.terminated.clone(),
        }))
    }
}

impl RunningProcess for RuleProcess {
    fn id(&self) -> u32 {
        7
    }

    fn wait(&mut self, timeout: Duration) -> Result<ProcessOutcome, RunnerError> {
        if self.done {
            return Ok(ProcessOutcome::Exited(self.code));
        }
        if self.block_until_terminated {
            let started = std::time::Instant::now();
            loop {
                if self.done {
                    return Ok(ProcessOutcome::Exited(0));
                }
                if started.elapsed() >= timeout {
                    return Ok(ProcessOutcome::TimedOut);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        std::thread::sleep(self.delay);
        self.done = true;
        Ok(ProcessOutcome::Exited(self.code))
    }

    fn terminate(&mut self) -> Result<(), RunnerError> {
        if !self.done {
            self.done = true;
            self.terminated.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

fn spawn_queue(
    apps: Vec<AppEntry>,
    options: UninstallOptions,
    deps: RunnerDeps,
) -> (
    std::sync::mpsc::Sender<QueueControl>,
    std::sync::mpsc::Receiver<QueueEvent>,
    std::thread::JoinHandle<rbu_core::runner::QueueSummary>,
) {
    let (queue, events) = UninstallQueue::new(apps, options, deps);
    let handle = std::thread::spawn(move || queue.run());
    (events.control, events.events, handle)
}

#[test]
fn loud_first_plan_is_stable_and_default_options_stay_serial() {
    let dir = tempfile::tempdir().unwrap();
    let apps = vec![
        app(
            dir.path(),
            "quiet-1",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        ),
        app(
            dir.path(),
            "loud-1",
            InstallerType::Nsis,
            AppSource::Registry,
            false,
        ),
        app(
            dir.path(),
            "quiet-2",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        ),
        app(
            dir.path(),
            "loud-2",
            InstallerType::Nsis,
            AppSource::Registry,
            false,
        ),
    ];
    let options = base_options();
    assert_eq!(options.parallel_non_msi, 1);
    assert!(options.quiet);
    let order = rbu_core::plan_queue_orders(&apps, &options, &RealFileSystem);
    assert_eq!(order, vec![1, 3, 0, 2]);
    let dry = UninstallOptions {
        dry_run: true,
        ..base_options()
    };
    assert_eq!(
        rbu_core::plan_queue_orders(&apps, &dry, &RealFileSystem),
        order
    );
}

#[test]
fn parallel_workers_never_exceed_configured_limit() {
    let dir = tempfile::tempdir().unwrap();
    let apps: Vec<AppEntry> = (0..6)
        .map(|index| {
            app(
                dir.path(),
                &format!("worker-{index}"),
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            )
        })
        .collect();
    let launcher =
        FakeLauncher::new((0..6).map(|_| Behavior::Exit(0))).with_delay(Duration::from_millis(50));
    let options = UninstallOptions {
        parallel_non_msi: 3,
        ..base_options()
    };
    let summary = run(
        apps,
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.succeeded(), 6);
    assert_eq!(summary.results.len(), 6);
    assert!(
        launcher.max_active.load(Ordering::SeqCst) <= 3,
        "at most three non-MSI workers may run at once"
    );
    assert_eq!(launcher.max_active.load(Ordering::SeqCst), 3);
}

#[test]
fn manual_retry_wakes_automatic_retry_wait_immediately() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(1), Behavior::Exit(0)]);
    let options = UninstallOptions {
        max_retries: 2,
        retry_delay: Duration::from_secs(3),
        ..base_options()
    };
    let deps = RunnerDeps {
        sleeper: Arc::new(RealSleeper),
        ..deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        )
    };
    let (control, events, handle) = spawn_queue(
        vec![app(
            dir.path(),
            "retry-wake",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        options,
        deps,
    );
    let started = std::time::Instant::now();
    let mut summary = None;
    while started.elapsed() < Duration::from_secs(5) {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppRetrying { .. } => {
                let _ = control.send(QueueControl::Retry {
                    app_id: "retry-wake".into(),
                });
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("queue must finish");
    handle.join().unwrap();
    assert_eq!(summary.results[0].status, QueueItemStatus::Succeeded);
    assert_eq!(summary.results[0].attempts, 2);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "Retry should wake the 3s backoff immediately"
    );
}

#[test]
fn manual_retry_reenqueues_failed_app_and_overwrites_summary() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(1), Behavior::Exit(0), Behavior::Exit(0)])
        .with_delay(Duration::from_millis(100));
    let options = UninstallOptions {
        max_retries: 0,
        parallel_non_msi: 1,
        ..base_options()
    };
    let (control, events, handle) = spawn_queue(
        vec![
            app(
                dir.path(),
                "flaky",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "second",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let mut retried = false;
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppFinished { result } if result.app_id == "flaky" && !retried => {
                assert_eq!(result.status, QueueItemStatus::Failed);
                retried = true;
                let _ = control.send(QueueControl::Retry {
                    app_id: "flaky".into(),
                });
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("queue must finish");
    handle.join().unwrap();
    assert_eq!(
        summary.results.len(),
        2,
        "results overwrite by original index"
    );
    assert_eq!(summary.results[0].app_id, "flaky");
    assert_eq!(summary.results[0].status, QueueItemStatus::Succeeded);
    assert_eq!(summary.results[1].status, QueueItemStatus::Succeeded);
    assert_eq!(summary.succeeded(), 2);
    assert_eq!(launcher.commands().len(), 3);
}

#[test]
fn manual_retry_is_bounded_to_three_attempts() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = RuleLauncher::new(vec![
        Rule {
            needle: "flaky.exe",
            delay: Duration::from_millis(5),
            code: 1,
            block_until_terminated: false,
        },
        Rule {
            needle: "anchor.exe",
            delay: Duration::from_millis(500),
            code: 0,
            block_until_terminated: false,
        },
    ]);
    let options = UninstallOptions {
        max_retries: 0,
        parallel_non_msi: 2,
        ..base_options()
    };
    let (control, events, handle) = spawn_queue(
        vec![
            app(
                dir.path(),
                "flaky",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "anchor",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppFinished { result } if result.app_id == "flaky" => {
                let _ = control.send(QueueControl::Retry {
                    app_id: "flaky".into(),
                });
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("queue must finish");
    handle.join().unwrap();
    assert_eq!(summary.failed(), 1);
    let flaky = summary
        .results
        .iter()
        .find(|result| result.app_id == "flaky")
        .unwrap();
    assert_eq!(flaky.status, QueueItemStatus::Failed);
    assert_eq!(
        launcher.launched_count("flaky.exe"),
        4,
        "initial + 3 retries"
    );
    assert_eq!(launcher.launched_count("anchor.exe"), 1);
}

#[test]
fn terminate_hung_terminates_active_process_and_marks_failed() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = RuleLauncher::new(vec![Rule {
        needle: "hung.exe",
        delay: Duration::ZERO,
        code: 0,
        block_until_terminated: true,
    }]);
    let (control, events, handle) = spawn_queue(
        vec![app(
            dir.path(),
            "hung",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        base_options(),
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let mut sent = false;
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppStarted { app_id, .. } if !sent => {
                assert_eq!(app_id, "hung");
                sent = true;
                let _ = control.send(QueueControl::TerminateHung {
                    app_id: "hung".into(),
                });
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("terminated queue must finish");
    handle.join().unwrap();
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(summary.results[0].attempts, 1);
    assert_eq!(
        summary.results[0].message.as_deref(),
        Some("Terminated by user")
    );
    assert_eq!(launcher.terminated.load(Ordering::SeqCst), 1);
    assert_eq!(launcher.launched_count("hung.exe"), 1);
}

#[test]
fn stale_terminate_request_does_not_kill_the_next_manual_retry() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = RuleLauncher::new(vec![
        Rule {
            needle: "flaky.exe",
            delay: Duration::from_millis(120),
            code: 1,
            block_until_terminated: false,
        },
        Rule {
            needle: "anchor.exe",
            delay: Duration::from_millis(600),
            code: 0,
            block_until_terminated: false,
        },
    ]);
    let options = UninstallOptions {
        max_retries: 0,
        parallel_non_msi: 1,
        ..base_options()
    };
    let (control, events, handle) = spawn_queue(
        vec![
            app(
                dir.path(),
                "flaky",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "anchor",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let mut terminate_sent = false;
    let mut retry_sent = false;
    let mut final_result = None;
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppStarted { app_id, .. } if app_id == "flaky" && !terminate_sent => {
                terminate_sent = true;
                // Land after run_process's first control poll but before the
                // installer exits, so the request is observed only on exit.
                std::thread::sleep(Duration::from_millis(30));
                let _ = control.send(QueueControl::TerminateHung {
                    app_id: "flaky".into(),
                });
            }
            QueueEvent::AppFinished { result } if result.app_id == "flaky" => {
                if !retry_sent {
                    assert_eq!(result.status, QueueItemStatus::Failed);
                    assert_ne!(result.message.as_deref(), Some("Terminated by user"));
                    retry_sent = true;
                    let _ = control.send(QueueControl::Retry {
                        app_id: "flaky".into(),
                    });
                } else {
                    final_result = Some(result);
                }
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("queue must finish");
    handle.join().unwrap();
    let final_result = final_result.expect("manual retry must produce a result");
    assert_eq!(summary.results.len(), 2);
    assert_ne!(
        final_result.message.as_deref(),
        Some("Terminated by user"),
        "a stale TerminateHung request killed the retry"
    );
    assert_eq!(launcher.launched_count("flaky.exe"), 2);
    assert_eq!(launcher.terminated.load(Ordering::SeqCst), 0);
}

#[test]
fn abort_cancels_active_pre_hook_without_waiting_for_its_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = RuleLauncher::new(vec![Rule {
        needle: "hang.ps1",
        delay: Duration::ZERO,
        code: 0,
        block_until_terminated: true,
    }]);
    let mut options = base_options();
    options.timeout = Duration::from_secs(60);
    options.hooks = rbu_core::HookConfig {
        pre_uninstall: Some("powershell.exe -File hang.ps1".into()),
        post_uninstall: None,
    };
    let (control, events, handle) = spawn_queue(
        vec![app(
            dir.path(),
            "demo",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < wait_deadline && launcher.launched_count("hang.ps1") == 0 {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(launcher.launched_count("hang.ps1"), 1);
    let aborted_at = std::time::Instant::now();
    let _ = control.send(QueueControl::Abort);
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        if let QueueEvent::Finished { summary: finished } = event {
            summary = Some(finished);
            break;
        }
    }
    let summary = summary.expect("aborted hook queue must finish");
    handle.join().unwrap();
    assert!(summary.aborted);
    assert_eq!(summary.results[0].status, QueueItemStatus::Cancelled);
    assert_eq!(summary.results[0].message.as_deref(), Some("queue aborted"));
    assert!(
        aborted_at.elapsed() < Duration::from_secs(2),
        "Abort waited for the 60s hook timeout: {:?}",
        aborted_at.elapsed()
    );
    assert_eq!(launcher.terminated.load(Ordering::SeqCst), 1);
    assert_eq!(launcher.launched_count("hang.ps1"), 1);
}

#[test]
fn parallel_consent_is_isolated_per_app() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([Behavior::Exit(0), Behavior::Exit(0)])
        .with_delay(Duration::from_millis(20));
    let control = FakeControl::locking(77);
    let options = UninstallOptions {
        parallel_non_msi: 2,
        consent_timeout: Duration::from_secs(2),
        ..base_options()
    };
    let (commands, events, handle) = spawn_queue(
        vec![
            app(
                dir.path(),
                "alpha",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "beta",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            control.clone(),
            FakeAppx::new(),
        ),
    );
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppAwaitingKillConsent { app_id, .. } => {
                if app_id == "alpha" {
                    let _ = commands.send(QueueControl::AllowKill { app_id });
                } else {
                    let _ = commands.send(QueueControl::SkipApp { app_id });
                }
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("consent test queue must finish");
    handle.join().unwrap();
    let alpha = summary
        .results
        .iter()
        .find(|result| result.app_id == "alpha")
        .unwrap();
    let beta = summary
        .results
        .iter()
        .find(|result| result.app_id == "beta")
        .unwrap();
    assert_eq!(alpha.status, QueueItemStatus::Succeeded);
    assert_eq!(beta.status, QueueItemStatus::Skipped);
    assert_eq!(control.killed.lock().unwrap().as_slice(), &[77]);
    assert_eq!(launcher.commands().len(), 1);
}

#[test]
fn multi_lane_abort_stops_workers_and_summary_is_complete() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = FakeLauncher::new([
        Behavior::Exit(0),
        Behavior::Exit(0),
        Behavior::Exit(0),
        Behavior::Exit(0),
    ])
    .with_delay(Duration::from_millis(120));
    let options = UninstallOptions {
        parallel_non_msi: 2,
        ..base_options()
    };
    let (commands, events, handle) = spawn_queue(
        vec![
            app(
                dir.path(),
                "msi-1",
                InstallerType::Msi,
                AppSource::Msi,
                true,
            ),
            app(
                dir.path(),
                "ns-1",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
            app(
                dir.path(),
                "msi-2",
                InstallerType::Msi,
                AppSource::Msi,
                true,
            ),
            app(
                dir.path(),
                "ns-2",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let mut started = 0;
    let mut aborted_sent = false;
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppStarted { .. } => {
                started += 1;
                if started >= 2 && !aborted_sent {
                    aborted_sent = true;
                    let _ = commands.send(QueueControl::Abort);
                }
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("aborted queue must finish");
    handle.join().unwrap();
    assert!(summary.aborted);
    assert_eq!(summary.results.len(), 4);
    assert!(
        summary.results.iter().all(|result| matches!(
            result.status,
            QueueItemStatus::Cancelled | QueueItemStatus::Skipped
        )),
        "no lane may report success after abort: {:?}",
        summary.results
    );
    assert!(summary.succeeded() == 0);
}

#[test]
fn abort_cancels_retry_waits_in_both_msi_and_non_msi_lanes() {
    let dir = tempfile::tempdir().unwrap();
    let launcher = RuleLauncher::new(vec![
        Rule {
            needle: "msi.exe",
            delay: Duration::from_millis(5),
            code: 1,
            block_until_terminated: false,
        },
        Rule {
            needle: "nsis.exe",
            delay: Duration::from_millis(5),
            code: 1,
            block_until_terminated: false,
        },
    ]);
    let options = UninstallOptions {
        max_retries: 2,
        retry_delay: Duration::from_secs(600),
        parallel_non_msi: 2,
        ..base_options()
    };
    let (control, events, handle) = spawn_queue(
        vec![
            app(dir.path(), "msi", InstallerType::Msi, AppSource::Msi, true),
            app(
                dir.path(),
                "nsis",
                InstallerType::Nsis,
                AppSource::Registry,
                true,
            ),
        ],
        options,
        deps(
            launcher,
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    let mut retrying = BTreeSet::new();
    let mut aborted_at = None;
    let mut summary = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let Ok(event) = events.recv_timeout(Duration::from_millis(50)) else {
            continue;
        };
        match event {
            QueueEvent::AppRetrying { app_id, .. } => {
                retrying.insert(app_id);
                if retrying.len() == 2 && aborted_at.is_none() {
                    aborted_at = Some(std::time::Instant::now());
                    let _ = control.send(QueueControl::Abort);
                }
            }
            QueueEvent::Finished { summary: finished } => {
                summary = Some(finished);
                break;
            }
            _ => {}
        }
    }
    let summary = summary.expect("aborted retry-wait queue must finish");
    handle.join().unwrap();
    assert!(summary.aborted);
    assert_eq!(retrying.len(), 2, "both lanes must enter their retry wait");
    assert_eq!(summary.results.len(), 2);
    assert!(summary.results.iter().all(|result| {
        result.status == QueueItemStatus::Cancelled
            && result.exit_code.is_none()
            && result.message.as_deref() == Some("queue aborted")
    }));
    assert!(
        aborted_at.expect("abort was sent").elapsed() < Duration::from_secs(2),
        "Abort waited for the 600s retry delay"
    );
}

#[test]
fn queue_hooks_skip_pre_on_failure_and_warn_without_flipping_post_success() {
    let dir = tempfile::tempdir().unwrap();
    let pre_launcher = FakeLauncher::new([Behavior::Exit(1)]);
    let mut pre_options = base_options();
    pre_options.hooks = rbu_core::HookConfig {
        pre_uninstall: Some("powershell.exe -File pre.ps1".into()),
        post_uninstall: None,
    };
    let summary = run(
        vec![app(
            dir.path(),
            "pre-fail",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        pre_options,
        deps(
            pre_launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Failed);
    assert_eq!(summary.results[0].attempts, 0);
    assert!(summary.results[0]
        .message
        .as_deref()
        .unwrap_or("")
        .contains("pre-uninstall hook failed"));
    let commands = pre_launcher.commands();
    assert_eq!(commands.len(), 1, "native uninstaller must be skipped");
    assert!(commands[0].contains("pre.ps1"));

    let post_launcher = FakeLauncher::new([Behavior::Exit(0), Behavior::Exit(1)]);
    let mut post_options = base_options();
    post_options.hooks = rbu_core::HookConfig {
        pre_uninstall: None,
        post_uninstall: Some("powershell.exe -File post.ps1".into()),
    };
    let post_hooks = post_options.hooks.clone();
    let summary = run(
        vec![app(
            dir.path(),
            "post-warn",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        post_options,
        deps(
            post_launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::Succeeded);
    let commands = post_launcher.commands();
    assert_eq!(commands.len(), 2);
    assert!(commands[1].contains("post.ps1"));

    let dry_launcher = FakeLauncher::new([]);
    let mut dry_options = UninstallOptions {
        dry_run: true,
        ..base_options()
    };
    dry_options.hooks = post_hooks;
    let summary = run(
        vec![app(
            dir.path(),
            "dry-hook",
            InstallerType::Nsis,
            AppSource::Registry,
            true,
        )],
        dry_options,
        deps(
            dry_launcher.clone(),
            FakeRestore::ok(),
            FakeControl::empty(),
            FakeAppx::new(),
        ),
    );
    assert_eq!(summary.results[0].status, QueueItemStatus::DryRun);
    assert!(dry_launcher.commands().is_empty());
}
