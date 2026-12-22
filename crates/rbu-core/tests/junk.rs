//! Phase 3 integration tests. Every path lives under a TempDir; registry
//! writes and Recycle Bin calls are mocked.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rbu_core::junk::{CleanupEngine, CleanupOptions, CleanupStatus, JunkKind, JunkScanner};
use rbu_core::model::{AppEntry, AppSource};
use rbu_core::paths::SystemPaths;
use rbu_core::ports::reg_type::{REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD, REG_SZ};
use rbu_core::ports::{
    DeleteMode, FileRemover, FileWriter, RealFileSystem, RebootDeleteError, RebootDeleter,
    RegistryData, RegistryError, RegistryHive, RegistryKey, RegistryRawValue, RegistryReader,
    RegistryValue, RegistryValueKind, RegistryView, RegistryWriter, RemoveError, RemoveOutcome,
    ShortcutError, ShortcutResolver,
};

/// NUL-terminated UTF-16LE, the way the registry stores a string.
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[derive(Default)]
struct MockRegistry {
    entries: Mutex<HashMap<RegistryKey, Vec<RegistryValue>>>,
}

impl MockRegistry {
    fn insert(&self, key: RegistryKey) {
        self.entries.lock().unwrap().insert(key, Vec::new());
    }
}

impl RegistryReader for MockRegistry {
    fn subkeys(&self, key: &RegistryKey) -> Result<Vec<String>, RegistryError> {
        let prefix = format!("{}\\", key.path.to_lowercase());
        let mut names = Vec::new();
        for candidate in self.entries.lock().unwrap().keys() {
            if candidate.hive != key.hive || candidate.view != key.view {
                continue;
            }
            let path = candidate.path.to_lowercase();
            if let Some(rest) = path.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('\\') {
                    names.push(candidate.path.rsplit('\\').next().unwrap().to_string());
                }
            }
        }
        names.sort();
        Ok(names)
    }

    fn values(&self, key: &RegistryKey) -> Result<Vec<RegistryValue>, RegistryError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .unwrap_or_default())
    }

    fn raw_values(&self, key: &RegistryKey) -> Result<Vec<RegistryRawValue>, RegistryError> {
        // These tests only shape the decoded view; the raw form is its
        // canonical encoding.
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(key)
            .map(|values| {
                values
                    .iter()
                    .map(|value| {
                        let (kind, bytes) = match &value.data {
                            RegistryData::String(text) => (REG_SZ, utf16(text)),
                            RegistryData::Dword(number) => {
                                (REG_DWORD, number.to_le_bytes().to_vec())
                            }
                            RegistryData::Qword(number) => {
                                (REG_QWORD, number.to_le_bytes().to_vec())
                            }
                            RegistryData::MultiString(parts) => (
                                REG_MULTI_SZ,
                                parts
                                    .iter()
                                    .flat_map(|part| utf16(part))
                                    .chain(Some(0))
                                    .collect(),
                            ),
                            RegistryData::Binary(bytes) => (REG_BINARY, bytes.clone()),
                        };
                        RegistryRawValue {
                            name: value.name.clone(),
                            kind,
                            bytes,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    fn key_exists(&self, key: &RegistryKey) -> Result<bool, RegistryError> {
        Ok(self.entries.lock().unwrap().contains_key(key))
    }
}

#[derive(Default)]
struct TestRegistryWriter {
    deleted: Mutex<Vec<RegistryKey>>,
}

impl RegistryWriter for TestRegistryWriter {
    fn delete_tree(&self, key: &RegistryKey) -> Result<(), RegistryError> {
        self.deleted.lock().unwrap().push(key.clone());
        Ok(())
    }
}

#[derive(Default)]
struct MemoryWriter {
    files: Mutex<HashMap<PathBuf, Vec<u8>>>,
}

impl FileWriter for MemoryWriter {
    fn create_dir_all(&self, _path: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn create_dir_new(&self, _path: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_path_buf(), bytes.to_vec());
        Ok(())
    }

    fn write_new(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        self.write(path, bytes)
    }
}

struct FailingWriter;

impl FileWriter for FailingWriter {
    fn create_dir_all(&self, _path: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn create_dir_new(&self, _path: &Path) -> std::io::Result<()> {
        Err(std::io::Error::other("disk full"))
    }

    fn write(&self, _path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("disk full"))
    }

    fn write_new(&self, _path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("disk full"))
    }
}

#[derive(Default)]
struct TestRemover {
    removed: Mutex<Vec<(PathBuf, DeleteMode)>>,
}

impl FileRemover for TestRemover {
    fn remove(&self, path: &Path, mode: DeleteMode) -> Result<RemoveOutcome, RemoveError> {
        let metadata =
            std::fs::metadata(path).map_err(|error| RemoveError::new(0, error.to_string()))?;
        if metadata.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
        .map_err(|error| RemoveError::new(0, error.to_string()))?;
        self.removed
            .lock()
            .unwrap()
            .push((path.to_path_buf(), mode));
        Ok(match mode {
            DeleteMode::RecycleBin => RemoveOutcome::Recycled,
            DeleteMode::Permanent => RemoveOutcome::PermanentlyDeleted,
        })
    }
}

/// Refuses every delete the way a running process holding the file would.
struct LockedRemover {
    code: i32,
}

impl FileRemover for LockedRemover {
    fn remove(&self, _path: &Path, _mode: DeleteMode) -> Result<RemoveOutcome, RemoveError> {
        Err(RemoveError::new(
            self.code,
            "the process cannot access the file because it is being used by another process",
        ))
    }
}

#[derive(Default)]
struct TestRebootDeleter {
    scheduled: Mutex<Vec<PathBuf>>,
    /// Set to model an unelevated process, which Windows always refuses.
    blocked: bool,
}

impl RebootDeleter for TestRebootDeleter {
    fn schedule(&self, path: &Path) -> Result<(), RebootDeleteError> {
        if self.blocked {
            return Err(RebootDeleteError::elevation_required());
        }
        self.scheduled.lock().unwrap().push(path.to_path_buf());
        Ok(())
    }
}

struct TestShortcuts {
    targets: HashMap<PathBuf, PathBuf>,
}

impl ShortcutResolver for TestShortcuts {
    fn resolve(&self, shortcut: &Path) -> Result<PathBuf, ShortcutError> {
        self.targets
            .get(shortcut)
            .cloned()
            .ok_or_else(|| ShortcutError::new(1, "no test target"))
    }
}

fn app(install: &Path, registry_key: RegistryKey) -> AppEntry {
    let mut app = AppEntry::new("app:acme", "Acme Editor", AppSource::Registry);
    app.publisher = Some("Acme".into());
    app.install_location = Some(install.to_path_buf());
    app.registry_key = Some(registry_key);
    app
}

// SafetyEngine canonicalizes real candidates, so mocked app paths must use the
// same long-form root or GitHub's 8.3 TEMP path breaks overlap/score matching.
fn canonical_root(path: &Path) -> PathBuf {
    let canonical = std::fs::canonicalize(path).unwrap();
    let text = canonical.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        canonical
    }
}

fn fixture() -> (
    tempfile::TempDir,
    SystemPaths,
    AppEntry,
    Arc<RealFileSystem>,
    Arc<MockRegistry>,
    Arc<TestShortcuts>,
    PathBuf,
) {
    let temp = tempfile::TempDir::new().unwrap();
    let root = canonical_root(temp.path());
    let paths = SystemPaths::for_test(&root);
    let install = paths
        .program_files
        .as_ref()
        .unwrap()
        .join(r"Acme\Acme Editor");
    std::fs::create_dir_all(&install).unwrap();
    std::fs::write(install.join("editor.exe"), b"exe").unwrap();

    let appdata = paths.appdata.as_ref().unwrap().join("Acme Editor");
    std::fs::create_dir_all(&appdata).unwrap();
    std::fs::write(appdata.join("settings.bin"), b"data").unwrap();

    let shortcut = paths
        .start_menu_user
        .as_ref()
        .unwrap()
        .join("Acme Editor.lnk");
    std::fs::create_dir_all(shortcut.parent().unwrap()).unwrap();
    std::fs::write(&shortcut, b"lnk").unwrap();

    let registry_key = RegistryKey::new(
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\AcmeEditor",
    );
    let app = app(&install, registry_key.clone());
    let registry = Arc::new(MockRegistry::default());
    registry.insert(registry_key);

    let mut targets = HashMap::new();
    targets.insert(shortcut.clone(), install.join("editor.exe"));
    let shortcuts = Arc::new(TestShortcuts { targets });

    (
        temp,
        paths,
        app,
        Arc::new(RealFileSystem),
        registry,
        shortcuts,
        install,
    )
}

#[test]
fn scanner_finds_reversible_leftovers_and_blocks_shared_installs() {
    let (_temp, paths, app, fs, registry, shortcuts, install) = fixture();
    let scanner = JunkScanner::new(fs, registry, shortcuts, paths);
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let kinds: Vec<_> = report
        .candidates
        .iter()
        .map(|candidate| candidate.kind)
        .collect();
    assert!(kinds.contains(&JunkKind::InstallDirectory));
    assert!(kinds.contains(&JunkKind::AppDataDirectory));
    assert!(kinds.contains(&JunkKind::StartMenuShortcut));
    assert!(kinds.contains(&JunkKind::UninstallRegistryKey));
    assert!(report
        .candidates
        .iter()
        .filter(|candidate| candidate.kind != JunkKind::StartMenuShortcut)
        .all(|candidate| !candidate.selected_by_default
            || candidate.confidence >= rbu_core::ConfidenceLevel::Good));

    let mut still_installed = AppEntry::new("app:other", "Other", AppSource::Registry);
    still_installed.install_location = Some(install);
    let report = scanner.scan(std::slice::from_ref(&app), &[still_installed]);
    let install_candidate = report
        .candidates
        .iter()
        .find(|candidate| candidate.kind == JunkKind::InstallDirectory)
        .unwrap();
    assert!(!install_candidate.selected_by_default);
    assert!(install_candidate
        .reasons
        .iter()
        .any(|reason| reason.contains("overlaps still-installed")));
}

#[test]
fn nested_streamrift_app_key_is_good_and_selected_by_default() {
    let temp = tempfile::TempDir::new().unwrap();
    let paths = SystemPaths::for_test(&canonical_root(temp.path()));
    let mut app = AppEntry::new("app:streamrift", "StreamRift", AppSource::Registry);
    app.publisher = Some("StreamRift Inc".into());
    let key = RegistryKey::new(
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\streamrift\StreamRift",
    );
    let registry = Arc::new(MockRegistry::default());
    registry.insert(RegistryKey::new(
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\streamrift",
    ));
    registry.insert(key.clone());
    let scanner = JunkScanner::new(
        Arc::new(RealFileSystem),
        registry,
        Arc::new(TestShortcuts {
            targets: HashMap::new(),
        }),
        paths,
    );

    let report = scanner.scan(&[app], &[]);
    let candidate = report
        .candidates
        .iter()
        .find(|candidate| candidate.registry_key.as_ref() == Some(&key))
        .expect("the exact nested app registry key must be discovered");

    assert_eq!(candidate.kind, JunkKind::AppRegistryKey);
    assert_eq!(candidate.confidence, rbu_core::ConfidenceLevel::Good);
    assert!(!candidate.hard_blocked);
    assert!(candidate.selected_by_default);
}

#[test]
fn cleanup_writes_utf16_backup_before_deleting() {
    let (_temp, paths, app, fs, registry, shortcuts, install) = fixture();
    let scanner = JunkScanner::new(fs.clone(), registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let backup_root = _temp.path().join("backup");
    let registry_writer = Arc::new(TestRegistryWriter::default());
    let remover = Arc::new(TestRemover::default());
    let writer = Arc::new(MemoryWriter::default());
    let engine = CleanupEngine::new(
        fs,
        registry,
        registry_writer.clone(),
        remover.clone(),
        writer.clone(),
        paths,
        CleanupOptions {
            backup_root: Some(backup_root.clone()),
            ..CleanupOptions::default()
        },
    );

    let cleaned = engine.run(&report.candidates, std::slice::from_ref(&app), &[]);
    assert!(!cleaned.aborted);
    assert_eq!(registry_writer.deleted.lock().unwrap().len(), 1);
    assert!(remover
        .removed
        .lock()
        .unwrap()
        .iter()
        .any(|(path, _)| path == &install));
    assert!(!install.exists());

    let files = writer.files.lock().unwrap();
    let reg = files
        .iter()
        .find(|(path, _)| path.extension().is_some_and(|extension| extension == "reg"))
        .expect("reg backup");
    assert_eq!(&reg.1[..2], &[0xff, 0xfe]);
    assert!(files
        .keys()
        .any(|path| path.file_name().is_some_and(|name| name == "manifest.json")));
}

#[test]
fn bad_rated_leftover_requires_explicit_unlock_and_hard_blocks_still_win() {
    let (_temp, paths, app, fs, registry, shortcuts, _install) = fixture();
    let appdata = paths.appdata.as_ref().unwrap().join("Acme Editor");
    std::fs::write(appdata.join("helper.dll"), b"dll").unwrap();
    let scanner = JunkScanner::new(fs.clone(), registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let risky = report
        .candidates
        .iter()
        .find(|candidate| candidate.kind == JunkKind::AppDataDirectory)
        .expect("appdata candidate");
    assert_eq!(risky.confidence, rbu_core::ConfidenceLevel::Bad);
    assert!(!risky.hard_blocked);

    let engine = |allow_risky| {
        let remover = Arc::new(TestRemover::default());
        let cleanup = CleanupEngine::new(
            fs.clone(),
            registry.clone(),
            Arc::new(TestRegistryWriter::default()),
            remover.clone(),
            Arc::new(MemoryWriter::default()),
            paths.clone(),
            CleanupOptions {
                min_confidence: rbu_core::ConfidenceLevel::Bad,
                allow_questionable: true,
                allow_risky,
                backup_root: Some(_temp.path().join("backup")),
                ..CleanupOptions::default()
            },
        );
        (cleanup, remover)
    };

    let (cleanup, remover) = engine(false);
    let refused = cleanup.run(std::slice::from_ref(risky), std::slice::from_ref(&app), &[]);
    assert!(refused
        .results
        .iter()
        .any(|result| result.status == CleanupStatus::Skipped
            && result.message.contains("explicit unlock")));
    assert!(remover.removed.lock().unwrap().is_empty());
    assert!(appdata.exists());

    let (cleanup, remover) = engine(true);
    let cleaned = cleanup.run(std::slice::from_ref(risky), std::slice::from_ref(&app), &[]);
    assert!(cleaned
        .results
        .iter()
        .any(|result| result.status == CleanupStatus::Recycled));
    assert!(!remover.removed.lock().unwrap().is_empty());
    assert!(!appdata.exists());
}

#[test]
fn backup_failure_aborts_with_zero_deletions() {
    let (_temp, paths, app, fs, registry, shortcuts, install) = fixture();
    let scanner = JunkScanner::new(fs.clone(), registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let registry_writer = Arc::new(TestRegistryWriter::default());
    let remover = Arc::new(TestRemover::default());
    let engine = CleanupEngine::new(
        fs,
        registry,
        registry_writer.clone(),
        remover.clone(),
        Arc::new(FailingWriter),
        paths,
        CleanupOptions {
            backup_root: Some(_temp.path().join("backup")),
            ..CleanupOptions::default()
        },
    );
    let cleaned = engine.run(&report.candidates, std::slice::from_ref(&app), &[]);
    assert!(cleaned.aborted);
    assert!(registry_writer.deleted.lock().unwrap().is_empty());
    assert!(remover.removed.lock().unwrap().is_empty());
    assert!(install.exists());
}

#[test]
fn empty_publisher_folder_is_reported() {
    let temp = tempfile::TempDir::new().unwrap();
    let paths = SystemPaths::for_test(temp.path());
    let publisher = paths.program_files.as_ref().unwrap().join("Acme");
    std::fs::create_dir_all(&publisher).unwrap();
    let install = publisher.join("Gone");
    let registry_key = RegistryKey::new(
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Gone",
    );
    let app = app(&install, registry_key);
    let registry = Arc::new(MockRegistry::default());
    let scanner = JunkScanner::new(
        Arc::new(RealFileSystem),
        registry,
        Arc::new(TestShortcuts {
            targets: HashMap::new(),
        }),
        paths,
    );
    let report = scanner.scan(&[app], &[]);
    let candidate = report
        .candidates
        .iter()
        .find(|candidate| candidate.kind == JunkKind::PublisherDirectory)
        .expect("publisher folder");
    assert_eq!(candidate.confidence, rbu_core::ConfidenceLevel::Good);
    assert!(candidate.selected_by_default);
}

#[test]
fn registry_value_kinds_are_untouched_by_mock() {
    let value = RegistryValue {
        name: "Path".into(),
        kind: RegistryValueKind::String,
        data: RegistryData::String("x".into()),
    };
    assert_eq!(value.as_str(), Some("x"));
}

#[test]
fn versioned_display_name_discovers_plain_registry_key() {
    // The uninstall entry says "7-Zip 24.08 (x64)" while settings live under
    // HKCU\Software\7-Zip. Discovery must propose it and safety must allow it.
    let temp = tempfile::TempDir::new().unwrap();
    let paths = SystemPaths::for_test(temp.path());
    let install = paths.program_files.as_ref().unwrap().join("7-Zip");
    std::fs::create_dir_all(&install).unwrap();
    let mut app = AppEntry::new("7zip", "7-Zip 24.08 (x64)", AppSource::Registry);
    app.publisher = Some("Igor Pavlov".into());
    app.install_location = Some(install);

    let registry = Arc::new(MockRegistry::default());
    registry.insert(RegistryKey::new(
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\7-Zip",
    ));

    let scanner = JunkScanner::new(
        Arc::new(RealFileSystem),
        registry,
        Arc::new(TestShortcuts {
            targets: HashMap::new(),
        }),
        paths,
    );
    let report = scanner.scan(&[app], &[]);
    assert!(
        report
            .candidates
            .iter()
            .any(|candidate| candidate.kind == JunkKind::AppRegistryKey),
        "HKCU\\Software\\7-Zip should be a leftover candidate: {:?}",
        report
            .candidates
            .iter()
            .map(|candidate| candidate.kind)
            .collect::<Vec<_>>()
    );
}

// --- Reboot-scheduled deletion fallback -------------------------------------

use rbu_core::junk::JunkCandidate;
use rbu_core::safety::ConfidenceLevel;

fn locked_engine(
    temp: &tempfile::TempDir,
    paths: SystemPaths,
    registry: Arc<MockRegistry>,
    code: i32,
    schedule_reboot_delete: bool,
) -> (CleanupEngine, Arc<TestRebootDeleter>) {
    let deleter = Arc::new(TestRebootDeleter::default());
    let engine = CleanupEngine::new(
        Arc::new(RealFileSystem),
        registry,
        Arc::new(TestRegistryWriter::default()),
        Arc::new(LockedRemover { code }),
        Arc::new(MemoryWriter::default()),
        paths,
        CleanupOptions {
            backup_root: Some(temp.path().join("backup")),
            schedule_reboot_delete,
            ..CleanupOptions::default()
        },
    )
    .with_reboot_deleter(deleter.clone());
    (engine, deleter)
}

#[test]
fn reboot_scheduling_is_off_by_default() {
    assert!(
        !CleanupOptions::default().schedule_reboot_delete,
        "a default cleanup run must never queue a delete for the next reboot"
    );
}

#[test]
fn locked_leftovers_are_reported_but_not_scheduled_without_opt_in() {
    let (temp, paths, app, fs, registry, shortcuts, _install) = fixture();
    let scanner = JunkScanner::new(fs, registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let (engine, deleter) = locked_engine(&temp, paths, registry, 32, false);

    let cleaned = engine.run(&report.candidates, std::slice::from_ref(&app), &[]);

    assert!(!cleaned.requires_reboot());
    assert_eq!(cleaned.scheduled_for_reboot(), 0);
    assert!(
        !cleaned.locked_paths.is_empty(),
        "permanent cleanup must still name what a lock kept alive"
    );
    assert!(cleaned
        .results
        .iter()
        .all(|result| result.status != CleanupStatus::ScheduledForReboot));
    assert!(deleter.scheduled.lock().unwrap().is_empty());
}

#[test]
fn opting_in_schedules_locked_leftovers_depth_first() {
    let (temp, paths, app, fs, registry, shortcuts, _install) = fixture();
    let scanner = JunkScanner::new(fs, registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let (engine, deleter) = locked_engine(&temp, paths, registry, 32, true);

    let cleaned = engine.run(&report.candidates, std::slice::from_ref(&app), &[]);

    let scheduled = cleaned
        .results
        .iter()
        .filter(|result| result.status == CleanupStatus::ScheduledForReboot)
        .count();
    assert!(
        scheduled > 0,
        "locked leftovers should be queued: {cleaned:?}"
    );
    assert_eq!(cleaned.scheduled_for_reboot(), scheduled);
    assert!(cleaned.requires_reboot());

    let queued = deleter.scheduled.lock().unwrap();
    let position = |needle: &str| queued.iter().position(|path| path.ends_with(needle));
    let file = position("editor.exe").expect("the locked file is queued");
    let directory = position("Acme Editor").expect("its folder is queued");
    assert!(
        file < directory,
        "MoveFileExW only removes an empty directory, so the child must be queued first: {queued:?}"
    );
}

#[test]
fn a_non_lock_failure_never_triggers_the_reboot_fallback() {
    let (temp, paths, app, fs, registry, shortcuts, _install) = fixture();
    let scanner = JunkScanner::new(fs, registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    // 2 = ERROR_FILE_NOT_FOUND: an ordinary failure, not a held file.
    let (engine, deleter) = locked_engine(&temp, paths, registry, 2, true);

    let cleaned = engine.run(&report.candidates, std::slice::from_ref(&app), &[]);

    assert!(!cleaned.requires_reboot());
    assert!(cleaned.locked_paths.is_empty());
    assert!(deleter.scheduled.lock().unwrap().is_empty());
}

#[test]
fn a_safety_blocked_candidate_is_never_scheduled_for_reboot() {
    let temp = tempfile::TempDir::new().unwrap();
    let paths = SystemPaths::for_test(&canonical_root(temp.path()));
    let program_files = paths.program_files.clone().unwrap();
    let app = AppEntry::new("app:acme", "Acme Editor", AppSource::Registry);
    let candidate = JunkCandidate {
        id: "junk:program-files".into(),
        app_ids: vec![app.id.clone()],
        kind: JunkKind::InstallDirectory,
        path: Some(program_files.clone()),
        registry_key: None,
        target: None,
        display: program_files.display().to_string(),
        size_bytes: None,
        confidence: ConfidenceLevel::Good,
        hard_blocked: false,
        reasons: vec!["test fixture".into()],
        selected_by_default: true,
        manual_only: false,
        reparse_point: false,
    };
    let (engine, deleter) =
        locked_engine(&temp, paths, Arc::new(MockRegistry::default()), 32, true);

    let cleaned = engine.run(&[candidate], std::slice::from_ref(&app), &[]);

    assert!(!cleaned.requires_reboot());
    assert!(
        cleaned
            .results
            .iter()
            .any(|result| result.status == CleanupStatus::Skipped
                && result.message.contains("safety blocked")),
        "SafetyEngine must win over the reboot opt-in: {cleaned:?}"
    );
    assert!(deleter.scheduled.lock().unwrap().is_empty());
}

#[test]
fn an_unelevated_process_reports_the_missing_administrator_rights() {
    let (temp, paths, app, fs, registry, shortcuts, _install) = fixture();
    let scanner = JunkScanner::new(fs, registry.clone(), shortcuts, paths.clone());
    let report = scanner.scan(std::slice::from_ref(&app), &[]);
    let deleter = Arc::new(TestRebootDeleter {
        scheduled: Mutex::new(Vec::new()),
        blocked: true,
    });
    let engine = CleanupEngine::new(
        Arc::new(RealFileSystem),
        registry,
        Arc::new(TestRegistryWriter::default()),
        Arc::new(LockedRemover { code: 32 }),
        Arc::new(MemoryWriter::default()),
        paths,
        CleanupOptions {
            backup_root: Some(temp.path().join("backup")),
            schedule_reboot_delete: true,
            ..CleanupOptions::default()
        },
    )
    .with_reboot_deleter(deleter.clone());

    let cleaned = engine.run(&report.candidates, std::slice::from_ref(&app), &[]);

    assert!(!cleaned.requires_reboot());
    assert!(
        cleaned
            .results
            .iter()
            .any(|result| result.status == CleanupStatus::Failed
                && result.message.contains("administrator rights")),
        "the typed elevation error must reach the user: {cleaned:?}"
    );
    assert!(deleter.scheduled.lock().unwrap().is_empty());
}
