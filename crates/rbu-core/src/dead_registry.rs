//! Removal of orphaned uninstall keys for applications that are already gone.
//!
//! A key only qualifies when it is a direct child of a Windows uninstall root
//! and every recorded uninstall command points at a missing executable.

use std::path::{Path, PathBuf};

use crate::command::parse_command;
use crate::junk::RegistryBackup;
use crate::model::{AppEntry, AppSource, InstallerType};
use crate::ports::{
    FileSystem, FileWriter, RegistryError, RegistryHive, RegistryKey, RegistryReader,
    RegistryWriter,
};
use crate::util::stable_path_id;

const UNINSTALL_ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_ROOT_WOW: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

/// One app considered for dead-key removal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadRegistryRemovalResult {
    pub app_id: String,
    pub display_name: String,
    pub key_path: String,
    pub backup_path: Option<PathBuf>,
    pub error: Option<String>,
}

/// True when the app is a Registry entry whose uninstall key is a direct child
/// of one of the four uninstall roots and whose uninstaller is missing.
///
/// A game provider entry that dedupe merged with a Registry entry keeps the
/// launcher source but still carries the Registry uninstall key, so it is a
/// valid dead-entry candidate when its uninstaller is gone.
pub fn is_dead_registry_entry(app: &AppEntry, fs: &dyn FileSystem) -> bool {
    if app.source != AppSource::Registry && !app.source.is_game() {
        return false;
    }
    if matches!(
        app.installer_type,
        InstallerType::Msi | InstallerType::AppX | InstallerType::Steam
    ) {
        return false;
    }
    let Some(key) = app.registry_key.as_ref() else {
        return false;
    };
    if uninstall_subkey(key).is_none() {
        return false;
    }
    uninstaller_missing(app, fs)
}

/// HKLM writes need an elevated process; HKCU does not.
pub fn requires_elevation(app: &AppEntry) -> bool {
    app.registry_key
        .as_ref()
        .is_some_and(|key| key.hive == RegistryHive::Hklm)
}

/// The per-run backup folder that holds the mandatory `.reg` exports.
///
/// Both frontends derive it the same way: `<unix seconds>` keeps the folders
/// readable and sorted, the token makes a second run in the same second — or a
/// clock that stepped back — use a different folder instead of overwriting an
/// earlier backup.
pub fn backup_directory(local_appdata: &Path, timestamp: u64) -> PathBuf {
    crate::staging::backup_run_directory_at(local_appdata, "dead-registry", timestamp)
}

/// Remove validated dead keys. Each key is backed up first; if its backup
/// fails the key is left untouched.
pub fn remove_dead_registry_entries(
    apps: &[AppEntry],
    fs: &dyn FileSystem,
    reader: &dyn RegistryReader,
    writer: &dyn RegistryWriter,
    backup_writer: &dyn FileWriter,
    backup_root: &Path,
) -> Vec<DeadRegistryRemovalResult> {
    apps.iter()
        .map(|app| remove_one(app, fs, reader, writer, backup_writer, backup_root))
        .collect()
}

fn remove_one(
    app: &AppEntry,
    fs: &dyn FileSystem,
    reader: &dyn RegistryReader,
    writer: &dyn RegistryWriter,
    backup_writer: &dyn FileWriter,
    backup_root: &Path,
) -> DeadRegistryRemovalResult {
    let mut result = DeadRegistryRemovalResult {
        app_id: app.id.clone(),
        display_name: app.display_name.clone(),
        key_path: app
            .registry_key
            .as_ref()
            .map_or_else(String::new, |key| key.path.clone()),
        backup_path: None,
        error: None,
    };
    if !is_dead_registry_entry(app, fs) {
        result.error = Some("entry is no longer a dead registry key".into());
        return result;
    }
    let key = app
        .registry_key
        .as_ref()
        .expect("dead registry entry has a key");
    match reader.key_exists(key) {
        Ok(true) => {}
        Ok(false) => {
            result.error = Some("registry key no longer exists".into());
            return result;
        }
        Err(error) => {
            result.error = Some(registry_error(&error));
            return result;
        }
    }

    // `stable_id` embeds `:`, which Windows rejects in a path segment; the
    // path-safe sibling keeps one backup directory per app id.
    let directory = backup_root.join(stable_path_id("dead", &[&app.id]));
    let backup =
        match RegistryBackup::build(reader, backup_writer, &directory, std::slice::from_ref(key)) {
            Ok(backup) => backup,
            Err(error) => {
                result.error = Some(format!(
                    "backup failed, key not removed: {}",
                    registry_error(&error)
                ));
                return result;
            }
        };
    let Some(entry) = backup.entries.first() else {
        result.error = Some("backup produced no entry, key not removed".into());
        return result;
    };
    result.backup_path = Some(backup.directory.join(&entry.file));

    if let Err(error) = writer.delete_tree(key) {
        result.error = Some(registry_error(&error));
    }
    result
}

fn registry_error(error: &RegistryError) -> String {
    format!("{} ({})", error.message, error.code)
}

/// Return the uninstall subkey name when `key` is exactly one level below a
/// known root. Rejects traversal and empty segments before matching.
fn uninstall_subkey(key: &RegistryKey) -> Option<&str> {
    let path = key.path.as_str();
    if path.is_empty() || path.starts_with('\\') || path.ends_with('\\') || path.contains("\\\\") {
        return None;
    }
    let segments: Vec<&str> = path.split('\\').collect();
    if segments
        .iter()
        .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
    {
        return None;
    }
    for root in [UNINSTALL_ROOT, UNINSTALL_ROOT_WOW] {
        let root_len = root.split('\\').count();
        if segments.len() != root_len + 1 {
            continue;
        }
        let matches = root
            .split('\\')
            .zip(segments.iter())
            .all(|(expected, actual)| expected.eq_ignore_ascii_case(actual));
        if matches {
            return segments.last().copied();
        }
    }
    None
}

fn uninstaller_missing(app: &AppEntry, fs: &dyn FileSystem) -> bool {
    let commands: Vec<&str> = [&app.uninstall_string, &app.quiet_uninstall_string]
        .into_iter()
        .filter_map(|command| command.as_deref())
        .filter(|command| !command.trim().is_empty())
        .collect();
    if commands.is_empty() {
        // Nothing recorded means nothing can be proven missing; an entry may
        // still be a live product whose key must survive.
        return false;
    }
    commands.iter().all(|command| command_missing(command, fs))
}

fn command_missing(command: &str, fs: &dyn FileSystem) -> bool {
    let parsed = parse_command(command, fs);
    if parsed.program.as_os_str().is_empty() {
        return true;
    }
    if parsed.program_exists {
        return false;
    }
    // A bare command is resolved through PATH and may still work; only a
    // concrete, unexpanded path proves the uninstaller was deleted.
    parsed.program.components().count() > 1 && !command.contains('%')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{RealFileWriter, RegistryValue, RegistryView};
    use crate::test_support::{string_value, InMemoryFileSystem, MockRegistry};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn key(hive: RegistryHive, view: RegistryView, path: &str) -> RegistryKey {
        RegistryKey::new(hive, view, path)
    }

    #[test]
    fn backup_directory_is_per_run_and_under_local_appdata() {
        let root = Path::new(r"C:\Users\demo\AppData\Local");
        let backups = root.join("rbu").join("backups");
        for timestamp in [1_700_000_000u64, 1_700_000_000] {
            let directory = backup_directory(root, timestamp);
            assert_eq!(directory.parent(), Some(backups.as_path()));
            let name = directory.file_name().unwrap().to_string_lossy();
            assert!(name.starts_with("dead-registry-1700000000-"), "{name}");
        }
        // Two runs in the same second never share a folder.
        assert_ne!(
            backup_directory(root, 1_700_000_000),
            backup_directory(root, 1_700_000_000),
            "two runs must not share a backup folder"
        );
    }

    fn app(key: RegistryKey) -> AppEntry {
        let mut app = AppEntry::new("reg:test", "Ghost Game", AppSource::Registry);
        app.registry_key = Some(key);
        app.uninstall_string = Some(r"C:\Games\Gone\unins000.exe".into());
        app
    }

    #[derive(Default)]
    struct RecordingWriter {
        deleted: Arc<Mutex<Vec<RegistryKey>>>,
    }

    impl RegistryWriter for RecordingWriter {
        fn delete_tree(&self, key: &RegistryKey) -> Result<(), RegistryError> {
            self.deleted.lock().unwrap().push(key.clone());
            Ok(())
        }
    }

    struct FailingWriter;

    impl FileWriter for FailingWriter {
        fn create_dir_all(&self, _path: &Path) -> std::io::Result<()> {
            Err(std::io::Error::other("disk full"))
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
    struct MemoryWriter {
        files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
    }

    impl FileWriter for MemoryWriter {
        fn create_dir_all(&self, _path: &Path) -> std::io::Result<()> {
            Ok(())
        }

        fn create_dir_new(&self, _path: &Path) -> std::io::Result<()> {
            Ok(())
        }

        fn write(&self, _path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
            unreachable!("the backup writer only creates new files")
        }

        fn write_new(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_path_buf(), bytes.to_vec());
            Ok(())
        }
    }

    #[test]
    fn accepts_dead_direct_children_of_all_four_roots() {
        let fs = InMemoryFileSystem::new();
        for hive in [RegistryHive::Hklm, RegistryHive::Hkcu] {
            for view in [RegistryView::Native64, RegistryView::Native32] {
                for root in [UNINSTALL_ROOT, UNINSTALL_ROOT_WOW] {
                    let mut entry = app(key(hive, view, &format!(r"{root}\{{1234-ABCD}}")));
                    entry.uninstall_string = Some(r"C:\Games\Gone\unins000.exe".into());
                    assert!(
                        is_dead_registry_entry(&entry, &fs),
                        "{hive:?} {view:?} {root}"
                    );
                }
            }
        }
    }

    #[test]
    fn entries_without_a_recorded_uninstaller_are_not_dead() {
        // No UninstallString/QuietUninstallString proves nothing about whether
        // the application is still installed, so its key must be left alone.
        let fs = InMemoryFileSystem::new();
        let mut entry = app(key(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Ghost",
        ));
        entry.uninstall_string = None;
        entry.quiet_uninstall_string = None;
        assert!(!is_dead_registry_entry(&entry, &fs));
    }

    #[test]
    fn game_source_merged_with_a_registry_key_still_counts_as_dead() {
        let fs = InMemoryFileSystem::new();
        let mut entry = app(key(
            RegistryHive::Hklm,
            RegistryView::Native64,
            &format!(r"{UNINSTALL_ROOT}\Gone"),
        ));
        entry.source = AppSource::Gog;
        assert!(is_dead_registry_entry(&entry, &fs));

        let standalone = AppEntry::new("gog:1", "Standalone Game", AppSource::Gog);
        assert!(!is_dead_registry_entry(&standalone, &fs));
    }

    #[test]
    fn rejects_valid_uninstallers_and_non_registry_sources() {
        let path = r"C:\Games\Gone\unins000.exe";
        let fs = InMemoryFileSystem::new().with_file(path, Vec::new());
        let entry = app(key(
            RegistryHive::Hklm,
            RegistryView::Native64,
            &format!(r"{UNINSTALL_ROOT}\Gone"),
        ));
        assert!(!is_dead_registry_entry(&entry, &fs));

        let mut other = entry;
        other.source = AppSource::Msi;
        let missing = InMemoryFileSystem::new();
        assert!(!is_dead_registry_entry(&other, &missing));
    }

    #[test]
    fn rejects_roots_nested_keys_and_outside_paths() {
        let fs = InMemoryFileSystem::new();
        for path in [
            UNINSTALL_ROOT.to_string(),
            format!(r"{UNINSTALL_ROOT}\Parent\Child"),
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
                .replace("Uninstall", "Elsewhere"),
            format!(r"{UNINSTALL_ROOT}\..\Escape"),
            format!(r"{UNINSTALL_ROOT}\"),
            format!(r"{UNINSTALL_ROOT}\\Empty"),
        ] {
            let entry = app(key(RegistryHive::Hklm, RegistryView::Native64, &path));
            assert!(!is_dead_registry_entry(&entry, &fs), "should reject {path}");
        }
    }

    #[test]
    fn requires_elevation_for_hklm_only() {
        assert!(requires_elevation(&app(key(
            RegistryHive::Hklm,
            RegistryView::Native64,
            &format!(r"{UNINSTALL_ROOT}\A"),
        ))));
        assert!(!requires_elevation(&app(key(
            RegistryHive::Hkcu,
            RegistryView::Native32,
            &format!(r"{UNINSTALL_ROOT}\A"),
        ))));
    }

    #[test]
    fn backup_failure_never_deletes() {
        let key = key(
            RegistryHive::Hklm,
            RegistryView::Native32,
            &format!(r"{UNINSTALL_ROOT}\Gone"),
        );
        let registry = MockRegistry::new().with_key(
            key.clone(),
            vec![RegistryValue {
                name: "DisplayName".into(),
                kind: crate::ports::RegistryValueKind::String,
                data: crate::ports::RegistryData::String("Ghost".into()),
            }],
        );
        let writer = RecordingWriter::default();
        let results = remove_dead_registry_entries(
            &[app(key.clone())],
            &InMemoryFileSystem::new(),
            &registry,
            &writer,
            &FailingWriter,
            Path::new(r"C:\Backup"),
        );
        assert!(results[0]
            .error
            .as_deref()
            .unwrap()
            .contains("backup failed"));
        assert!(writer.deleted.lock().unwrap().is_empty());
    }

    #[test]
    fn happy_path_backs_up_then_deletes_exact_key() {
        let key = key(
            RegistryHive::Hklm,
            RegistryView::Native32,
            &format!(r"{UNINSTALL_ROOT}\Gone"),
        );
        let registry = MockRegistry::new().with_key(key.clone(), vec![]);
        let writer = RecordingWriter::default();
        let files = MemoryWriter::default();
        let results = remove_dead_registry_entries(
            &[app(key.clone())],
            &InMemoryFileSystem::new(),
            &registry,
            &writer,
            &files,
            Path::new(r"C:\Backup"),
        );
        assert!(results[0].error.is_none());
        assert_eq!(*writer.deleted.lock().unwrap(), vec![key]);
        assert!(results[0].backup_path.as_ref().is_some_and(|path| files
            .files
            .lock()
            .unwrap()
            .contains_key(path)));
    }

    /// Regression: the backup directory name used to come from `stable_id`,
    /// whose `prefix:hash` form embeds a colon. Windows rejects that in a path
    /// segment, so the whole removal failed with `os error 267` before the
    /// registry key was touched. An Inno Setup GUID key must back up on the
    /// real filesystem.
    #[test]
    fn inno_guid_key_writes_a_real_reg_backup_on_disk() {
        const INNO_KEY: &str = "{823CC7C2-4138-46DE-9110-F6B0958B3F8F}_is1";
        let root = RegistryKey::new(RegistryHive::Hklm, RegistryView::Native32, UNINSTALL_ROOT);
        let key = root.child(INNO_KEY);
        let registry = MockRegistry::new()
            .with_key(key.clone(), vec![string_value("DisplayName", "Ghost Game")]);
        let registry_writer = RecordingWriter::default();
        let temp = tempfile::TempDir::new().unwrap();

        let results = remove_dead_registry_entries(
            &[app(key.clone())],
            &InMemoryFileSystem::new(),
            &registry,
            &registry_writer,
            &RealFileWriter,
            temp.path(),
        );

        assert_eq!(results.len(), 1);
        assert!(results[0].error.is_none(), "{:?}", results[0].error);
        assert_eq!(*registry_writer.deleted.lock().unwrap(), vec![key]);

        let backup_path = results[0].backup_path.as_ref().expect("backup path");
        assert!(backup_path.is_file(), "{}", backup_path.display());
        let directory = backup_path.parent().unwrap();
        assert_eq!(
            directory.parent().unwrap(),
            temp.path(),
            "backup directory must sit directly below the backup root"
        );
        let name = directory.file_name().unwrap().to_str().unwrap();
        assert_eq!(name, stable_path_id("dead", &["reg:test"]));
        assert!(!name.contains(':'), "{name}");

        let bytes = std::fs::read(backup_path).unwrap();
        assert_eq!(&bytes[..2], &[0xff, 0xfe], "UTF-16LE BOM");
        let text = String::from_utf16(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(
            text.contains("Windows Registry Editor Version 5.00"),
            "{text}"
        );
        assert!(text.contains("HKEY_LOCAL_MACHINE"), "{text}");
        assert!(text.contains("WOW6432Node"), "{text}");
        assert!(text.contains(INNO_KEY), "{text}");
        assert!(text.contains("DisplayName"), "{text}");
    }
}
