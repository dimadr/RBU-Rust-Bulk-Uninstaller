//! Persistent log of completed removals, stored beside `gui-state.json`.
//!
//! The log is intentionally small and self-contained: one JSON file with at most
//! [`HISTORY_LIMIT`] entries, written atomically so a crash mid-save leaves the
//! previous history intact. A missing or malformed file is never fatal — the log
//! starts empty and the caller surfaces a warning.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::state::settings::state_path;

/// Newest entries kept on disk; older removals are pruned first-in first-out.
pub const HISTORY_LIMIT: usize = 500;
pub const HISTORY_VERSION: u32 = 1;
pub const HISTORY_FILE: &str = "uninstall-history.json";
/// `.reg` files one backup folder may contribute to the restore action.
///
/// A run writes one file per registry key; the cap keeps a hand-edited folder
/// from turning one confirmation into an unbounded import.
pub const BACKUP_FILE_LIMIT: usize = 64;

/// How a recorded removal ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalOutcome {
    #[default]
    Uninstalled,
    /// A dead uninstall registry key was deleted; no app bytes were reclaimed.
    DeadEntryRemoved,
    /// The app uninstalled, but at least one of its leftover candidates failed.
    PartialCleanup,
    /// Locked leftovers are queued for deletion at the next reboot, so no
    /// reboot happened yet and their bytes are not reclaimed.
    RebootScheduled,
    Failed,
}

impl RemovalOutcome {
    pub fn label(self) -> &'static str {
        match self {
            Self::Uninstalled => "Uninstalled",
            Self::DeadEntryRemoved => "Dead entry removed",
            Self::PartialCleanup => "Partial cleanup",
            Self::RebootScheduled => "Reboot scheduled",
            Self::Failed => "Failed",
        }
    }

    /// Only exceptions earn a toned badge; normal removals stay quiet text.
    pub fn is_exception(self) -> bool {
        matches!(
            self,
            Self::PartialCleanup | Self::RebootScheduled | Self::Failed
        )
    }
}

/// One completed removal. `timestamp` is UTC Unix seconds; the UI renders it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UninstallHistoryEntry {
    pub timestamp: u64,
    pub display_name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub source: String,
    /// Estimated app size plus bytes of leftovers that were actually deleted.
    pub reclaimed_bytes: u64,
    pub outcome: RemovalOutcome,
    /// Folder holding the `.reg` backups written for this app's registry
    /// leftovers, when the run created any.
    ///
    /// Optional and skipped when empty, so a history file written before this
    /// field existed still parses and an untouched entry does not grow a null.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_dir: Option<PathBuf>,
}

impl UninstallHistoryEntry {
    /// Case-insensitive match over the fields the history table shows.
    pub fn matches(&self, query: &str) -> bool {
        self.matches_lower(&rbu_core::util::fold_case(query.trim()))
    }

    /// Same as [`Self::matches`] for a query the caller already lowered.
    ///
    /// The modal filters on every painted frame, so the query must be lowered
    /// once per frame instead of once per entry.
    pub fn matches_lower(&self, query_lower: &str) -> bool {
        if query_lower.is_empty() {
            return true;
        }
        let timestamp = format_timestamp(self.timestamp);
        self.matches_lower_with_timestamp(query_lower, &timestamp)
    }

    /// Same as [`Self::matches_lower`], with the UTC timestamp the caller has
    /// already formatted (the history view caches one per entry).
    fn matches_lower_with_timestamp(&self, query_lower: &str, timestamp: &str) -> bool {
        if query_lower.is_empty() {
            return true;
        }
        let haystacks = [
            self.display_name.as_str(),
            self.publisher.as_deref().unwrap_or_default(),
            self.version.as_deref().unwrap_or_default(),
            self.source.as_str(),
            self.outcome.label(),
            timestamp,
        ];
        haystacks
            .iter()
            .any(|value| rbu_core::util::fold_case(value).contains(query_lower))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
struct HistoryFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    entries: Vec<UninstallHistoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryLoad {
    pub entries: Vec<UninstallHistoryEntry>,
    pub warning: Option<String>,
}

/// `%APPDATA%\rbu\uninstall-history.json`, beside `gui-state.json`.
pub fn history_path() -> PathBuf {
    state_path().with_file_name(HISTORY_FILE)
}

/// `.reg` files under `directory`, sorted by file name and capped at
/// [`BACKUP_FILE_LIMIT`].
///
/// The worker enumerates this once per backup folder per history snapshot,
/// then the modal reuses the list: a paint pass must never walk the filesystem. A missing or
/// unreadable folder reports no files instead of an error, because "the run
/// left nothing to restore" and "the folder was deleted" are the same state to
/// the user: the restore action is unavailable.
pub fn backup_reg_files(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("reg"))
        })
        .collect();
    files.sort();
    files.truncate(BACKUP_FILE_LIMIT);
    files
}

/// Seconds since the Unix epoch, or `0` for a clock before 1970.
pub fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Clean UTC rendering for a stored timestamp: `2023-11-14 22:13`.
pub fn format_timestamp(seconds: u64) -> String {
    let Ok(seconds) = i64::try_from(seconds) else {
        return "—".to_owned();
    };
    match time::OffsetDateTime::from_unix_timestamp(seconds) {
        Ok(stamp) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            stamp.year(),
            u8::from(stamp.month()),
            stamp.day(),
            stamp.hour(),
            stamp.minute()
        ),
        Err(_) => "—".to_owned(),
    }
}

pub fn load_history(path: &Path) -> HistoryLoad {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<HistoryFile>(&text) {
            Ok(mut file) => {
                let warning = (file.version > HISTORY_VERSION).then(|| {
                    format!(
                        "Uninstall history version {} is newer than supported version {}; starting a fresh log",
                        file.version, HISTORY_VERSION
                    )
                });
                if file.version > HISTORY_VERSION {
                    file.entries.clear();
                }
                file.entries.truncate(HISTORY_LIMIT);
                HistoryLoad {
                    entries: file.entries,
                    warning,
                }
            }
            Err(error) => HistoryLoad {
                entries: Vec::new(),
                warning: Some(format!("Could not parse uninstall history: {error}")),
            },
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => HistoryLoad {
            entries: Vec::new(),
            warning: None,
        },
        Err(error) => HistoryLoad {
            entries: Vec::new(),
            warning: Some(format!("Could not read uninstall history: {error}")),
        },
    }
}

/// Writes the log through a same-directory temporary file, then replaces the
/// previous file. `fs::rename` replaces an existing file on Windows
/// (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`), so an interrupted save
/// cannot truncate the history that was already on disk.
pub fn save_history(path: &Path, entries: &[UninstallHistoryEntry]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Uninstall history path has no parent directory".to_string())?;
    fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    let file = HistoryFile {
        version: HISTORY_VERSION,
        entries: entries.iter().take(HISTORY_LIMIT).cloned().collect(),
    };
    let json = serde_json::to_vec_pretty(&file).map_err(|error| error.to_string())?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, json).map_err(|error| error.to_string())?;
    if let Err(error) = fs::rename(&temporary, path) {
        // A reader that still holds the file open can block the replace; fall
        // back to remove-then-rename so the log is at least persisted.
        let _ = fs::remove_file(path);
        if let Err(fallback) = fs::rename(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(format!("{error} ({fallback})"));
        }
    }
    Ok(())
}

/// Loaded history plus the file it belongs to.
pub struct UninstallHistory {
    path: PathBuf,
    entries: Vec<UninstallHistoryEntry>,
    warning: Option<String>,
    /// Bumped whenever `entries` changes, so derived views can cache.
    generation: u64,
}

impl UninstallHistory {
    pub fn load(path: PathBuf) -> Self {
        Self::from_loaded(path.clone(), load_history(&path))
    }

    /// Builds from a load the worker already performed off the UI thread.
    pub fn from_loaded(path: PathBuf, loaded: HistoryLoad) -> Self {
        Self {
            path,
            entries: loaded.entries,
            warning: loaded.warning,
            generation: 0,
        }
    }

    /// Changes every time [`Self::entries`] can return different data.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Setup warning (unreadable, malformed, or newer-than-supported file).
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    pub fn entries(&self) -> &[UninstallHistoryEntry] {
        &self.entries
    }

    /// Prepend a completed batch (newest first) and persist it.
    pub fn record(&mut self, batch: Vec<UninstallHistoryEntry>) -> Result<(), String> {
        if batch.is_empty() {
            return Ok(());
        }
        // The batch arrives in completion order; reverse it so the last removal
        // lands at the top and pruning always drops the oldest entries.
        let mut entries: Vec<UninstallHistoryEntry> = batch.into_iter().rev().collect();
        entries.extend(self.entries.iter().cloned());
        entries.truncate(HISTORY_LIMIT);
        save_history(&self.path, &entries)?;
        self.entries = entries;
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Promotes entries recorded for one wizard run to `RebootScheduled`.
    ///
    /// Identity choice: entries carry no unique id, so an entry is identified
    /// by the `(timestamp, display_name)` pair — the timestamp `take_history`
    /// assigned to that run and the name the history row shows. Every entry
    /// matching the pair is promoted in place; no entry is created, and
    /// `reclaimed_bytes`, `backup_dir`, publisher, version, source and
    /// display name are preserved. Idempotent: when nothing changes (no
    /// match, or already `RebootScheduled`) this returns `Ok(0)` without
    /// bumping the generation or saving. Otherwise it persists the updated log
    /// via [`save_history`], then installs the entries and bumps the generation,
    /// returning the number of entries changed. A failed save leaves the
    /// in-memory entries and generation untouched so the caller can retry.
    pub fn mark_reboot_scheduled(
        &mut self,
        timestamp: u64,
        display_names: &[String],
    ) -> Result<usize, String> {
        let mut entries = self.entries.clone();
        let mut changed = 0;
        for entry in &mut entries {
            if entry.timestamp == timestamp
                && display_names.contains(&entry.display_name)
                && entry.outcome != RemovalOutcome::RebootScheduled
            {
                entry.outcome = RemovalOutcome::RebootScheduled;
                changed += 1;
            }
        }
        if changed == 0 {
            return Ok(0);
        }
        save_history(&self.path, &entries)?;
        self.entries = entries;
        self.generation = self.generation.wrapping_add(1);
        Ok(changed)
    }

    pub fn clear(&mut self) -> Result<(), String> {
        save_history(&self.path, &[])?;
        self.entries.clear();
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    pub fn total_reclaimed(&self) -> u64 {
        self.entries
            .iter()
            .map(|entry| entry.reclaimed_bytes)
            .fold(0, u64::saturating_add)
    }

    pub fn total_removals(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HistoryViewKey {
    generation: u64,
    query: String,
}

/// Memoized History rows and their pre-formatted UTC timestamps.
///
/// Mirrors [`crate::state::startup::StartupView`]: filtering and timestamp
/// formatting run only when the history generation or the query changes, so a
/// repaint is a slice read rather than an O(entries) scan with allocations.
#[derive(Debug, Default)]
pub struct HistoryView {
    indices: Vec<usize>,
    timestamps: Vec<String>,
    timestamp_generation: Option<u64>,
    key: Option<HistoryViewKey>,
}

impl HistoryView {
    pub fn indices(&self) -> &[usize] {
        &self.indices
    }

    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }

    /// UTC label for the entry at `index` (not the row position).
    pub fn timestamp(&self, index: usize) -> &str {
        self.timestamps.get(index).map_or("—", String::as_str)
    }

    /// Returns `true` when the cached rows were rebuilt.
    pub fn sync(&mut self, history: &UninstallHistory, query: &str) -> bool {
        let generation = history.generation();
        if self.timestamp_generation != Some(generation) {
            self.timestamps = history
                .entries()
                .iter()
                .map(|entry| format_timestamp(entry.timestamp))
                .collect();
            self.timestamp_generation = Some(generation);
        }

        let key = HistoryViewKey {
            generation,
            query: query.to_owned(),
        };
        if self.key.as_ref() == Some(&key) {
            return false;
        }

        let query_lower = rbu_core::util::fold_case(query.trim());
        self.indices.clear();
        self.indices.extend(
            history
                .entries()
                .iter()
                .enumerate()
                .filter(|(index, entry)| {
                    entry.matches_lower_with_timestamp(&query_lower, &self.timestamps[*index])
                })
                .map(|(index, _)| index),
        );
        self.key = Some(key);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        backup_reg_files, format_timestamp, load_history, now_seconds, save_history, HistoryView,
        RemovalOutcome, UninstallHistory, UninstallHistoryEntry, BACKUP_FILE_LIMIT, HISTORY_LIMIT,
    };
    use std::path::Path;

    fn entry(name: &str, timestamp: u64, bytes: u64) -> UninstallHistoryEntry {
        UninstallHistoryEntry {
            timestamp,
            display_name: name.to_owned(),
            publisher: Some("Example Publisher".to_owned()),
            version: Some("1.2.3".to_owned()),
            source: "Registry".to_owned(),
            reclaimed_bytes: bytes,
            outcome: RemovalOutcome::Uninstalled,
            backup_dir: None,
        }
    }

    fn store(dir: &Path) -> UninstallHistory {
        UninstallHistory::load(dir.join("uninstall-history.json"))
    }

    #[test]
    fn round_trips_entries_and_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("uninstall-history.json");
        let entries = vec![
            UninstallHistoryEntry {
                outcome: RemovalOutcome::PartialCleanup,
                ..entry("Ghost", 1_700_000_000, 512)
            },
            UninstallHistoryEntry {
                outcome: RemovalOutcome::DeadEntryRemoved,
                publisher: None,
                version: None,
                reclaimed_bytes: 0,
                ..entry("Dead", 1_700_000_100, 0)
            },
            UninstallHistoryEntry {
                outcome: RemovalOutcome::Failed,
                ..entry("Broken", 1_700_000_200, 0)
            },
        ];
        save_history(&path, &entries).unwrap();

        let loaded = load_history(&path);
        assert!(loaded.warning.is_none());
        assert_eq!(loaded.entries, entries);
        assert_eq!(loaded.entries[0].outcome, RemovalOutcome::PartialCleanup);
        assert_eq!(loaded.entries[1].publisher, None);

        // Saving over an existing file replaces it atomically.
        save_history(&path, &entries[..1]).unwrap();
        assert_eq!(load_history(&path).entries, entries[..1]);
    }

    #[test]
    fn caps_the_log_at_the_latest_entries() {
        let dir = tempfile::tempdir().unwrap();
        let mut history = store(dir.path());
        let batch: Vec<_> = (0..HISTORY_LIMIT + 20)
            .map(|index| entry(&format!("App {index}"), index as u64, 1))
            .collect();
        history.record(batch).unwrap();

        assert_eq!(history.entries().len(), HISTORY_LIMIT);
        assert_eq!(history.entries()[0].display_name, "App 519");
        assert_eq!(
            history.entries()[HISTORY_LIMIT - 1].display_name,
            "App 20",
            "the oldest 20 entries are pruned"
        );
        // The cap survives a reload, not just the in-memory vector.
        assert_eq!(
            load_history(&dir.path().join("uninstall-history.json"))
                .entries
                .len(),
            HISTORY_LIMIT
        );

        // Prepending a newer entry drops the oldest one.
        history.record(vec![entry("Newest", 9_999, 1)]).unwrap();
        assert_eq!(history.entries()[0].display_name, "Newest");
        assert_eq!(history.entries().len(), HISTORY_LIMIT);
        assert!(history
            .entries()
            .iter()
            .all(|entry| entry.display_name != "App 20"));
    }

    #[test]
    fn malformed_file_recovers_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("uninstall-history.json");
        std::fs::write(&path, "{not json").unwrap();

        let loaded = load_history(&path);
        assert!(loaded.entries.is_empty());
        assert!(loaded.warning.is_some());

        let history = UninstallHistory::load(path);
        assert!(history.warning().is_some());
        assert_eq!(history.total_reclaimed(), 0);

        // The next completed removal rewrites a healthy file.
        let mut history = history;
        history.record(vec![entry("Recovered", 1, 42)]).unwrap();
        assert_eq!(
            load_history(&dir.path().join("uninstall-history.json"))
                .entries
                .len(),
            1
        );
    }

    #[test]
    fn missing_file_is_an_empty_log_without_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let loaded = load_history(&dir.path().join("absent.json"));
        assert!(loaded.entries.is_empty());
        assert!(loaded.warning.is_none());
    }

    /// The `.reg` folder survives a save/load cycle unchanged, and an entry
    /// without one keeps serializing without the key.
    #[test]
    fn backup_directory_round_trips_and_stays_optional() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("uninstall-history.json");
        let backup = dir.path().join("backups").join("gui-uninstall-1700000000");
        let entries = vec![
            UninstallHistoryEntry {
                backup_dir: Some(backup.clone()),
                ..entry("With Backup", 1_700_000_000, 10)
            },
            entry("No Backup", 1_700_000_100, 10),
        ];
        save_history(&path, &entries).unwrap();

        let loaded = load_history(&path);
        assert!(loaded.warning.is_none());
        assert_eq!(loaded.entries, entries, "the round trip is lossless");
        assert_eq!(
            loaded.entries[0].backup_dir.as_deref(),
            Some(backup.as_path())
        );
        assert_eq!(loaded.entries[1].backup_dir, None);

        // An entry without a backup never writes the key at all.
        let json = std::fs::read_to_string(&path).unwrap();
        assert_eq!(json.matches("backup_dir").count(), 1, "{json}");
    }

    /// A history file written before `backup_dir` existed still parses, and the
    /// missing field defaults to `None` instead of discarding the log.
    #[test]
    fn legacy_history_without_backup_dir_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("uninstall-history.json");
        std::fs::write(
            &path,
            r#"{
  "version": 1,
  "entries": [
    {
      "timestamp": 1700000000,
      "display_name": "Legacy App",
      "publisher": "Old Publisher",
      "version": "0.1.0",
      "source": "Registry",
      "reclaimed_bytes": 2048,
      "outcome": "uninstalled"
    }
  ]
}"#,
        )
        .unwrap();

        let loaded = load_history(&path);
        assert!(loaded.warning.is_none(), "{:?}", loaded.warning);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].display_name, "Legacy App");
        assert_eq!(loaded.entries[0].backup_dir, None);
        assert_eq!(loaded.entries[0].outcome, RemovalOutcome::Uninstalled);
    }

    #[test]
    fn backup_folder_lists_only_reg_files_in_name_order() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b.reg", "a.REG", "notes.txt", "c.reg"] {
            std::fs::write(dir.path().join(name), b"Windows Registry Editor").unwrap();
        }
        std::fs::create_dir(dir.path().join("sub.reg")).unwrap();

        let files = backup_reg_files(dir.path());
        let names: Vec<String> = files
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.REG", "b.reg", "c.reg"]);

        assert!(backup_reg_files(&dir.path().join("absent")).is_empty());
    }

    #[test]
    fn backup_folder_caps_what_one_restore_can_import() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..BACKUP_FILE_LIMIT + 5 {
            std::fs::write(dir.path().join(format!("{index:03}.reg")), b"x").unwrap();
        }
        assert_eq!(backup_reg_files(dir.path()).len(), BACKUP_FILE_LIMIT);
    }

    #[test]
    fn newer_version_starts_a_fresh_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("uninstall-history.json");
        std::fs::write(
            &path,
            format!(
                r#"{{"version":99,"entries":[{}]}}"#,
                serde_json::to_string(&entry("Future", 1, 7)).unwrap()
            ),
        )
        .unwrap();
        let loaded = load_history(&path);
        assert!(loaded.entries.is_empty());
        assert!(loaded.warning.is_some());
    }

    #[test]
    fn totals_aggregate_reclaimed_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut history = store(dir.path());
        history
            .record(vec![
                entry("A", 3, 1_024),
                entry("B", 2, 2_048),
                entry("C", 1, 0),
            ])
            .unwrap();
        assert_eq!(history.total_reclaimed(), 3_072);
        assert_eq!(history.total_removals(), 3);

        history.clear().unwrap();
        assert_eq!(history.total_reclaimed(), 0);
        assert_eq!(history.total_removals(), 0);
        assert!(load_history(&dir.path().join("uninstall-history.json"))
            .entries
            .is_empty());
    }

    #[test]
    fn filters_match_visible_fields() {
        let ghost = UninstallHistoryEntry {
            outcome: RemovalOutcome::DeadEntryRemoved,
            ..entry("Ghost App", 1_700_000_000, 0)
        };
        assert!(ghost.matches("ghost"));
        assert!(ghost.matches("example publisher"));
        assert!(ghost.matches("dead entry"));
        assert!(ghost.matches("2023-11-14"));
        assert!(!ghost.matches("spotify"));
        assert!(ghost.matches("  "));
    }

    #[test]
    fn timestamps_render_in_utc() {
        assert_eq!(format_timestamp(0), "1970-01-01 00:00");
        assert_eq!(format_timestamp(1_700_000_000), "2023-11-14 22:13");
        assert_ne!(format_timestamp(u64::MAX), "");
        assert!(now_seconds() > 1_600_000_000);
    }

    #[test]
    fn history_view_rebuilds_only_when_the_generation_or_query_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut history = store(dir.path());
        history
            .record(vec![entry("Alpha", 3, 1), entry("Beta", 2, 1)])
            .unwrap();

        let mut view = HistoryView::default();
        assert!(view.sync(&history, ""), "the first sync builds");
        assert_eq!(view.indices(), &[0, 1]);
        assert_eq!(view.timestamp(0), format_timestamp(2));
        assert!(!view.sync(&history, ""), "the same key reuses the cache");

        assert!(view.sync(&history, "beta"));
        assert_eq!(view.indices(), &[0]);
        assert!(!view.sync(&history, "beta"));

        history.record(vec![entry("Gamma", 1, 1)]).unwrap();
        assert!(view.sync(&history, "beta"), "a new generation rebuilds");
        assert_eq!(view.indices(), &[1]);
    }

    #[test]
    fn mark_reboot_scheduled_promotes_only_the_matching_entry_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("backups").join("run");
        let mut history = store(dir.path());
        history
            .record(vec![
                UninstallHistoryEntry {
                    outcome: RemovalOutcome::PartialCleanup,
                    backup_dir: Some(backup.clone()),
                    ..entry("Target", 100, 512)
                },
                entry("Target", 200, 999),
                entry("Other", 100, 123),
            ])
            .unwrap();

        let generation = history.generation();
        let changed = history
            .mark_reboot_scheduled(100, &["Target".to_owned()])
            .unwrap();
        assert_eq!(changed, 1);
        assert_eq!(history.generation(), generation.wrapping_add(1));
        assert_eq!(
            history.entries().len(),
            3,
            "no duplicate entries are created"
        );

        let promoted = history
            .entries()
            .iter()
            .find(|entry| entry.timestamp == 100 && entry.display_name == "Target")
            .unwrap();
        assert_eq!(promoted.outcome, RemovalOutcome::RebootScheduled);
        assert_eq!(promoted.reclaimed_bytes, 512);
        assert_eq!(promoted.backup_dir.as_deref(), Some(backup.as_path()));
        assert_eq!(promoted.publisher.as_deref(), Some("Example Publisher"));
        assert_eq!(promoted.version.as_deref(), Some("1.2.3"));
        assert_eq!(promoted.source, "Registry");

        let untouched = history
            .entries()
            .iter()
            .filter(|entry| !(entry.timestamp == 100 && entry.display_name == "Target"))
            .collect::<Vec<_>>();
        assert_eq!(untouched.len(), 2);
        assert!(untouched
            .iter()
            .all(|entry| entry.outcome == RemovalOutcome::Uninstalled));
        assert!(untouched.iter().any(|entry| entry.reclaimed_bytes == 999));
        assert!(untouched.iter().any(|entry| entry.reclaimed_bytes == 123));

        // The promotion survives a reload from disk.
        let reloaded = store(dir.path());
        assert_eq!(
            reloaded
                .entries()
                .iter()
                .find(|entry| entry.timestamp == 100 && entry.display_name == "Target")
                .unwrap()
                .outcome,
            RemovalOutcome::RebootScheduled
        );

        // Idempotent: a second call, and a call matching nothing, change
        // neither the entries nor the generation.
        let generation = history.generation();
        assert_eq!(
            history
                .mark_reboot_scheduled(100, &["Target".to_owned()])
                .unwrap(),
            0
        );
        assert_eq!(
            history
                .mark_reboot_scheduled(999, &["Missing".to_owned()])
                .unwrap(),
            0
        );
        assert_eq!(history.generation(), generation);
        assert_eq!(history.entries().len(), 3);
    }

    #[test]
    fn failed_promotion_save_keeps_entries_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let history_dir = dir.path().join("history");
        let path = history_dir.join("uninstall-history.json");
        let mut history = UninstallHistory::load(path.clone());
        history
            .record(vec![UninstallHistoryEntry {
                outcome: RemovalOutcome::PartialCleanup,
                ..entry("Target", 100, 512)
            }])
            .unwrap();
        let generation = history.generation();

        // Replace the history folder with a regular file so saving fails.
        std::fs::remove_dir_all(&history_dir).unwrap();
        std::fs::write(&history_dir, b"not a directory").unwrap();
        let error = history
            .mark_reboot_scheduled(100, &["Target".to_owned()])
            .expect_err("saving into a file path must fail");
        assert!(!error.is_empty());
        assert_eq!(
            history.entries()[0].outcome,
            RemovalOutcome::PartialCleanup,
            "a failed save must not mutate the in-memory entry"
        );
        assert_eq!(history.generation(), generation);

        // Removing the blocker lets a later retry persist the promotion.
        std::fs::remove_file(&history_dir).unwrap();
        assert_eq!(
            history
                .mark_reboot_scheduled(100, &["Target".to_owned()])
                .unwrap(),
            1
        );
        assert_eq!(
            history.entries()[0].outcome,
            RemovalOutcome::RebootScheduled
        );
        assert_eq!(
            load_history(&path).entries[0].outcome,
            RemovalOutcome::RebootScheduled
        );
    }

    #[test]
    fn failed_record_save_keeps_entries_and_generation() {
        let dir = tempfile::tempdir().unwrap();
        let history_dir = dir.path().join("history");
        let path = history_dir.join("uninstall-history.json");
        let mut history = UninstallHistory::load(path.clone());
        history.record(vec![entry("Existing", 100, 512)]).unwrap();
        let entries_snapshot = history.entries().to_vec();
        let generation = history.generation();
        let new_entry = entry("New", 200, 256);

        // Replace the history folder with a regular file so saving fails.
        std::fs::remove_dir_all(&history_dir).unwrap();
        std::fs::write(&history_dir, b"not a directory").unwrap();
        let error = history
            .record(vec![new_entry.clone()])
            .expect_err("saving into a file path must fail");
        assert!(!error.is_empty());
        assert_eq!(
            history.entries(),
            entries_snapshot.as_slice(),
            "a failed save must keep the existing entries untouched"
        );
        assert_eq!(history.generation(), generation);

        // Removing the blocker lets a later retry persist the entry.
        std::fs::remove_file(&history_dir).unwrap();
        history.record(vec![new_entry.clone()]).unwrap();
        assert_eq!(history.generation(), generation.wrapping_add(1));
        assert_eq!(history.entries()[0], new_entry);
        assert_eq!(history.entries()[1], entries_snapshot[0]);
        assert_eq!(load_history(&path).entries, history.entries());
    }

    #[test]
    fn failed_clear_save_keeps_entries_for_retry() {
        let dir = tempfile::tempdir().unwrap();
        let history_dir = dir.path().join("history");
        let path = history_dir.join("uninstall-history.json");
        let mut history = UninstallHistory::load(path.clone());
        history
            .record(vec![entry("First", 100, 512), entry("Second", 200, 256)])
            .unwrap();
        let entries_snapshot = history.entries().to_vec();
        let generation = history.generation();

        // Replace the history folder with a regular file so saving fails.
        std::fs::remove_dir_all(&history_dir).unwrap();
        std::fs::write(&history_dir, b"not a directory").unwrap();
        let error = history
            .clear()
            .expect_err("saving into a file path must fail");
        assert!(!error.is_empty());
        assert_eq!(history.entries(), entries_snapshot.as_slice());
        assert_eq!(history.generation(), generation);

        // Removing the blocker lets a later retry clear and persist.
        std::fs::remove_file(&history_dir).unwrap();
        history.clear().unwrap();
        assert!(history.entries().is_empty());
        assert_eq!(history.generation(), generation.wrapping_add(1));
        assert!(load_history(&path).entries.is_empty());
    }
}
