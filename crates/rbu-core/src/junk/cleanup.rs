//! Reversible cleanup orchestration.

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::junk::backup::RegistryBackup;
use crate::junk::model::{JunkCandidate, JunkKind};
use crate::junk::reboot::RebootScheduler;
use crate::model::AppEntry;
use crate::paths::SystemPaths;
use crate::ports::{
    DeleteMode, FileRemover, FileSystem, FileWriter, RebootDeleter, RegistryKey, RegistryReader,
    RegistryWriter, RemoveOutcome,
};
use crate::safety::{ConfidenceLevel, PathRole, RegistryRole, SafetyEngine};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupOptions {
    pub min_confidence: ConfidenceLevel,
    pub allow_questionable: bool,
    /// Opt-in for manually unlocked bad-rated candidates. Hard-blocked
    /// candidates are still rejected by the safety re-check.
    #[serde(default)]
    pub allow_risky: bool,
    pub delete_mode: DeleteMode,
    pub permanent_fallback: bool,
    /// Opt-in: when a delete fails because a process holds the path, register
    /// it for deletion at the next reboot. Off by default because it needs an
    /// administrator token and leaves the run pending a reboot.
    #[serde(default)]
    pub schedule_reboot_delete: bool,
    pub backup_root: Option<PathBuf>,
    pub dry_run: bool,
}

impl Default for CleanupOptions {
    fn default() -> Self {
        Self {
            min_confidence: ConfidenceLevel::Good,
            allow_questionable: false,
            allow_risky: false,
            delete_mode: DeleteMode::RecycleBin,
            permanent_fallback: false,
            schedule_reboot_delete: false,
            backup_root: None,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanupStatus {
    Cleaned,
    Recycled,
    /// Locked: registered for deletion at the next reboot, still on disk.
    ScheduledForReboot,
    Skipped,
    Failed,
    DryRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupResult {
    pub candidate_id: String,
    pub kind: JunkKind,
    pub display: String,
    pub status: CleanupStatus,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupReport {
    pub results: Vec<CleanupResult>,
    pub backup_directory: Option<PathBuf>,
    pub aborted: bool,
    /// Paths whose delete failed because a running process holds them. A
    /// reboot-scheduled delete is the only way left for these, and the GUI
    /// offers it explicitly instead of trying it on a default run.
    #[serde(default)]
    pub locked_paths: Vec<PathBuf>,
}

impl CleanupReport {
    /// Items registered for deletion at the next reboot.
    pub fn scheduled_for_reboot(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.status == CleanupStatus::ScheduledForReboot)
            .count()
    }

    /// The run changed the machine but needs a reboot to finish.
    pub fn requires_reboot(&self) -> bool {
        self.scheduled_for_reboot() > 0
    }
}

pub struct CleanupEngine {
    fs: Arc<dyn FileSystem>,
    registry: Arc<dyn RegistryReader>,
    registry_writer: Arc<dyn RegistryWriter>,
    remover: Arc<dyn FileRemover>,
    writer: Arc<dyn FileWriter>,
    paths: SystemPaths,
    options: CleanupOptions,
    /// Only set when the caller opted into reboot scheduling; without it the
    /// engine reports locked paths and deletes nothing extra.
    rebooter: Option<Arc<dyn RebootDeleter>>,
}

impl CleanupEngine {
    pub fn new(
        fs: Arc<dyn FileSystem>,
        registry: Arc<dyn RegistryReader>,
        registry_writer: Arc<dyn RegistryWriter>,
        remover: Arc<dyn FileRemover>,
        writer: Arc<dyn FileWriter>,
        paths: SystemPaths,
        options: CleanupOptions,
    ) -> Self {
        Self {
            fs,
            registry,
            registry_writer,
            remover,
            writer,
            paths,
            options,
            rebooter: None,
        }
    }

    /// Opt in to registering locked leftovers for deletion at the next reboot.
    /// Ignored unless [`CleanupOptions::schedule_reboot_delete`] is also set.
    pub fn with_reboot_deleter(mut self, deleter: Arc<dyn RebootDeleter>) -> Self {
        self.rebooter = Some(deleter);
        self
    }

    pub fn run(
        &self,
        candidates: &[JunkCandidate],
        uninstalled: &[AppEntry],
        remaining: &[AppEntry],
    ) -> CleanupReport {
        let safety = SafetyEngine::new(self.fs.as_ref(), &self.paths, remaining);
        let mut report = CleanupReport::default();
        let mut selected = Vec::new();

        for candidate in candidates {
            let Some(app) = uninstalled
                .iter()
                .find(|app| candidate.app_ids.iter().any(|id| id == &app.id))
            else {
                report.results.push(skip(
                    candidate,
                    "source application is not in the uninstall list",
                ));
                continue;
            };
            let assessment = match (&candidate.registry_key, &candidate.path) {
                (Some(key), _) if candidate.kind.is_registry() => {
                    let role = match candidate.kind {
                        JunkKind::UninstallRegistryKey => RegistryRole::UninstallKey,
                        _ => RegistryRole::AppKey,
                    };
                    safety.assess_registry(app, key, role)
                }
                (_, Some(path)) => {
                    let role = PathRole::Shortcut {
                        target: candidate.target.clone(),
                    };
                    let role = if matches!(
                        candidate.kind,
                        JunkKind::StartMenuShortcut | JunkKind::DesktopShortcut
                    ) {
                        role
                    } else if candidate.kind == JunkKind::InstallDirectory {
                        PathRole::InstallDirectory
                    } else if candidate.kind == JunkKind::PublisherDirectory {
                        PathRole::PublisherDirectory
                    } else {
                        PathRole::AppDataDirectory
                    };
                    safety.assess_path(app, path, &role)
                }
                _ => {
                    report
                        .results
                        .push(skip(candidate, "candidate has no path or registry key"));
                    continue;
                }
            };
            if candidate.manual_only {
                report.results.push(skip(
                    candidate,
                    "scheduled tasks and services require manual review",
                ));
                continue;
            }
            if assessment.hard_blocked {
                report.results.push(skip(
                    candidate,
                    &format!("safety blocked: {}", assessment.reasons.join("; ")),
                ));
                continue;
            }
            if assessment.level == ConfidenceLevel::Bad && !self.options.allow_risky {
                report.results.push(skip(
                    candidate,
                    &format!(
                        "bad-rated candidate requires explicit unlock: {}",
                        assessment.reasons.join("; ")
                    ),
                ));
                continue;
            }
            if assessment.level < self.options.min_confidence {
                report.results.push(skip(
                    candidate,
                    &format!(
                        "confidence {} below minimum {}",
                        assessment.level.label(),
                        self.options.min_confidence.label()
                    ),
                ));
                continue;
            }
            if assessment.level == ConfidenceLevel::Questionable && !self.options.allow_questionable
            {
                report.results.push(skip(
                    candidate,
                    "questionable candidate requires explicit opt-in",
                ));
                continue;
            }
            selected.push(candidate.clone());
        }

        if self.options.dry_run {
            for candidate in &selected {
                report.results.push(CleanupResult {
                    candidate_id: candidate.id.clone(),
                    kind: candidate.kind,
                    display: candidate.display.clone(),
                    status: CleanupStatus::DryRun,
                    message: "would be cleaned".into(),
                });
            }
            return report;
        }

        let registry_keys: Vec<RegistryKey> = selected
            .iter()
            .filter_map(|candidate| candidate.registry_key.clone())
            .collect();
        if !registry_keys.is_empty() {
            let root = self.backup_root();
            let backup = root.as_deref().map(|root| {
                RegistryBackup::build(
                    self.registry.as_ref(),
                    self.writer.as_ref(),
                    root,
                    &registry_keys,
                )
            });
            match backup {
                Some(Ok(backup)) => {
                    report.backup_directory = Some(backup.directory.clone());
                }
                Some(Err(error)) => {
                    report.aborted = true;
                    for candidate in &selected {
                        report.results.push(CleanupResult {
                            candidate_id: candidate.id.clone(),
                            kind: candidate.kind,
                            display: candidate.display.clone(),
                            status: CleanupStatus::Failed,
                            message: format!("backup failed, nothing deleted: {error}"),
                        });
                    }
                    return report;
                }
                None => {
                    report.aborted = true;
                    for candidate in &selected {
                        report.results.push(CleanupResult {
                            candidate_id: candidate.id.clone(),
                            kind: candidate.kind,
                            display: candidate.display.clone(),
                            status: CleanupStatus::Failed,
                            message: "no backup directory available, nothing deleted".into(),
                        });
                    }
                    return report;
                }
            }
        }

        for candidate in selected
            .iter()
            .filter(|candidate| candidate.kind.is_registry())
        {
            let Some(key) = &candidate.registry_key else {
                continue;
            };
            report
                .results
                .push(match self.registry_writer.delete_tree(key) {
                    Ok(()) => cleaned(candidate, "registry key deleted"),
                    Err(error) => failed(candidate, error.to_string()),
                });
        }

        let mut files: Vec<&JunkCandidate> = selected
            .iter()
            .filter(|candidate| !candidate.kind.is_registry())
            .collect();
        files.sort_by_key(|candidate| {
            std::cmp::Reverse(
                candidate
                    .path
                    .as_deref()
                    .map(|path| path.components().count())
                    .unwrap_or(0),
            )
        });
        for candidate in files {
            let Some(path) = &candidate.path else {
                continue;
            };
            if self.fs.is_reparse_point(path) {
                report
                    .results
                    .push(skip(candidate, "candidate became a reparse point"));
                continue;
            }
            if !self.fs.exists(path) {
                report
                    .results
                    .push(skip(candidate, "path no longer exists"));
                continue;
            }
            if candidate.kind == JunkKind::PublisherDirectory
                && !self
                    .fs
                    .read_dir(path)
                    .is_ok_and(|entries| entries.is_empty())
            {
                report
                    .results
                    .push(skip(candidate, "publisher folder is no longer empty"));
                continue;
            }
            match self.remover.remove(path, self.options.delete_mode) {
                Ok(RemoveOutcome::Recycled) => {
                    report.results.push(CleanupResult {
                        candidate_id: candidate.id.clone(),
                        kind: candidate.kind,
                        display: candidate.display.clone(),
                        status: CleanupStatus::Recycled,
                        message: "moved to Recycle Bin".into(),
                    });
                }
                Ok(RemoveOutcome::PermanentlyDeleted) => {
                    report
                        .results
                        .push(cleaned(candidate, "deleted permanently"));
                }
                Err(error) => {
                    // A locked path is recorded even when the caller did not
                    // opt in: the GUI counts them to offer the reboot action.
                    if error.is_sharing_violation() {
                        report.locked_paths.push(path.clone());
                    }
                    if let Some(result) = self.schedule_reboot(candidate, path, &error) {
                        report.results.push(result);
                    } else if self.options.delete_mode == DeleteMode::RecycleBin
                        && self.options.permanent_fallback
                    {
                        match self.remover.remove(path, DeleteMode::Permanent) {
                            Ok(RemoveOutcome::PermanentlyDeleted) => report.results.push(cleaned(
                                candidate,
                                "Recycle Bin failed; deleted permanently",
                            )),
                            Ok(RemoveOutcome::Recycled) => report
                                .results
                                .push(cleaned(candidate, "Recycle Bin failed; removed")),
                            Err(retry) => report.results.push(failed(
                                candidate,
                                format!("{error}; permanent retry failed: {retry}"),
                            )),
                        }
                    } else {
                        report.results.push(failed(candidate, error.to_string()));
                    }
                }
            }
        }

        report
    }

    /// Opt-in reboot fallback for one locked path.
    ///
    /// Returns `None` when the caller did not ask for it or the failure was not
    /// a sharing/lock error, so the ordinary failure path keeps its message.
    fn schedule_reboot(
        &self,
        candidate: &JunkCandidate,
        path: &std::path::Path,
        error: &crate::ports::RemoveError,
    ) -> Option<CleanupResult> {
        if !self.options.schedule_reboot_delete || !error.is_sharing_violation() {
            return None;
        }
        let deleter = self.rebooter.as_ref()?;
        let report = RebootScheduler::new(self.fs.clone(), deleter.clone()).schedule(path);
        if report.scheduled.is_empty() {
            let reason = report
                .failures
                .first()
                .map(|failure| failure.message.clone())
                .unwrap_or_else(|| "no path could be scheduled".into());
            return Some(failed(
                candidate,
                format!("{error}; deletion on reboot not scheduled: {reason}"),
            ));
        }
        let mut message = format!(
            "locked; {} path(s) scheduled for deletion on reboot",
            report.scheduled.len()
        );
        if !report.failures.is_empty() {
            message.push_str(&format!(", {} not scheduled", report.failures.len()));
        }
        Some(CleanupResult {
            candidate_id: candidate.id.clone(),
            kind: candidate.kind,
            display: candidate.display.clone(),
            status: CleanupStatus::ScheduledForReboot,
            message,
        })
    }

    fn backup_root(&self) -> Option<PathBuf> {
        if let Some(root) = &self.options.backup_root {
            return Some(root.clone());
        }
        let base = self.paths.local_appdata.as_ref()?.join(r"rbu\backups");
        let seconds = time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
        Some(base.join(crate::staging::run_directory_name("cleanup", seconds)))
    }
}

fn cleaned(candidate: &JunkCandidate, message: &str) -> CleanupResult {
    CleanupResult {
        candidate_id: candidate.id.clone(),
        kind: candidate.kind,
        display: candidate.display.clone(),
        status: CleanupStatus::Cleaned,
        message: message.into(),
    }
}

fn failed(candidate: &JunkCandidate, message: String) -> CleanupResult {
    CleanupResult {
        candidate_id: candidate.id.clone(),
        kind: candidate.kind,
        display: candidate.display.clone(),
        status: CleanupStatus::Failed,
        message,
    }
}

fn skip(candidate: &JunkCandidate, message: &str) -> CleanupResult {
    CleanupResult {
        candidate_id: candidate.id.clone(),
        kind: candidate.kind,
        display: candidate.display.clone(),
        status: CleanupStatus::Skipped,
        message: message.into(),
    }
}
