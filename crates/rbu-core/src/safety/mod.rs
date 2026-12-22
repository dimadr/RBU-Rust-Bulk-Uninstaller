//! Mandatory safety checks for every destructive cleanup candidate.

mod generic;
mod paths;
mod registry;
mod score;
mod shared;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{AppEntry, AppSource};
use crate::paths::SystemPaths;
use crate::ports::{FileSystem, RegistryKey};

/// Ordered from least to most trustworthy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Bad,
    Questionable,
    Good,
    #[default]
    VeryGood,
}

impl ConfidenceLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Bad => "bad",
            Self::Questionable => "questionable",
            Self::Good => "good",
            Self::VeryGood => "very good",
        }
    }
}

/// The shape of a filesystem candidate. Shortcut targets are supplied so the
/// confidence rules can prove the link pointed inside the removed app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathRole {
    InstallDirectory,
    PublisherDirectory,
    AppDataDirectory,
    Shortcut { target: Option<PathBuf> },
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryRole {
    UninstallKey,
    AppKey,
    Other,
}

/// An owned reference used by reports and revalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateRef {
    Path(PathBuf),
    Registry(RegistryKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyAssessment {
    pub level: ConfidenceLevel,
    pub hard_blocked: bool,
    pub reasons: Vec<String>,
    /// `(size_bytes, file_count)` collected by the same bounded tree walk that
    /// produced [`Self::level`], when a complete count was available.
    ///
    /// Callers that need a size (the junk scanner) reuse this instead of
    /// walking the tree a second time.
    pub stats: Option<(u64, u64)>,
}

impl SafetyAssessment {
    pub fn default_selected(&self) -> bool {
        !self.hard_blocked && self.level >= ConfidenceLevel::Good
    }

    fn blocked(reason: impl Into<String>) -> Self {
        Self {
            level: ConfidenceLevel::Bad,
            hard_blocked: true,
            reasons: vec![reason.into()],
            stats: None,
        }
    }

    fn cap(&mut self, level: ConfidenceLevel, reason: impl Into<String>) {
        if self.level > level {
            self.level = level;
        }
        self.reasons.push(reason.into());
    }
}

/// Shared safety engine. The scanner and the cleanup engine both call it so a
/// candidate cannot become trusted merely by being cached in a report.
pub struct SafetyEngine<'a> {
    fs: &'a dyn FileSystem,
    protection: paths::PathProtection,
    shared: shared::RemainingIndex,
}

pub use paths::PathProtection;

impl<'a> SafetyEngine<'a> {
    pub fn new(fs: &'a dyn FileSystem, paths: &'a SystemPaths, remaining: &'a [AppEntry]) -> Self {
        Self {
            fs,
            protection: paths::PathProtection::new(paths),
            shared: shared::RemainingIndex::new(remaining),
        }
    }

    pub fn assess_path(
        &self,
        app: &AppEntry,
        candidate: &Path,
        role: &PathRole,
    ) -> SafetyAssessment {
        let (normalized, key) = {
            let _span = tracing::info_span!("cheap_pre_filters").entered();
            let normalized = self.normalize(candidate);
            let key = crate::util::normalize_path_key(&normalized);

            if let Some(reason) = self.protection.reason_with_key(&key, &normalized, role) {
                return SafetyAssessment::blocked(reason);
            }
            if let Some(reason) = self.shared.path_conflict(&key, role) {
                return SafetyAssessment::blocked(reason);
            }
            if generic::is_generic_only(&normalized) {
                return SafetyAssessment::blocked(
                    "name consists only of generic setup/shared tokens",
                );
            }
            if self.fs.is_reparse_point(&normalized) {
                return SafetyAssessment::blocked("candidate is a symlink or junction");
            }
            (normalized, key)
        };
        let _ = key;

        let _inspect_span = tracing::info_span!("directory_content_inspection").entered();
        let mut assessment = score::score_path_with_key(app, &normalized, &key, role);
        let cap = if self.fs.is_dir(&normalized) {
            match score::inspect_directory_tree(self.fs, &normalized, role) {
                Ok(inspection) => {
                    if let Some(reason) = inspection.block_reason() {
                        return SafetyAssessment::blocked(reason);
                    }
                    // Reuse the counts from this single bounded walk; the junk
                    // scanner would otherwise repeat the whole traversal.
                    assessment.stats = inspection.stats;
                    inspection.content_cap()
                }
                Err(_) => None,
            }
        } else {
            score::content_risk(self.fs, &normalized, role)
        };
        if let Some((level, reason)) = cap {
            assessment.cap(level, reason);
        }
        if assessment.reasons.is_empty() {
            assessment
                .reasons
                .push("matched removed application".into());
        }
        assessment
    }

    /// Cheap O(1) pre-filters that require no recursive filesystem walk.
    /// Returns `Some(blocked_assessment)` if the candidate is definitely blocked.
    pub(crate) fn pre_filter_unclaimed(&self, candidate: &Path) -> Option<SafetyAssessment> {
        let role = PathRole::Other;
        let key = crate::util::normalize_path_key(candidate);
        if let Some(reason) = self.protection.reason_with_key(&key, candidate, &role) {
            return Some(SafetyAssessment::blocked(reason));
        }
        if let Some(reason) = self.shared.path_conflict(&key, &role) {
            return Some(SafetyAssessment::blocked(reason));
        }
        if generic::is_generic_only(candidate) {
            return Some(SafetyAssessment::blocked(
                "name consists only of generic setup/shared tokens",
            ));
        }
        None
    }

    /// Score an unclaimed directory that already passed pre-filters and
    /// single-pass `inspect_directory_tree`.
    pub(crate) fn score_unclaimed(
        &self,
        normalized: &Path,
        inspection: &score::TreeInspection,
    ) -> SafetyAssessment {
        let app = AppEntry::new("", "", AppSource::Orphaned);
        let key = crate::util::normalize_path_key(normalized);
        let mut assessment = score::score_path_with_key(&app, normalized, &key, &PathRole::Other);
        if let Some(reason) = inspection.block_reason() {
            return SafetyAssessment::blocked(reason);
        }
        assessment.stats = inspection.stats;
        if let Some((level, reason)) = inspection.content_cap() {
            assessment.cap(level, reason);
        }
        if assessment.reasons.is_empty() {
            assessment
                .reasons
                .push("matched removed application".into());
        }
        assessment
    }

    /// Single-pass bounded inspection of an unclaimed directory tree.
    pub(crate) fn inspect_unclaimed_tree(
        &self,
        path: &Path,
    ) -> std::io::Result<score::TreeInspection> {
        score::inspect_directory_tree(self.fs, path, &PathRole::Other)
    }

    /// Assess a path that no installed app claims, using manual-review scoring.
    pub fn assess_unclaimed(&self, candidate: &Path) -> SafetyAssessment {
        let app = AppEntry::new("", "", AppSource::Orphaned);
        self.assess_path(&app, candidate, &PathRole::Other)
    }

    pub fn assess_registry(
        &self,
        app: &AppEntry,
        candidate: &RegistryKey,
        role: RegistryRole,
    ) -> SafetyAssessment {
        if let Some(reason) = registry::protected_registry_reason(candidate, app, role) {
            return SafetyAssessment::blocked(reason);
        }
        if role == RegistryRole::UninstallKey && app.registry_key.as_ref() != Some(candidate) {
            return SafetyAssessment::blocked(
                "uninstall key does not exactly match the removed application",
            );
        }
        if let Some(reason) = self.shared.registry_conflict(candidate) {
            return SafetyAssessment::blocked(reason);
        }
        if let Some(reason) = generic::generic_registry_reason(candidate, role) {
            return SafetyAssessment::blocked(reason);
        }

        let mut assessment = score::score_registry(app, candidate, role);
        if assessment.reasons.is_empty() {
            assessment
                .reasons
                .push("matched removed application".into());
        }
        assessment
    }

    pub(crate) fn normalize(&self, path: &Path) -> PathBuf {
        let resolved = if self.fs.exists(path) {
            self.fs
                .canonicalize(path)
                .unwrap_or_else(|_| path.to_path_buf())
        } else {
            path.to_path_buf()
        };
        let text = resolved.to_string_lossy();
        let stripped = crate::util::strip_win32_namespace(&text);
        if stripped == text {
            resolved
        } else {
            PathBuf::from(stripped)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppEntry, AppSource};
    use crate::ports::{RegistryHive, RegistryKey, RegistryView};
    use crate::test_support::InMemoryFileSystem;

    fn app(name: &str) -> AppEntry {
        AppEntry::new("app:1", name, AppSource::Registry)
    }

    fn engine<'a>(
        fs: &'a InMemoryFileSystem,
        paths: &'a SystemPaths,
        remaining: &'a [AppEntry],
    ) -> SafetyEngine<'a> {
        SafetyEngine::new(fs, paths, remaining)
    }

    #[test]
    fn confidence_levels_are_ordered() {
        assert!(ConfidenceLevel::VeryGood > ConfidenceLevel::Good);
        assert!(ConfidenceLevel::Questionable < ConfidenceLevel::Good);
        assert!(ConfidenceLevel::Bad < ConfidenceLevel::Questionable);
    }

    #[test]
    fn install_location_is_very_good() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let install = paths.program_files.as_ref().unwrap().join("Demo");
        let fs = InMemoryFileSystem::new().with_file(install.join("app.exe"), b"exe");
        let mut entry = app("Demo");
        entry.install_location = Some(install.clone());
        let remaining = [];
        let report = engine(&fs, &paths, &remaining).assess_path(
            &entry,
            &install,
            &PathRole::InstallDirectory,
        );
        assert_eq!(report.level, ConfidenceLevel::VeryGood);
        assert!(report.default_selected());
        assert_eq!(
            report.stats,
            Some((3, 1)),
            "the assessment should expose the counts from its single tree walk"
        );
    }

    #[test]
    fn system_and_runtime_roots_are_blocked() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = engine(&fs, &paths, &remaining);
        let entry = app("Demo");

        for path in [
            paths.program_files.clone().unwrap(),
            paths.windows_dir.clone().unwrap().join("System32"),
            paths
                .program_files
                .as_ref()
                .unwrap()
                .join(r"Shared\Microsoft.NET\Framework64"),
            paths
                .program_files
                .as_ref()
                .unwrap()
                .join(r"Shared\Microsoft\EdgeWebView"),
        ] {
            let report = safety.assess_path(&entry, &path, &PathRole::Other);
            assert!(report.hard_blocked, "{} should be blocked", path.display());
            assert_eq!(report.level, ConfidenceLevel::Bad);
        }
    }

    #[test]
    fn shared_install_location_is_blocked() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let install = paths.program_files.as_ref().unwrap().join("Shared");
        let fs = InMemoryFileSystem::new().with_file(install.join("app.exe"), b"exe");
        let entry = app("Gone");
        let mut remaining = app("Still here");
        remaining.install_location = Some(install.join("child"));
        let remaining = [remaining];
        let report = engine(&fs, &paths, &remaining).assess_path(
            &entry,
            &install,
            &PathRole::InstallDirectory,
        );
        assert!(report.hard_blocked);
    }

    #[test]
    fn remaining_index_blocks_publisher_folders_and_registry_overlap() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let fs = InMemoryFileSystem::new();
        let entry = app("Gone");

        let mut publisher_app = app("Other App");
        publisher_app.publisher = Some("Shared Publisher".into());
        let publisher_dir = paths
            .program_files
            .as_ref()
            .unwrap()
            .join("Shared Publisher");
        let remaining = [publisher_app];
        let report = engine(&fs, &paths, &remaining).assess_path(
            &entry,
            &publisher_dir,
            &PathRole::PublisherDirectory,
        );
        assert!(report.hard_blocked);

        let mut registry_app = app("Other App");
        registry_app.registry_key = Some(RegistryKey {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Native64,
            path: r"Software\Vendor\Other".into(),
        });
        let candidate = RegistryKey {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Native64,
            path: r"Software\Vendor".into(),
        };
        let remaining = [registry_app];
        let report = engine(&fs, &paths, &remaining).assess_registry(
            &entry,
            &candidate,
            RegistryRole::AppKey,
        );
        assert!(report.hard_blocked);
    }
}
