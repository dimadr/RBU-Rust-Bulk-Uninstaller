#![forbid(unsafe_code)]

//! Engine and domain layer for rbu.
//!
//! This crate contains no platform-specific code. All operating-system access
//! is expressed through the traits in [`ports`] and implemented by `rbu-win32`.

mod case_fold;
pub mod command;
pub mod csv;
pub mod dead_registry;
pub mod dedupe;
pub mod engine;
pub mod error;
pub mod export;
pub mod force;
pub mod heuristics;
pub mod hooks;
pub mod junk;
pub mod model;
pub mod package_id;
pub mod paths;
pub mod ports;
pub mod presets;
pub mod program_files;
pub mod providers;
pub mod restore;
pub mod runner;
pub mod safety;
pub mod signature;
pub mod size;
pub mod staging;
pub mod startup;
pub mod update;
pub mod util;

#[cfg(test)]
pub(crate) mod test_support;

pub use command::{
    parse_command, preview_with_override, quiet_override_tokens, quote_argument,
    resolve_executable, uninstaller_executable, CommandArgument, CommandSpec, ParsedCommand,
};
pub use dead_registry::{
    backup_directory as dead_registry_backup_directory, is_dead_registry_entry,
    remove_dead_registry_entries, requires_elevation, DeadRegistryRemovalResult,
};
pub use engine::{DiscoveryEngine, DiscoveryOptions, DiscoverySources};
pub use error::ProviderError;
pub use export::{
    app_id_list, csv_bytes, installer_name, json_bytes, parse_app_id_list, selection_report,
    source_name,
};
pub use force::{force_eligibility, force_eligibility_with_paths, ForceIneligibility};
pub use heuristics::InstallerHeuristics;
pub use hooks::{run_hook, validate_hook, HookConfig, HookOutcome, HookPhase};
pub use junk::{
    CleanupEngine, CleanupOptions, CleanupReport, CleanupResult, CleanupStatus, JunkCandidate,
    JunkFailure, JunkKind, JunkReport, JunkScanner,
};
pub use model::{
    AppEntry, AppSource, Architecture, CertificateStatus, DiscoveryReport, InstallerType,
    ProviderFailure, QuietSupport,
};
pub use paths::{rbu_local_dir, SystemPaths};
pub use ports::reg_type;
pub use ports::{
    AppProvider, AppxPackageInfo, AppxPackageSource, DeleteMode, DirEntryInfo, DirEntryMeta,
    ElevationError, ElevationService, FileRemover, FileSystem, FileWriter, KnownFolder,
    KnownFolderError, KnownFolders, MsiProduct, MsiProductSource, RealFileSystem, RealFileWriter,
    RegistryData, RegistryError, RegistryHive, RegistryKey, RegistryRawValue, RegistryReader,
    RegistryValue, RegistryValueKind, RegistryView, RegistryWriter, RemoveError, RemoveOutcome,
    RestorePointError, RestorePointService, ShortcutError, ShortcutResolver, SignatureVerifier,
};
pub use presets::{
    parse_preset_json, resolve_preset, PresetAmbiguity, PresetApp, PresetFilters, PresetResolution,
    RbulPreset, RBUL_VERSION,
};
pub use program_files::{
    ProgramFilesCandidate, ProgramFilesDeletion, ProgramFilesFailure, ProgramFilesReport,
    ProgramFilesScanner,
};
pub use restore::{
    restore_point_error, sanitize_restore_description, DEFAULT_RESTORE_DESCRIPTION,
    MAX_RESTORE_DESCRIPTION,
};
pub use runner::{
    plan_queue_orders, AppxRemover, LockingProcess, ProcessControl, ProcessLauncher,
    ProcessOutcome, QueueControl, QueueEvent, QueueEvents, QueueItemStatus, QueueResult,
    QueueSummary, RunnerDeps, RunnerError, RunningProcess, Sleeper, SystemSleeper,
    UninstallOptions, UninstallQueue,
};
pub use safety::{
    CandidateRef, ConfidenceLevel, PathProtection, PathRole, RegistryRole, SafetyAssessment,
    SafetyEngine,
};
pub use size::{estimate_directory_size, SizeLimits};
pub use startup::{
    StartupEntry, StartupError, StartupFailure, StartupListing, StartupManager, StartupScope,
    StartupSource, StartupStore,
};
