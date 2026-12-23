pub mod enrichment;
pub mod icons;
pub mod runtime;

use enrichment::EnrichmentHandle;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use egui::Context;
use rbu_core::util::{normalize_path_key, paths_overlap, InstallOwnerIndex};
use rbu_core::{
    is_dead_registry_entry, remove_dead_registry_entries, AppEntry, CleanupOptions, CleanupReport,
    ConfidenceLevel, DeadRegistryRemovalResult, DeleteMode, DiscoveryReport, ElevationError,
    FileSystem, ForceIneligibility, JunkCandidate, JunkFailure, PresetResolution,
    ProgramFilesReport, ProgramFilesScanner, QueueControl, QueueEvent, QueueEvents, QueueSummary,
    RbulPreset, RealFileSystem, RegistryKey, RemoveOutcome, StartupEntry, StartupError,
    StartupListing, StartupManager, StartupScope, StartupSource, UninstallQueue,
};

use crate::state::export::ExportFormat;
use crate::state::history::{
    backup_reg_files, load_history, UninstallHistory, UninstallHistoryEntry, HISTORY_FILE,
};
use crate::state::restart::{self, RestartState};
use crate::state::settings::{load_state, state_path, SearchEngine};
use crate::state::startup::BulkAction;
use crate::state::wizard::{
    is_selectable_with_risky, leftover_scan_inputs, UninstallMode, WizardOptions,
};
use crate::update::{self, PrepareError, PreparedUpdate, UpdateInfo};
use runtime::GuiRuntime;

pub enum GuiCommand {
    Rescan,
    StartUninstall {
        app_ids: Vec<String>,
        options: WizardOptions,
    },
    /// Resolve the window under the OS cursor on this worker thread.
    ResolveWindowTarget,
    /// Resolve dropped `.lnk` shortcuts / folders to installed app ids.
    ResolveDroppedPaths {
        paths: Vec<PathBuf>,
    },
    /// Replace the orphan scanner's custom portable folders and rescan.
    UpdatePortableFolders {
        folders: Vec<PathBuf>,
    },
    /// Open the native folder picker on this worker thread.
    PickPortableFolder,
    /// Keep the worker's Force eligibility guard in sync with live protection.
    SetProtectedIds {
        ids: Vec<String>,
    },
    /// Show the native save dialog and write a JSON `.rbul` preset.
    SavePreset {
        preset: RbulPreset,
    },
    /// Show the native open dialog, parse/validate, and resolve a `.rbul` preset.
    LoadPreset,
    QueueControl(QueueControl),
    /// Reload the history log and its backup folders off the UI thread.
    LoadHistory,
    LoadStartup,
    SetStartup {
        id: String,
        enabled: bool,
    },
    SetStartupBatch {
        ids: Vec<String>,
        enabled: bool,
    },
    DeleteStartupBatch {
        ids: Vec<String>,
    },
    Cleanup {
        candidate_ids: Vec<String>,
        backup_registry: bool,
        /// The user explicitly unlocked bad-rated leftovers for this run.
        allow_risky: bool,
        /// Formerly the opt-in reboot fallback. Kept so callers compile; it is
        /// ignored, because a boot-time delete cannot be made safe.
        schedule_reboot_delete: bool,
    },
    OpenInstallDir {
        app_id: String,
    },
    OpenRegedit {
        app_id: String,
    },
    /// Open Regedit at a key the GUI already holds (a service leftover).
    OpenRegeditKey {
        key: RegistryKey,
    },
    /// Open `services.msc` in the Microsoft Management Console.
    OpenServices,
    /// Disable one scheduled-task leftover through the startup store.
    DisableScheduledTask {
        candidate_id: String,
        task_file: PathBuf,
    },
    /// Import every `.reg` file in one run's backup folder.
    RestoreRegistryBackup {
        directory: PathBuf,
    },
    /// Write the selected apps to `path` in `format`.
    ExportSelection {
        path: PathBuf,
        format: ExportFormat,
        app_ids: Vec<String>,
    },
    /// Check one app's uninstaller signature without rescanning the list.
    VerifySignature {
        app_id: String,
    },
    /// Hash one app's uninstaller executable and hand the hex digest back.
    CopyUninstallerDigest {
        app_id: String,
    },
    RemoveDeadRegistryEntries {
        app_ids: Vec<String>,
    },
    ScanProgramFilesCleanup,
    DeleteProgramFilesFolders {
        paths: Vec<PathBuf>,
    },
    StartDiskCleanup,
    CreateRestorePoint {
        description: String,
    },
    OpenFolder {
        path: PathBuf,
    },
    /// Open the folder that holds the executable named by a startup command.
    OpenStartupLocation {
        command: String,
    },
    /// Run the app's web search off the UI thread using the chosen engine.
    SearchWeb {
        query: String,
        engine: SearchEngine,
    },
    RestartElevated {
        state: RestartState,
    },
    /// Download and verify the release asset for this copy.
    DownloadAndPrepareUpdate(Box<UpdateInfo>),
    /// Stop an in-flight download and delete its partial file.
    CancelUpdateDownload,
    /// Hand the verified update to the installer or the portable file swap.
    ApplyPreparedUpdate,
    Shutdown,
}

pub enum GuiEvent {
    Ready {
        state_path: std::path::PathBuf,
        warnings: Vec<String>,
        elevated: bool,
    },
    ScanStarted,
    AppsLoaded(DiscoveryReport),
    /// Uninstaller executables that resolved for the last scan, so row actions can
    /// be enabled without touching the filesystem from `App::ui`.
    UninstallerPaths(BTreeMap<String, PathBuf>),
    /// Dead app ids mapped to whether their install folder exists (computed here).
    DeadRegistryReady(BTreeMap<String, bool>),
    /// History log plus the worker-enumerated `.reg` backups per entry index.
    HistoryLoaded {
        history: UninstallHistory,
        backups: BTreeMap<usize, (PathBuf, Vec<PathBuf>)>,
    },
    DeadRegistryEntriesRemoved(Vec<DeadRegistryRemovalResult>),
    StartupLoading,
    StartupLoaded(StartupListing),
    StartupFailed(String),
    /// One bulk startup mutation finished: the post-batch listing plus every
    /// per-item outcome, so the GUI reports successes and failures together.
    StartupBatchFinished {
        listing: StartupListing,
        action: BulkAction,
        succeeded: usize,
        failures: Vec<StartupMutationFailure>,
    },
    Queue(QueueEvent),
    UninstallFailed(String),
    /// A Force-mode app was skipped because its pre-uninstall hook failed.
    HookAppFailed {
        app_id: String,
        display_name: String,
        message: String,
    },
    /// Worker hook warning/status to append to the wizard log.
    HookMessage {
        message: String,
    },
    LeftoverScanning,
    LeftoversReady {
        candidates: Vec<JunkCandidate>,
        failures: Vec<JunkFailure>,
        /// Startup scope of each scheduled-task candidate. Resolved here, from
        /// the same definition files the scanner read, so the review step can
        /// gate "Disable task" before the click instead of failing after it.
        task_scopes: BTreeMap<String, StartupScope>,
    },
    CleanupStarted,
    CleanupFinished(CleanupReport),
    CleanupFailed(String),
    WindowTargetResolved {
        result: Result<ResolvedTarget, String>,
    },
    DroppedTargetsResolved {
        app_ids: Vec<String>,
        unresolved: Vec<String>,
    },
    PortableFolderPicked(Option<PathBuf>),
    /// One manual-review leftover action (disable task, open Regedit/Services).
    ManualActionFinished {
        candidate_id: String,
        result: Result<String, String>,
    },
    /// Result of importing a run's `.reg` backups from the History modal.
    RegistryBackupRestored(Result<String, String>),
    /// Result of writing the selected apps to a file.
    ExportFinished(Result<String, String>),
    /// Native save dialog result: `Ok(Some(path))` saved, `Ok(None)` cancelled.
    PresetSaveFinished(Result<Option<String>, String>),
    /// Native open dialog + parse/resolve result: `Ok(None)` cancelled.
    PresetLoadFinished(Result<Option<(RbulPreset, PresetResolution)>, String>),
    ProgramFilesReady(ProgramFilesReport),
    ProgramFilesFailed(String),
    ProgramFilesDeleted {
        deletions: Vec<FolderDeletion>,
        report: ProgramFilesReport,
    },
    RestorePointFinished(Result<(), String>),
    OperationFailed(String),
    /// One app's Authenticode result, applied in place by the GUI.
    SignatureVerified {
        app_id: String,
        status: rbu_core::CertificateStatus,
    },
    /// A signature check failed before it could produce a status; carries the
    /// app id so the GUI clears that row's verifying spinner.
    SignatureVerificationFailed {
        app_id: String,
        message: String,
    },
    /// A background enrichment generation started after a scan.
    EnrichmentStarted {
        generation: u64,
    },
    /// One background Authenticode result. Stale generations are ignored by the
    /// GUI; the manual `SignatureVerified` flow stays separate.
    EnrichmentSignature {
        app_id: String,
        generation: u64,
        status: rbu_core::CertificateStatus,
    },
    /// A background signature job could not run (diagnostic only; the GUI
    /// leaves the row unchecked without a toast).
    EnrichmentSignatureFailed {
        app_id: String,
        generation: u64,
        message: String,
    },
    /// One background directory-size estimate.
    EnrichmentSize {
        app_id: String,
        generation: u64,
        bytes: u64,
    },
    /// Every job of this generation finished (or none was needed).
    EnrichmentFinished {
        generation: u64,
    },
    /// Lower-case SHA-256 of one app's uninstaller executable.
    UninstallerDigest {
        app_id: String,
        digest: String,
    },
    ElevationStarted,
    UpdateDownloadProgress {
        downloaded_bytes: u64,
        total_bytes: u64,
    },
    UpdateReady {
        prepared: Box<PreparedUpdate>,
    },
    UpdateFailed(String),
    /// The update helper owns the binaries now; the window must exit.
    UpdateApplied,
}

/// One failed item of a bulk startup mutation. `name` falls back to `id`
/// when the entry was already gone before the batch ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupMutationFailure {
    pub id: String,
    pub name: String,
    pub message: String,
}

/// Outcome of resolving the window under the cursor. `app_id` is `None` when
/// the executable is valid but no installed app owns its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub app_id: Option<String>,
    pub exe_path: PathBuf,
    pub title: String,
}

pub struct FolderDeletion {
    pub path: PathBuf,
    pub outcome: Option<RemoveOutcome>,
    pub error: Option<String>,
}

struct ActiveQueue {
    events: QueueEvents,
    handle: thread::JoinHandle<QueueSummary>,
}

/// An update download running on its own thread so it can be cancelled.
struct UpdateJob {
    cancel: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

impl UpdateJob {
    fn is_running(&self) -> bool {
        !self.handle.is_finished()
    }
}

struct CleanupContext {
    candidates: Vec<JunkCandidate>,
    uninstalled: Vec<AppEntry>,
    remaining: Vec<AppEntry>,
    /// Force runs always require a registry backup, regardless of the per-run
    /// toggle or what a caller sends in `GuiCommand::Cleanup`.
    force_backup: bool,
    /// Force-mode post hooks run once after leftover cleanup.
    hooks: Option<rbu_core::HookConfig>,
    hook_timeout: Duration,
}

pub fn spawn(ctx: Context) -> (Sender<GuiCommand>, Receiver<GuiEvent>) {
    let (command_tx, command_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();
    thread::spawn(move || run_worker(ctx, command_rx, event_tx));
    (command_tx, event_rx)
}

fn run_worker(ctx: Context, commands: Receiver<GuiCommand>, events: Sender<GuiEvent>) {
    let mut runtime = GuiRuntime::new();
    let enrichment = EnrichmentHandle::spawn(
        events.clone(),
        ctx.clone(),
        runtime.signature_verifier.clone(),
        runtime.fs.clone(),
    );
    let mut enrichment_generation: u64 = 0;
    let state_path = state_path();
    let history_path = state_path.with_file_name(HISTORY_FILE);
    let mut warnings = runtime.warnings();
    let loaded_state = load_state(&state_path);
    let mut protected_ids = loaded_state.state.protected_ids.clone();
    let portable_folders = loaded_state.state.custom_portable_folders.clone();
    if let Some(warning) = loaded_state.warning {
        warnings.push(warning);
    }
    // Worker-side defense in depth for Force Uninstall: protected ids known at
    // startup are refused here even if a caller bypasses the GUI selection
    // filter. Live protection edits are already filtered by the GUI before
    // app ids reach the worker.
    // Apply persisted portable folders before the initial scan so custom roots
    // are present from the first AppsLoaded frame.
    runtime.set_portable_folders(&portable_folders);
    emit(
        &ctx,
        &events,
        GuiEvent::Ready {
            state_path,
            warnings,
            elevated: runtime.elevated,
        },
    );

    // Initial history snapshot here, so the History menu is ready with no
    // filesystem access on the UI thread.
    load_history_snapshot(&ctx, &events, &history_path);

    // Best-effort cleanup of updater staging left by an earlier run. This thread
    // is already off the UI path, and a locked entry is skipped silently.
    let removed = rbu_win32::cleanup_stale_update_temp() + rbu_win32::cleanup_stale_machine_swaps();
    if removed > 0 {
        tracing::debug!(removed, "removed stale updater temp entries");
    }

    let mut last_apps: Vec<AppEntry> = Vec::new();
    let mut cleanup_context: Option<CleanupContext> = None;
    let discovery_loaded = true;
    scan(
        &runtime,
        &ctx,
        &events,
        &mut last_apps,
        &mut cleanup_context,
        &enrichment,
        &mut enrichment_generation,
    );
    let _ = discovery_loaded;

    let mut active: Option<ActiveQueue> = None;
    let mut update_job: Option<UpdateJob> = None;
    // The verified payload stays here; the GUI only needs it to render progress.
    let prepared_slot: Arc<Mutex<Option<PreparedUpdate>>> = Arc::new(Mutex::new(None));
    loop {
        if let Some(active_queue) = active.as_mut() {
            let mut finished = false;
            loop {
                match active_queue.events.events.try_recv() {
                    Ok(event) => {
                        let is_finished = matches!(event, QueueEvent::Finished { .. });
                        emit(&ctx, &events, GuiEvent::Queue(event));
                        if is_finished {
                            finished = true;
                            break;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        finished = true;
                        break;
                    }
                }
            }

            while let Ok(command) = commands.try_recv() {
                match command {
                    GuiCommand::QueueControl(control) => {
                        let _ = active_queue.events.control.send(control);
                    }
                    GuiCommand::Shutdown => return,
                    GuiCommand::LoadHistory => {
                        load_history_snapshot(&ctx, &events, &history_path);
                    }
                    other => emit(
                        &ctx,
                        &events,
                        busy_rejection(other, "Another operation is running"),
                    ),
                }
            }

            if !finished {
                thread::sleep(Duration::from_millis(20));
                continue;
            }

            let active_queue = active.take().expect("active queue present");
            match active_queue.handle.join() {
                Ok(summary) => {
                    // Every installed app, not just the queued selection: apps
                    // that were never queued are still installed, so their shared
                    // publisher folders, AppData dirs and registry keys must stay
                    // protected by the safety engine's remaining index.
                    let (uninstalled, remaining) = leftover_scan_inputs(&summary, &last_apps);
                    if uninstalled.is_empty() {
                        cleanup_context = None;
                    } else {
                        emit(&ctx, &events, GuiEvent::LeftoverScanning);
                        let report = runtime.junk_scanner().scan(&uninstalled, &remaining);
                        let task_scopes = scheduled_task_scopes(&runtime, &report.candidates);
                        cleanup_context = Some(CleanupContext {
                            candidates: report.candidates.clone(),
                            uninstalled,
                            remaining,
                            force_backup: false,
                            hooks: None,
                            hook_timeout: Duration::ZERO,
                        });
                        emit(
                            &ctx,
                            &events,
                            GuiEvent::LeftoversReady {
                                candidates: report.candidates,
                                failures: report.failures,
                                task_scopes,
                            },
                        );
                    }
                }
                Err(_) => emit(
                    &ctx,
                    &events,
                    GuiEvent::UninstallFailed("Uninstall worker panicked".into()),
                ),
            }
            continue;
        }

        let command = match commands.recv() {
            Ok(command) => command,
            Err(_) => return,
        };
        match command {
            GuiCommand::ScanProgramFilesCleanup => {
                if !discovery_loaded {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::ProgramFilesFailed(
                            "Wait for the application scan to finish before cleaning Program Files"
                                .into(),
                        ),
                    );
                    continue;
                }
                let report =
                    ProgramFilesScanner::new(runtime.fs.clone(), &runtime.paths).scan(&last_apps);
                emit(&ctx, &events, GuiEvent::ProgramFilesReady(report));
            }
            GuiCommand::DeleteProgramFilesFolders { paths } => {
                if !discovery_loaded {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::ProgramFilesFailed(
                            "Wait for the application scan to finish before deleting folders"
                                .into(),
                        ),
                    );
                    continue;
                }
                let deletions = delete_program_files(&runtime, &last_apps, &paths);
                let report =
                    ProgramFilesScanner::new(runtime.fs.clone(), &runtime.paths).scan(&last_apps);
                emit(
                    &ctx,
                    &events,
                    GuiEvent::ProgramFilesDeleted { deletions, report },
                );
            }
            GuiCommand::StartDiskCleanup => {
                if let Err(error) = rbu_win32::launch_disk_cleanup() {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!("Could not start Disk Cleanup: {error}")),
                    );
                }
            }
            GuiCommand::CreateRestorePoint { description } => {
                let result = runtime
                    .restore_points
                    .create(&description)
                    .map_err(|error| crate::state::tools::restore_point_error(error.code));
                emit(&ctx, &events, GuiEvent::RestorePointFinished(result));
            }
            GuiCommand::OpenFolder { path } => {
                if let Err(error) = open_in_explorer(&path) {
                    emit(&ctx, &events, GuiEvent::OperationFailed(error));
                }
            }
            GuiCommand::OpenStartupLocation { command } => {
                // The same tokenizer the runner uses, so quoted paths, env vars
                // and unquoted paths with spaces all resolve predictably.
                let parsed = rbu_core::parse_command(&command, &RealFileSystem);
                let parent = parsed
                    .program
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty());
                let Some(parent) = parent else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!(
                            "Could not resolve a file location from {command}"
                        )),
                    );
                    continue;
                };
                if let Err(error) = open_in_explorer(parent) {
                    emit(&ctx, &events, GuiEvent::OperationFailed(error));
                }
            }
            GuiCommand::SearchWeb { query, engine } => match web_search_request(engine, &query) {
                Ok(request) => {
                    if let Err(error) = request.execute() {
                        emit(
                            &ctx,
                            &events,
                            GuiEvent::OperationFailed(format!(
                                "Could not open web search: {error}"
                            )),
                        );
                    }
                }
                Err(message) => emit(&ctx, &events, GuiEvent::OperationFailed(message.to_owned())),
            },
            GuiCommand::Rescan => {
                scan(
                    &runtime,
                    &ctx,
                    &events,
                    &mut last_apps,
                    &mut cleanup_context,
                    &enrichment,
                    &mut enrichment_generation,
                );
            }
            GuiCommand::StartUninstall { app_ids, options } => {
                let apps: Vec<AppEntry> = app_ids
                    .iter()
                    .filter_map(|id| last_apps.iter().find(|app| &app.id == id).cloned())
                    .collect();
                if apps.is_empty() {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::UninstallFailed("No selected apps are available".into()),
                    );
                    continue;
                }
                if options.mode == UninstallMode::Force {
                    // Force Uninstall never creates an UninstallQueue and never
                    // launches a native uninstaller: go straight to the
                    // leftover scanner with every other installed app kept in
                    // the safety remaining index.
                    let (mut eligible, skipped) = force_preflight(&apps, &protected_ids);
                    if eligible.is_empty() {
                        let details = skipped
                            .iter()
                            .take(5)
                            .map(|(name, reason)| {
                                format!(
                                    "{name} ({})",
                                    crate::state::view_model::force_ineligibility_label(*reason)
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        emit(
                            &ctx,
                            &events,
                            GuiEvent::UninstallFailed(format!(
                                "No selected apps are eligible for Force Uninstall: {details}"
                            )),
                        );
                        continue;
                    }
                    if !skipped.is_empty() {
                        tracing::warn!(
                            skipped = skipped.len(),
                            "Force Uninstall skipped ineligible apps on the worker"
                        );
                    }
                    let run_options = options.uninstall_options();
                    let dry_run = run_options.dry_run;
                    let hooks = hook_config_from(&options);
                    let hook_timeout = run_options.timeout;
                    if !dry_run {
                        if let Some(raw) = hooks.command_for(rbu_core::HookPhase::Pre) {
                            let mut approved = Vec::new();
                            for app in eligible {
                                match run_worker_hook(
                                    &runtime,
                                    raw,
                                    &app,
                                    rbu_core::HookPhase::Pre,
                                    hook_timeout,
                                ) {
                                    Ok(()) => approved.push(app),
                                    Err(message) => {
                                        let message =
                                            format!("pre-uninstall hook failed: {message}");
                                        tracing::warn!(
                                            app_id = %app.id,
                                            message = %message,
                                            "Force Uninstall skipped app after pre-hook failure"
                                        );
                                        emit(
                                            &ctx,
                                            &events,
                                            GuiEvent::HookAppFailed {
                                                app_id: app.id.clone(),
                                                display_name: app.display_name.clone(),
                                                message,
                                            },
                                        );
                                    }
                                }
                            }
                            eligible = approved;
                        }
                    }
                    let remaining = force_remaining_apps(&last_apps, &eligible);
                    tracing::info!(
                        apps = eligible.len(),
                        remaining = remaining.len(),
                        "starting Force Uninstall leftover scan (native uninstallers skipped)"
                    );
                    emit(&ctx, &events, GuiEvent::LeftoverScanning);
                    let report = runtime.junk_scanner().scan(&eligible, &remaining);
                    let task_scopes = scheduled_task_scopes(&runtime, &report.candidates);
                    let post_hooks = (!dry_run && !hooks.is_empty()).then_some(hooks);
                    cleanup_context = Some(CleanupContext {
                        candidates: report.candidates.clone(),
                        uninstalled: eligible,
                        remaining,
                        force_backup: true,
                        hooks: post_hooks,
                        hook_timeout,
                    });
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::LeftoversReady {
                            candidates: report.candidates,
                            failures: report.failures,
                            task_scopes,
                        },
                    );
                    continue;
                }
                let mut run_options = options.uninstall_options();
                run_options.hooks = hook_config_from(&options);
                let (queue, queue_events) =
                    UninstallQueue::new(apps.clone(), run_options, runtime.runner_deps());
                let handle = thread::spawn(move || queue.run());
                active = Some(ActiveQueue {
                    events: queue_events,
                    handle,
                });
            }
            GuiCommand::ResolveWindowTarget => {
                let result = match rbu_win32::window_target_under_cursor() {
                    Ok(target) => Ok(ResolvedTarget {
                        app_id: match_window_app(&last_apps, &target.exe_path),
                        exe_path: target.exe_path,
                        title: target.title,
                    }),
                    Err(error) => Err(window_target_error_message(&error)),
                };
                emit(&ctx, &events, GuiEvent::WindowTargetResolved { result });
            }
            GuiCommand::ResolveDroppedPaths { paths } => {
                let resolve = |shortcut: &Path| {
                    runtime
                        .shortcuts
                        .resolve(shortcut)
                        .map_err(|error| error.to_string())
                };
                let (app_ids, unresolved) = resolve_dropped_paths_with(&last_apps, &paths, resolve);
                emit(
                    &ctx,
                    &events,
                    GuiEvent::DroppedTargetsResolved {
                        app_ids,
                        unresolved,
                    },
                );
            }
            GuiCommand::UpdatePortableFolders { folders } => {
                runtime.set_portable_folders(&folders);
                scan(
                    &runtime,
                    &ctx,
                    &events,
                    &mut last_apps,
                    &mut cleanup_context,
                    &enrichment,
                    &mut enrichment_generation,
                );
            }
            GuiCommand::PickPortableFolder => match rbu_win32::file_dialog::pick_folder() {
                Ok(path) => emit(&ctx, &events, GuiEvent::PortableFolderPicked(path)),
                Err(error) => emit(
                    &ctx,
                    &events,
                    GuiEvent::OperationFailed(format!("Could not open the folder picker: {error}")),
                ),
            },
            GuiCommand::SetProtectedIds { ids } => {
                protected_ids = ids.into_iter().collect();
            }
            GuiCommand::SavePreset { preset } => {
                let result = match rbu_win32::file_dialog::save_rbul_preset_file() {
                    Ok(Some(path)) => serde_json::to_string_pretty(&preset)
                        .map_err(|error| format!("Could not serialize preset: {error}"))
                        .and_then(|json| {
                            std::fs::write(&path, json)
                                .map_err(|error| format!("Could not write preset: {error}"))
                        })
                        .map(|()| Some(path.display().to_string())),
                    Ok(None) => Ok(None),
                    Err(error) => Err(format!("Could not open the preset save dialog: {error}")),
                };
                emit(&ctx, &events, GuiEvent::PresetSaveFinished(result));
            }
            GuiCommand::LoadPreset => {
                let result = match rbu_win32::file_dialog::pick_rbul_preset_file() {
                    Ok(Some(path)) => std::fs::read_to_string(&path)
                        .map_err(|error| format!("Could not read preset: {error}"))
                        .and_then(|text| rbu_core::parse_preset_json(&text))
                        .map(|preset| {
                            let resolution = rbu_core::resolve_preset(&preset, &last_apps);
                            Some((preset, resolution))
                        }),
                    Ok(None) => Ok(None),
                    Err(error) => Err(format!("Could not open the preset open dialog: {error}")),
                };
                emit(&ctx, &events, GuiEvent::PresetLoadFinished(result));
            }
            GuiCommand::QueueControl(_) => emit(
                &ctx,
                &events,
                GuiEvent::OperationFailed("No uninstall queue is running".into()),
            ),
            GuiCommand::LoadHistory => {
                load_history_snapshot(&ctx, &events, &history_path);
            }
            GuiCommand::LoadStartup => {
                emit(&ctx, &events, GuiEvent::StartupLoading);
                emit(
                    &ctx,
                    &events,
                    GuiEvent::StartupLoaded(runtime.startup.list()),
                );
            }
            GuiCommand::SetStartup { id, enabled } => {
                let result = runtime
                    .startup
                    .find(&id)
                    .ok_or_else(|| StartupError::new(0, "startup entry no longer exists"))
                    .and_then(|entry| runtime.startup.set_enabled(&entry, enabled, false));
                finish_startup_mutation(&runtime, &ctx, &events, result);
            }
            GuiCommand::SetStartupBatch { ids, enabled } => {
                let action = if enabled {
                    BulkAction::Enable
                } else {
                    BulkAction::Disable
                };
                finish_startup_batch(&runtime.startup, &ctx, &events, &ids, action);
            }
            GuiCommand::DeleteStartupBatch { ids } => {
                finish_startup_batch(&runtime.startup, &ctx, &events, &ids, BulkAction::Delete);
            }
            GuiCommand::Cleanup {
                candidate_ids,
                backup_registry,
                allow_risky,
                // Accepted for older callers, never acted on: the platform
                // layer refuses every reboot delete, so asking the engine for
                // one would only turn a kept leftover into a failure.
                schedule_reboot_delete: _,
            } => {
                let Some(context) = cleanup_context.as_ref() else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::CleanupFailed("No leftover scan is available".into()),
                    );
                    continue;
                };
                let post_hooks = context.hooks.clone();
                let post_hook_apps = context.uninstalled.clone();
                let post_hook_timeout = context.hook_timeout;
                let backup_registry = effective_backup(backup_registry, context.force_backup);
                let selected: Vec<JunkCandidate> = context
                    .candidates
                    .iter()
                    .filter(|candidate| candidate_ids.contains(&candidate.id))
                    .filter(|candidate| is_selectable_with_risky(candidate, allow_risky))
                    .filter(|candidate| backup_registry || !candidate.kind.is_registry())
                    .cloned()
                    .collect();
                if selected.is_empty() {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::CleanupFailed("No leftovers selected".into()),
                    );
                    continue;
                }
                let min_confidence = selected
                    .iter()
                    .map(|candidate| candidate.confidence)
                    .min()
                    .unwrap_or(ConfidenceLevel::Good);
                let options = CleanupOptions {
                    min_confidence,
                    allow_questionable: min_confidence <= ConfidenceLevel::Questionable,
                    allow_risky: allow_risky
                        && selected
                            .iter()
                            .any(|candidate| candidate.confidence == ConfidenceLevel::Bad),
                    delete_mode: DeleteMode::RecycleBin,
                    permanent_fallback: false,
                    schedule_reboot_delete: false,
                    backup_root: backup_registry.then(|| runtime.backup_root()).flatten(),
                    dry_run: false,
                };
                emit(&ctx, &events, GuiEvent::CleanupStarted);
                let report = runtime.cleanup_engine(options).run(
                    &selected,
                    &context.uninstalled,
                    &context.remaining,
                );
                emit(&ctx, &events, GuiEvent::CleanupFinished(report));
                if let Some(config) = post_hooks {
                    if let Some(raw) = config.command_for(rbu_core::HookPhase::Post) {
                        for app in &post_hook_apps {
                            if let Err(message) = run_worker_hook(
                                &runtime,
                                raw,
                                app,
                                rbu_core::HookPhase::Post,
                                post_hook_timeout,
                            ) {
                                let warning = format!(
                                    "Post-uninstall hook warning for {}: {message}",
                                    app.display_name
                                );
                                tracing::warn!(
                                    app_id = %app.id,
                                    message = %warning,
                                    "post-uninstall hook warning; cleanup result unchanged"
                                );
                                emit(&ctx, &events, GuiEvent::HookMessage { message: warning });
                            }
                        }
                    }
                    if let Some(context) = cleanup_context.as_mut() {
                        context.hooks = None;
                    }
                }
            }
            GuiCommand::OpenInstallDir { app_id } => {
                let Some(app) = last_apps.iter().find(|app| app.id == app_id) else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("App is no longer available".into()),
                    );
                    continue;
                };
                let Some(path) = app.install_location.as_ref() else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("App has no install directory".into()),
                    );
                    continue;
                };
                if let Err(error) = open_in_explorer(path) {
                    emit(&ctx, &events, GuiEvent::OperationFailed(error));
                }
            }
            GuiCommand::OpenRegedit { app_id } => {
                let Some(app) = last_apps.iter().find(|app| app.id == app_id) else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("App is no longer available".into()),
                    );
                    continue;
                };
                let Some(key) = app.registry_key.as_ref() else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("App has no registry key".into()),
                    );
                    continue;
                };
                if let Err(error) = rbu_win32::open_regedit_at(key) {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!(
                            "Could not open Regedit at {}: {error}",
                            key.path
                        )),
                    );
                }
            }
            // A service leftover has no app row of its own: the review step
            // hands over the key it scanned, not an app id.
            GuiCommand::OpenRegeditKey { key } => {
                if let Err(error) = rbu_win32::open_regedit_at(&key) {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!(
                            "Could not open Regedit at {}: {error}",
                            key.path
                        )),
                    );
                }
            }
            GuiCommand::OpenServices => {
                if let Err(message) = open_services() {
                    emit(&ctx, &events, GuiEvent::OperationFailed(message));
                }
            }
            GuiCommand::DisableScheduledTask {
                candidate_id,
                task_file,
            } => {
                let result = disable_scheduled_task(&runtime, &task_file);
                emit(
                    &ctx,
                    &events,
                    GuiEvent::ManualActionFinished {
                        candidate_id,
                        result,
                    },
                );
            }
            GuiCommand::RestoreRegistryBackup { directory } => {
                let result = restore_registry_backups(&directory);
                emit(&ctx, &events, GuiEvent::RegistryBackupRestored(result));
            }
            GuiCommand::ExportSelection {
                path,
                format,
                app_ids,
            } => {
                let result = export_selection(&path, format, &app_ids, &last_apps);
                emit(&ctx, &events, GuiEvent::ExportFinished(result));
            }
            GuiCommand::VerifySignature { app_id } => {
                let Some(app) = last_apps.iter().find(|app| app.id == app_id) else {
                    emit(
                        &ctx,
                        &events,
                        signature_failure(app_id, "App is no longer available".into()),
                    );
                    continue;
                };
                // The tokenizer owns the path rules; the same resolution the runner
                // uses so the verified file is the one that would actually run.
                let Some(path) = rbu_core::uninstaller_executable(app, runtime.fs.as_ref()) else {
                    emit(
                        &ctx,
                        &events,
                        signature_failure(
                            app_id,
                            format!(
                                "No local uninstaller executable was found for {}",
                                app.display_name
                            ),
                        ),
                    );
                    continue;
                };
                let status = runtime.signature_verifier.verify(&path);
                emit(
                    &ctx,
                    &events,
                    GuiEvent::SignatureVerified { app_id, status },
                );
            }
            GuiCommand::CopyUninstallerDigest { app_id } => {
                let Some(app) = last_apps.iter().find(|app| app.id == app_id) else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("App is no longer available".into()),
                    );
                    continue;
                };
                let Some(path) = rbu_core::uninstaller_executable(app, runtime.fs.as_ref()) else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!(
                            "No local uninstaller executable was found for {}",
                            app.display_name
                        )),
                    );
                    continue;
                };
                match rbu_core::update::sha256_file(&path) {
                    Ok(digest) => emit(
                        &ctx,
                        &events,
                        GuiEvent::UninstallerDigest { app_id, digest },
                    ),
                    Err(error) => emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!(
                            "Could not read {}: {error}",
                            path.display()
                        )),
                    ),
                }
            }
            GuiCommand::RemoveDeadRegistryEntries { app_ids } => {
                let apps: Vec<AppEntry> = app_ids
                    .iter()
                    .filter_map(|id| last_apps.iter().find(|app| &app.id == id).cloned())
                    .collect();
                let Some(backup_root) = runtime.dead_registry_backup_root() else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(
                            "Could not resolve a backup folder for the registry export".into(),
                        ),
                    );
                    continue;
                };
                if apps.is_empty() {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("No selected apps are available".into()),
                    );
                    continue;
                }
                let results = remove_dead_registry_entries(
                    &apps,
                    runtime.fs.as_ref(),
                    runtime.registry.as_ref(),
                    runtime.registry_writer.as_ref(),
                    runtime.writer.as_ref(),
                    &backup_root,
                );
                let removed = results.iter().any(|result| result.error.is_none());
                emit(&ctx, &events, GuiEvent::DeadRegistryEntriesRemoved(results));
                if removed {
                    scan(
                        &runtime,
                        &ctx,
                        &events,
                        &mut last_apps,
                        &mut cleanup_context,
                        &enrichment,
                        &mut enrichment_generation,
                    );
                }
            }
            GuiCommand::RestartElevated { state } => {
                let result = std::env::current_exe()
                    .map_err(|error| ElevationError::Failed(error.to_string()))
                    .and_then(|path| {
                        restart::spawn_restart(&path, &state, runtime.elevation.as_ref())
                    });
                match result {
                    Ok(()) => emit(&ctx, &events, GuiEvent::ElevationStarted),
                    Err(ElevationError::Cancelled) => emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed("Elevation was cancelled.".into()),
                    ),
                    Err(error) => emit(
                        &ctx,
                        &events,
                        GuiEvent::OperationFailed(format!("Could not restart elevated: {error}")),
                    ),
                }
            }
            GuiCommand::DownloadAndPrepareUpdate(info) => {
                if update_job.as_ref().is_some_and(UpdateJob::is_running) {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::UpdateFailed("An update download is already running.".into()),
                    );
                    continue;
                }
                if let Some(job) = update_job.take() {
                    let _ = job.handle.join();
                }
                if let Ok(mut slot) = prepared_slot.lock() {
                    *slot = None;
                }
                let target = match update::detect_target() {
                    Ok(target) => target,
                    Err(message) => {
                        emit(&ctx, &events, GuiEvent::UpdateFailed(message));
                        continue;
                    }
                };
                let cancel = Arc::new(AtomicBool::new(false));
                let thread_cancel = Arc::clone(&cancel);
                let thread_ctx = ctx.clone();
                let thread_events = events.clone();
                let thread_slot = Arc::clone(&prepared_slot);
                let handle = thread::spawn(move || {
                    let result = update::prepare(
                        &info,
                        &target,
                        &thread_cancel,
                        |downloaded_bytes, total_bytes| {
                            emit(
                                &thread_ctx,
                                &thread_events,
                                GuiEvent::UpdateDownloadProgress {
                                    downloaded_bytes,
                                    total_bytes,
                                },
                            );
                        },
                    );
                    match result {
                        Ok(prepared) => {
                            if let Ok(mut slot) = thread_slot.lock() {
                                *slot = Some(prepared.clone());
                            }
                            emit(
                                &thread_ctx,
                                &thread_events,
                                GuiEvent::UpdateReady {
                                    prepared: Box::new(prepared),
                                },
                            );
                        }
                        // The GUI already shows the cancelled state.
                        Err(PrepareError::Cancelled) => {}
                        Err(PrepareError::Failed(message)) => {
                            emit(&thread_ctx, &thread_events, GuiEvent::UpdateFailed(message));
                        }
                    }
                });
                update_job = Some(UpdateJob { cancel, handle });
            }
            GuiCommand::CancelUpdateDownload => {
                if let Some(job) = &update_job {
                    job.cancel.store(true, Ordering::Relaxed);
                }
            }
            GuiCommand::ApplyPreparedUpdate => {
                let prepared = prepared_slot.lock().ok().and_then(|mut slot| slot.take());
                let Some(prepared) = prepared else {
                    emit(
                        &ctx,
                        &events,
                        GuiEvent::UpdateFailed("No verified update is ready.".into()),
                    );
                    continue;
                };
                match update::apply_update(&prepared, runtime.elevated) {
                    Ok(()) => emit(&ctx, &events, GuiEvent::UpdateApplied),
                    Err(message) => {
                        if let Ok(mut slot) = prepared_slot.lock() {
                            *slot = Some(prepared);
                        }
                        emit(&ctx, &events, GuiEvent::UpdateFailed(message));
                    }
                }
            }
            GuiCommand::Shutdown => return,
        }
    }
}

fn delete_program_files(
    runtime: &GuiRuntime,
    remaining: &[AppEntry],
    paths: &[PathBuf],
) -> Vec<FolderDeletion> {
    // The scanner owns the direct-child, reparse-point and unclaimed checks, so
    // the GUI and the CLI cannot drift apart about what may be deleted.
    ProgramFilesScanner::new(runtime.fs.clone(), &runtime.paths)
        .delete(
            paths,
            remaining,
            runtime.remover.as_ref(),
            DeleteMode::RecycleBin,
        )
        .into_iter()
        .map(|deletion| FolderDeletion {
            path: deletion.path,
            outcome: deletion.outcome,
            error: deletion.error,
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn scan(
    runtime: &GuiRuntime,
    ctx: &Context,
    events: &Sender<GuiEvent>,
    last_apps: &mut Vec<AppEntry>,
    cleanup_context: &mut Option<CleanupContext>,
    enrichment: &EnrichmentHandle,
    enrichment_generation: &mut u64,
) {
    emit(ctx, events, GuiEvent::ScanStarted);
    let report = runtime.discovery.discover();
    let dead: BTreeMap<String, bool> = report
        .apps
        .iter()
        .filter(|app| is_dead_registry_entry(app, runtime.fs.as_ref()))
        .map(|app| {
            let install_exists = app
                .install_location
                .as_ref()
                .is_some_and(|path| runtime.fs.is_dir(path));
            (app.id.clone(), install_exists)
        })
        .collect();
    // Resolve uninstaller executables on this thread: the row actions need the
    // answer but `App::ui` must never stat the filesystem.
    let paths: BTreeMap<String, PathBuf> = report
        .apps
        .iter()
        .filter_map(|app| {
            rbu_core::uninstaller_executable(app, runtime.fs.as_ref())
                .map(|path| (app.id.clone(), path))
        })
        .collect();
    *last_apps = report.apps.clone();
    *cleanup_context = None;
    emit(ctx, events, GuiEvent::AppsLoaded(report));
    emit(ctx, events, GuiEvent::UninstallerPaths(paths));
    emit(ctx, events, GuiEvent::DeadRegistryReady(dead));
    begin_enrichment(ctx, events, enrichment, enrichment_generation, last_apps);
}

/// Start one background enrichment generation for the scanned apps. Runs on the
/// engine worker but only snapshots/sends jobs, so the command loop resumes
/// immediately while the bounded OS-thread pool does the blocking work.
fn begin_enrichment(
    ctx: &Context,
    events: &Sender<GuiEvent>,
    enrichment: &EnrichmentHandle,
    generation: &mut u64,
    apps: &[AppEntry],
) {
    enrichment.cancel();
    *generation = generation.wrapping_add(1).max(1);
    let current = *generation;
    emit(
        ctx,
        events,
        GuiEvent::EnrichmentStarted {
            generation: current,
        },
    );
    enrichment.schedule_scan(current, apps);
}

/// Backup folders enumeration for the History modal, done on this thread so
/// painting never walks the filesystem. Only entries that still have `.reg`
/// files are cached, keyed by entry index in the loaded log.
fn history_backup_cache(
    entries: &[UninstallHistoryEntry],
) -> BTreeMap<usize, (PathBuf, Vec<PathBuf>)> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            let directory = entry.backup_dir.as_deref()?;
            let files = backup_reg_files(directory);
            (!files.is_empty()).then(|| (index, (directory.to_path_buf(), files)))
        })
        .collect()
}

fn load_history_snapshot(ctx: &Context, events: &Sender<GuiEvent>, history_path: &Path) {
    let history =
        UninstallHistory::from_loaded(history_path.to_path_buf(), load_history(history_path));
    let backups = history_backup_cache(history.entries());
    emit(ctx, events, GuiEvent::HistoryLoaded { history, backups });
}

/// Runs one bulk startup mutation against a single listing snapshot and a
/// single post-batch listing. Ids are deduplicated case-insensitively
/// (first-seen order wins) and resolved against the initial snapshot, so a
/// batch of any size costs exactly two `list()` calls instead of one
/// `find()` (which re-lists) per id. Failures are collected per item and
/// never stop the remaining items.
fn run_startup_batch(
    manager: &StartupManager,
    ids: &[String],
    action: BulkAction,
) -> (StartupListing, usize, Vec<StartupMutationFailure>) {
    let mut unique: Vec<String> = Vec::new();
    for id in ids {
        if !unique.iter().any(|seen| seen.eq_ignore_ascii_case(id)) {
            unique.push(id.clone());
        }
    }
    let initial = manager.list();
    let mut succeeded = 0;
    let mut failures = Vec::new();
    for id in &unique {
        let Some(entry) = initial
            .entries
            .iter()
            .find(|entry| entry.id.eq_ignore_ascii_case(id))
        else {
            failures.push(StartupMutationFailure {
                id: id.clone(),
                name: id.clone(),
                message: StartupError::new(0, "startup entry no longer exists").to_string(),
            });
            continue;
        };
        let result = match action {
            BulkAction::Enable => manager.set_enabled(entry, true, false),
            BulkAction::Disable => manager.set_enabled(entry, false, false),
            BulkAction::Delete => manager.delete(entry, false),
        };
        match result {
            Ok(()) => succeeded += 1,
            Err(mut error) => {
                if error.is_access_denied() {
                    error
                        .message
                        .push_str(" — run elevated for machine-wide entries");
                }
                failures.push(StartupMutationFailure {
                    id: id.clone(),
                    name: entry.name.clone(),
                    message: error.to_string(),
                });
            }
        }
    }
    let listing = manager.list();
    (listing, succeeded, failures)
}

fn finish_startup_batch(
    manager: &StartupManager,
    ctx: &Context,
    events: &Sender<GuiEvent>,
    ids: &[String],
    action: BulkAction,
) {
    let (listing, succeeded, failures) = run_startup_batch(manager, ids, action);
    emit(
        ctx,
        events,
        GuiEvent::StartupBatchFinished {
            listing,
            action,
            succeeded,
            failures,
        },
    );
}

fn finish_startup_mutation(
    runtime: &GuiRuntime,
    ctx: &Context,
    events: &Sender<GuiEvent>,
    result: Result<(), StartupError>,
) {
    match result {
        Ok(()) => emit(ctx, events, GuiEvent::StartupLoaded(runtime.startup.list())),
        Err(mut error) => {
            if error.is_access_denied() {
                error
                    .message
                    .push_str(" — run elevated for machine-wide entries");
            }
            emit(ctx, events, GuiEvent::StartupFailed(error.to_string()));
        }
    }
}

/// The typed failure for a signature check that never produced a status, so
/// the GUI can clear the verifying spinner for exactly this app.
fn signature_failure(app_id: String, message: String) -> GuiEvent {
    GuiEvent::SignatureVerificationFailed { app_id, message }
}

/// The event for a command refused while an uninstall queue is active. Each
/// command that optimistically set GUI busy state gets its typed failure back,
/// so no spinner is stranded; everything else stays a generic failure.
fn busy_rejection(command: GuiCommand, message: &str) -> GuiEvent {
    match command {
        GuiCommand::VerifySignature { app_id } => signature_failure(app_id, message.to_owned()),
        GuiCommand::ResolveWindowTarget => GuiEvent::WindowTargetResolved {
            result: Err(message.to_owned()),
        },
        GuiCommand::ResolveDroppedPaths { paths } => GuiEvent::DroppedTargetsResolved {
            app_ids: Vec::new(),
            unresolved: paths
                .iter()
                .map(|path| format!("{} ({message})", path.display()))
                .collect(),
        },
        GuiCommand::RestoreRegistryBackup { .. } => {
            GuiEvent::RegistryBackupRestored(Err(message.to_owned()))
        }
        GuiCommand::DownloadAndPrepareUpdate(_)
        | GuiCommand::CancelUpdateDownload
        | GuiCommand::ApplyPreparedUpdate => GuiEvent::UpdateFailed(message.to_owned()),
        _ => GuiEvent::OperationFailed(message.to_owned()),
    }
}

fn emit(ctx: &Context, events: &Sender<GuiEvent>, event: GuiEvent) {
    if events.send(event).is_ok() {
        ctx.request_repaint();
    }
}

fn hook_config_from(options: &WizardOptions) -> rbu_core::HookConfig {
    let clean = |value: &str| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };
    rbu_core::HookConfig {
        pre_uninstall: clean(&options.pre_uninstall_command),
        post_uninstall: clean(&options.post_uninstall_command),
    }
}

fn run_worker_hook(
    runtime: &GuiRuntime,
    raw: &str,
    app: &AppEntry,
    phase: rbu_core::HookPhase,
    timeout: Duration,
) -> Result<(), String> {
    let spec = rbu_core::validate_hook(Some(raw), runtime.fs.as_ref())
        .map_err(|error| format!("invalid hook command: {error}"))?
        .ok_or_else(|| "hook command is empty".to_string())?;
    let outcome = rbu_core::run_hook(runtime.launcher.as_ref(), &spec, app, phase, timeout)
        .map_err(|error| format!("hook execution failed: {error}"))?;
    if outcome.succeeded() {
        Ok(())
    } else {
        Err(outcome
            .message
            .unwrap_or_else(|| "hook exited non-zero".into()))
    }
}

/// Worker-side Force eligibility filter. Pure and shared with unit tests.
fn force_preflight(
    apps: &[AppEntry],
    protected_ids: &BTreeSet<String>,
) -> (Vec<AppEntry>, Vec<(String, ForceIneligibility)>) {
    let mut eligible = Vec::new();
    let mut skipped = Vec::new();
    for app in apps {
        match rbu_core::force_eligibility(app, protected_ids.contains(&app.id)) {
            Ok(()) => eligible.push(app.clone()),
            Err(reason) => skipped.push((app.display_name.clone(), reason)),
        }
    }
    (eligible, skipped)
}

/// Every installed app that was not force-uninstalled stays in the junk
/// scanner's safety index, including ineligible apps from the same selection.
fn force_remaining_apps(all_apps: &[AppEntry], eligible: &[AppEntry]) -> Vec<AppEntry> {
    let eligible_ids: BTreeSet<&str> = eligible.iter().map(|app| app.id.as_str()).collect();
    all_apps
        .iter()
        .filter(|app| !eligible_ids.contains(app.id.as_str()))
        .cloned()
        .collect()
}

fn effective_backup(requested: bool, force_mode: bool) -> bool {
    requested || force_mode
}

/// Most specific installed app that owns `exe_path`, if any.
fn match_window_app(apps: &[AppEntry], exe_path: &Path) -> Option<String> {
    let owners = InstallOwnerIndex::build(apps.iter().map(|app| {
        (
            app.id.clone(),
            app.display_name.clone(),
            app.install_location.clone(),
        )
    }));
    owners.owner_of(exe_path).map(|(id, _)| id.to_owned())
}

fn window_target_error_message(error: &rbu_win32::WindowTargetError) -> String {
    use rbu_win32::WindowTargetError::*;
    match error {
        NoWindow => "No window is under the cursor".into(),
        OwnProcess => "That window belongs to RBU".into(),
        AccessDenied => "Cannot inspect that window (elevated or protected process)".into(),
        QueryPathFailed(code) => {
            format!("Could not read the target window's executable path (error {code})")
        }
        Win32(code) => format!("Could not inspect the target window (error {code})"),
    }
}

/// Resolve dropped paths purely (no execution): `.lnk` files go through the
/// injected resolver, then every resulting path is matched against install
/// locations with `paths_overlap` so folders, executables, and multi-app roots
/// all resolve. Unresolved entries keep the original path for the status line.
fn resolve_dropped_paths_with<F>(
    apps: &[AppEntry],
    paths: &[PathBuf],
    mut resolve_lnk: F,
) -> (Vec<String>, Vec<String>)
where
    F: FnMut(&Path) -> Result<PathBuf, String>,
{
    let app_keys: Vec<(String, String)> = apps
        .iter()
        .filter_map(|app| {
            app.install_location
                .as_deref()
                .map(|location| (app.id.clone(), normalize_path_key(location)))
        })
        .collect();
    let mut app_ids: Vec<String> = Vec::new();
    let mut unresolved: Vec<String> = Vec::new();
    for original in paths {
        let target = if original
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
        {
            match resolve_lnk(original) {
                Ok(path) => path,
                Err(error) => {
                    unresolved.push(format!("{} ({error})", original.display()));
                    continue;
                }
            }
        } else {
            original.clone()
        };
        let target_key = normalize_path_key(&target);
        if is_broad_drop_root(&target_key) {
            unresolved.push(format!(
                "{} (broad system or drive root refused)",
                original.display()
            ));
            continue;
        }
        let mut matched = false;
        for (id, key) in &app_keys {
            if paths_overlap(key, &target_key) {
                matched = true;
                if !app_ids.iter().any(|existing| existing == id) {
                    app_ids.push(id.clone());
                }
            }
        }
        if !matched {
            unresolved.push(original.display().to_string());
        }
    }
    (app_ids, unresolved)
}

/// A dropped drive root or shared Windows folder is a container, not an app:
/// matching its children would silently select unrelated applications.
fn is_broad_drop_root(normalized_key: &str) -> bool {
    // The one policy cleanup and Force go by: a drive or share root, and
    // anything at or above a system folder, wherever that folder lives. A
    // hard-coded `C:\` list would let a relocated Program Files through.
    let paths = rbu_core::SystemPaths::detect();
    rbu_core::PathProtection::new(&paths).is_protected_root(normalized_key)
}

/// Resolve `explorer.exe` from `%SystemRoot%` rather than `PATH`.
///
/// `PATH` can contain user-writable directories, so an `explorer.exe` dropped
/// there would run instead of the shell. The system directory is admin-only.
fn explorer_program() -> Result<PathBuf, String> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .ok_or_else(|| "SystemRoot is not set".to_owned())?;
    explorer_in(&root).ok_or_else(|| format!("{} is missing", root.join("explorer.exe").display()))
}

/// The resolved `explorer.exe` inside `system_root`, when it exists.
fn explorer_in(system_root: &Path) -> Option<PathBuf> {
    let program = system_root.join("explorer.exe");
    program.is_file().then_some(program)
}

/// Refuse to open a target that is no longer a directory.
fn validate_open_target(target: &Path) -> Result<(), String> {
    if target.is_dir() {
        Ok(())
    } else {
        Err(format!("{} is no longer available", target.display()))
    }
}

/// Open `target` in Explorer, returning the user-facing failure message so every
/// caller reports it the same way.
fn open_in_explorer(target: &Path) -> Result<(), String> {
    validate_open_target(target)?;
    let explorer = explorer_program()?;
    std::process::Command::new(explorer)
        .arg(target)
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open {}: {error}", target.display()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WebSearchRequest {
    DefaultBrowser(String),
    Url(String),
}

impl WebSearchRequest {
    fn execute(&self) -> Result<(), rbu_win32::Win32Error> {
        match self {
            Self::DefaultBrowser(query) => rbu_win32::browser::open_default_browser_search(query),
            Self::Url(url) => rbu_win32::browser::open_url_in_default_browser(url),
        }
    }
}

fn web_search_request(engine: SearchEngine, query: &str) -> Result<WebSearchRequest, &'static str> {
    let query = rbu_win32::browser::sanitize_search_query(query);
    if query.is_empty() {
        return Err("Search query is empty");
    }
    match engine {
        SearchEngine::BrowserDefault => Ok(WebSearchRequest::DefaultBrowser(query)),
        _ => crate::state::view_model::web_search_url(engine, &query)
            .map(WebSearchRequest::Url)
            .ok_or("No URL for the selected search engine"),
    }
}

/// `%SystemRoot%\System32\Tasks`, the folder the scanner reports tasks from.
fn scheduled_tasks_root(runtime: &GuiRuntime) -> Option<PathBuf> {
    runtime
        .paths
        .windows_dir
        .as_ref()
        .map(|root| root.join(r"System32\Tasks"))
}

/// Task XML is tiny metadata; cap the read so a corrupt path cannot balloon it.
const SCHEDULED_TASK_XML_LIMIT: usize = 256 * 1024;

/// Read a scheduled-task XML as text. Task Scheduler stores UTF-16 LE, which
/// `read_to_string` rejects as invalid UTF-8, so decode the raw bytes instead.
/// Empty bytes are unreadable, reported as `None` so callers can skip or
/// refuse rather than classify an empty definition.
fn read_scheduled_task_xml(fs: &dyn FileSystem, path: &Path) -> std::io::Result<Option<String>> {
    let bytes = fs.read_prefix(path, SCHEDULED_TASK_XML_LIMIT)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(rbu_core::util::decode_text(&bytes)))
}

/// Scope of every scheduled-task candidate, read from its definition file.
///
/// `rbu-win32` owns the principal rules; this only supplies the file contents.
/// A definition that cannot be read is left out, which the review step treats
/// as "unknown" and gates conservatively (elevation required).
fn scheduled_task_scopes(
    runtime: &GuiRuntime,
    candidates: &[JunkCandidate],
) -> BTreeMap<String, StartupScope> {
    let mut scopes = BTreeMap::new();
    for candidate in candidates {
        if candidate.kind != rbu_core::JunkKind::ScheduledTask {
            continue;
        }
        let Some(path) = candidate.path.as_ref() else {
            continue;
        };
        let Ok(Some(xml)) = read_scheduled_task_xml(runtime.fs.as_ref(), path) else {
            continue;
        };
        scopes.insert(candidate.id.clone(), rbu_win32::scheduled_task_scope(&xml));
    }
    scopes
}

/// Disable a scheduled task the leftover scan flagged for manual review.
///
/// The existing `rbu-win32` disable flow runs through the startup store; this
/// adds the two guards the review step needs: the task has to resolve to a
/// path inside the task tree, and a machine-wide task cannot be changed from an
/// unelevated process, so the attempt is refused before COM touches anything.
fn disable_scheduled_task(runtime: &GuiRuntime, task_file: &Path) -> Result<String, String> {
    let Some(tasks_root) = scheduled_tasks_root(runtime) else {
        return Err("Could not resolve the scheduled task folder.".to_owned());
    };
    let Some(location) = rbu_win32::scheduled_task_location(&tasks_root, task_file) else {
        return Err(format!(
            "{} is not a scheduled task definition.",
            task_file.display()
        ));
    };
    let xml = read_scheduled_task_xml(runtime.fs.as_ref(), task_file)
        .map_err(|error| format!("Could not read the task definition: {error}"))?
        .ok_or_else(|| "Could not read the task definition: file is empty".to_owned())?;
    let scope = rbu_win32::scheduled_task_scope(&xml);
    if scope == StartupScope::Machine && !runtime.elevated {
        return Err(
            "This task is machine-wide; restart RBU as administrator to disable it.".to_owned(),
        );
    }
    let name = location.rsplit('\\').next().unwrap_or(&location).to_owned();
    let entry = StartupEntry::new(
        name,
        "",
        StartupSource::ScheduledTask,
        scope,
        true,
        location.clone(),
    );
    runtime
        .startup
        .set_enabled(&entry, false, false)
        .map(|()| format!("Task disabled: {location}"))
        .map_err(|error| format!("Could not disable {location}: {}", error.message))
}

/// Import the `.reg` files one run wrote before deleting registry leftovers.
fn restore_registry_backups(directory: &Path) -> Result<String, String> {
    if !directory.is_dir() {
        return Err(format!(
            "The backup folder {} no longer exists.",
            directory.display()
        ));
    }
    let files = crate::state::history::backup_reg_files(directory);
    if files.is_empty() {
        return Err(format!(
            "No .reg backups were found in {}.",
            directory.display()
        ));
    }
    let report = rbu_win32::import_registry_backups(&files);
    match report.failures.first() {
        None => Ok(format!(
            "Restored {} registry backup(s) from {}.",
            report.imported,
            directory.display()
        )),
        Some(failure) => Err(format!(
            "Restored {} of {} backup(s); {} failed: {}",
            report.imported,
            files.len(),
            failure.path.display(),
            failure.message
        )),
    }
}

/// Write the selected apps in the format the export dialog picked.
///
/// The encoders live in `rbu_core::export`, so the bytes are the ones
/// `rbu export` writes, and the id list is the input `rbu uninstall <file>`
/// parses.
fn export_selection(
    path: &Path,
    format: ExportFormat,
    app_ids: &[String],
    apps: &[AppEntry],
) -> Result<String, String> {
    let selected: Vec<AppEntry> = app_ids
        .iter()
        .filter_map(|id| apps.iter().find(|app| &app.id == id).cloned())
        .collect();
    if selected.is_empty() {
        return Err("None of the selected apps are still available.".to_owned());
    }
    let bytes = match format {
        ExportFormat::AppIds => {
            let ids: Vec<String> = selected.iter().map(|app| app.id.clone()).collect();
            rbu_core::app_id_list(&ids).into_bytes()
        }
        ExportFormat::Csv => rbu_core::csv_bytes(&selected),
        ExportFormat::Json => rbu_core::json_bytes(&rbu_core::selection_report(&selected))
            .map_err(|error| format!("Could not encode JSON: {error}"))?,
    };
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Could not create {}: {error}", parent.display()))?;
    }
    std::fs::write(path, &bytes)
        .map_err(|error| format!("Could not write {}: {error}", path.display()))?;
    Ok(format!(
        "Exported {} app(s) to {}",
        selected.len(),
        path.display()
    ))
}

/// Open Services in the Microsoft Management Console.
fn open_services() -> Result<(), String> {
    let program = rbu_win32::system32_executable("mmc.exe")
        .map_err(|error| format!("Could not find mmc.exe: {error}"))?;
    std::process::Command::new(program)
        .arg("services.msc")
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("Could not open Services: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::{StartupManager, StartupStore};

    #[test]
    fn explorer_is_resolved_from_the_system_root_only() {
        let root = tempfile::tempdir().unwrap();
        assert!(
            explorer_in(root.path()).is_none(),
            "an empty root must not resolve an explorer"
        );

        let program = root.path().join("explorer.exe");
        std::fs::write(&program, b"MZ").unwrap();
        assert_eq!(explorer_in(root.path()), Some(program));
    }

    #[test]
    fn explorer_never_falls_back_to_path() {
        // Only `%SystemRoot%` is consulted: a real explorer.exe on PATH is not
        // evidence that a given system root contains one.
        let root = tempfile::tempdir().unwrap();
        assert!(explorer_in(root.path()).is_none());
    }

    #[test]
    fn open_target_guard_rejects_files_and_missing_directories() {
        let dir = tempfile::tempdir().unwrap();
        assert!(validate_open_target(dir.path()).is_ok());

        let file = dir.path().join("not-a-dir.exe");
        std::fs::write(&file, b"MZ").unwrap();
        let error = validate_open_target(&file).expect_err("a file must be refused");
        assert!(error.contains("no longer available"), "{error}");

        let missing = dir.path().join("gone");
        let error = validate_open_target(&missing).expect_err("a missing dir must be refused");
        assert!(error.contains("no longer available"), "{error}");
    }

    #[test]
    fn utf16le_bom_task_xml_decodes_to_machine_scope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("machine-task.xml");
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task><Principals><Principal id="Author"><UserId>S-1-5-18</UserId></Principal></Principals></Task>"#;
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(&path, &bytes).unwrap();

        // Task Scheduler's UTF-16 LE must not go through `read_to_string`.
        assert!(RealFileSystem.read_to_string(&path).is_err());

        let decoded = read_scheduled_task_xml(&RealFileSystem, &path)
            .unwrap()
            .expect("a non-empty task definition must decode");
        assert_eq!(
            rbu_win32::scheduled_task_scope(&decoded),
            StartupScope::Machine
        );

        let empty = dir.path().join("empty-task.xml");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            read_scheduled_task_xml(&RealFileSystem, &empty).unwrap(),
            None
        );
    }

    #[test]
    fn history_backup_cache_indexes_only_reg_backups() {
        let dir = tempfile::tempdir().unwrap();
        let backup = dir.path().join("backups");
        std::fs::create_dir_all(&backup).unwrap();
        std::fs::write(backup.join("b.reg"), b"x").unwrap();
        std::fs::write(backup.join("a.REG"), b"x").unwrap();
        std::fs::write(backup.join("notes.txt"), b"x").unwrap();
        let entries = vec![
            UninstallHistoryEntry {
                display_name: "Ghost".into(),
                backup_dir: Some(backup.clone()),
                ..UninstallHistoryEntry::default()
            },
            UninstallHistoryEntry {
                display_name: "NoBackup".into(),
                ..UninstallHistoryEntry::default()
            },
            UninstallHistoryEntry {
                display_name: "Gone".into(),
                backup_dir: Some(dir.path().join("missing")),
                ..UninstallHistoryEntry::default()
            },
        ];
        let cache = history_backup_cache(&entries);
        assert_eq!(cache.len(), 1);
        let (directory, files) = &cache[&0];
        assert_eq!(directory, &backup);
        assert_eq!(
            files
                .iter()
                .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["a.REG".to_string(), "b.reg".to_string()]
        );
    }

    #[test]
    fn busy_rejection_maps_each_command_to_its_typed_failure() {
        match busy_rejection(
            GuiCommand::VerifySignature {
                app_id: "app-1".to_owned(),
            },
            "busy",
        ) {
            GuiEvent::SignatureVerificationFailed { app_id, message } => {
                assert_eq!(app_id, "app-1");
                assert_eq!(message, "busy");
            }
            _ => panic!("a refused signature check must fail typed, with its app id"),
        }
        match busy_rejection(
            GuiCommand::RestoreRegistryBackup {
                directory: PathBuf::from("backup"),
            },
            "busy",
        ) {
            GuiEvent::RegistryBackupRestored(Err(message)) => assert_eq!(message, "busy"),
            _ => panic!("a refused registry restore must report through the restore result"),
        }
        let update_commands = [
            GuiCommand::DownloadAndPrepareUpdate(Box::new(UpdateInfo {
                latest: crate::update::Version::parse("9.9.9").unwrap(),
                html_url: String::new(),
                notes: String::new(),
                assets: Vec::new(),
            })),
            GuiCommand::CancelUpdateDownload,
            GuiCommand::ApplyPreparedUpdate,
        ];
        for command in update_commands {
            match busy_rejection(command, "busy") {
                GuiEvent::UpdateFailed(message) => assert_eq!(message, "busy"),
                _ => panic!("a refused update command must fail the update"),
            }
        }
        match busy_rejection(GuiCommand::Rescan, "busy") {
            GuiEvent::OperationFailed(message) => assert_eq!(message, "busy"),
            _ => panic!("any other refused command stays a generic failure"),
        }
        for command in [
            GuiCommand::SetStartupBatch {
                ids: vec!["a".to_owned()],
                enabled: true,
            },
            GuiCommand::DeleteStartupBatch {
                ids: vec!["a".to_owned()],
            },
        ] {
            match busy_rejection(command, "busy") {
                GuiEvent::OperationFailed(message) => assert_eq!(message, "busy"),
                _ => panic!("a refused startup batch stays a generic failure"),
            }
        }
    }

    #[derive(Default)]
    struct FakeStartupStore {
        entries: Mutex<Vec<StartupEntry>>,
        list_calls: std::sync::atomic::AtomicUsize,
        errors: Mutex<BTreeMap<String, StartupError>>,
        toggles: Mutex<Vec<(String, bool)>>,
        deletes: Mutex<Vec<String>>,
    }

    impl StartupStore for FakeStartupStore {
        fn entries(&self) -> StartupListing {
            self.list_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            StartupListing {
                entries: self.entries.lock().unwrap().clone(),
                failures: Vec::new(),
            }
        }

        fn set_enabled(&self, entry: &StartupEntry, enabled: bool) -> Result<(), StartupError> {
            if let Some(error) = self.errors.lock().unwrap().get(&entry.id).cloned() {
                return Err(error);
            }
            self.toggles
                .lock()
                .unwrap()
                .push((entry.id.clone(), enabled));
            for stored in self.entries.lock().unwrap().iter_mut() {
                if stored.id == entry.id {
                    stored.enabled = enabled;
                }
            }
            Ok(())
        }

        fn delete(&self, entry: &StartupEntry) -> Result<(), StartupError> {
            if let Some(error) = self.errors.lock().unwrap().get(&entry.id).cloned() {
                return Err(error);
            }
            self.deletes.lock().unwrap().push(entry.id.clone());
            self.entries
                .lock()
                .unwrap()
                .retain(|stored| stored.id != entry.id);
            Ok(())
        }
    }

    fn fake_entry(name: &str, enabled: bool) -> StartupEntry {
        StartupEntry::new(
            name,
            format!("{name}.exe"),
            StartupSource::Run,
            StartupScope::User,
            enabled,
            format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\{name}"),
        )
    }

    fn fake_manager(entries: Vec<StartupEntry>) -> (Arc<FakeStartupStore>, StartupManager) {
        let store = Arc::new(FakeStartupStore {
            entries: Mutex::new(entries),
            ..Default::default()
        });
        let manager = StartupManager::new(store.clone());
        (store, manager)
    }

    fn list_calls(store: &FakeStartupStore) -> usize {
        store.list_calls.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[test]
    fn batch_lists_exactly_twice_for_a_multi_id_batch() {
        let entries = vec![
            fake_entry("Alpha", true),
            fake_entry("Beta", true),
            fake_entry("Gamma", true),
        ];
        let ids: Vec<String> = entries.iter().map(|entry| entry.id.clone()).collect();
        let (store, manager) = fake_manager(entries);
        let (listing, succeeded, failures) = run_startup_batch(&manager, &ids, BulkAction::Disable);
        assert_eq!(list_calls(&store), 2);
        assert_eq!(succeeded, 3);
        assert!(failures.is_empty(), "{failures:?}");
        assert!(listing.entries.iter().all(|entry| !entry.enabled));
    }

    #[test]
    fn batch_continues_after_failures_and_aggregates_them() {
        let entries = vec![
            fake_entry("Alpha", true),
            fake_entry("Beta", true),
            fake_entry("Gamma", true),
            fake_entry("Delta", true),
        ];
        let ids: Vec<String> = entries.iter().map(|entry| entry.id.clone()).collect();
        let (store, manager) = fake_manager(entries);
        store
            .errors
            .lock()
            .unwrap()
            .insert(ids[1].clone(), StartupError::new(5, "denied"));
        store
            .errors
            .lock()
            .unwrap()
            .insert(ids[2].clone(), StartupError::new(42, "boom"));
        let (_listing, succeeded, failures) =
            run_startup_batch(&manager, &ids, BulkAction::Disable);
        assert_eq!(list_calls(&store), 2);
        assert_eq!(succeeded, 2);
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[0].name, "Beta");
        assert!(
            failures[0]
                .message
                .contains("run elevated for machine-wide entries"),
            "{}",
            failures[0].message
        );
        assert_eq!(failures[1].name, "Gamma");
        assert!(
            failures[1].message.contains("startup error 42: boom"),
            "{}",
            failures[1].message
        );
        assert!(!failures[1].message.contains("run elevated"));
        let toggles = store.toggles.lock().unwrap().clone();
        assert_eq!(
            toggles,
            vec![(ids[0].clone(), false), (ids[3].clone(), false)]
        );
    }

    #[test]
    fn batch_missing_id_fails_without_extra_list_calls() {
        let entries = vec![fake_entry("Alpha", true)];
        let mut ids: Vec<String> = entries.iter().map(|entry| entry.id.clone()).collect();
        ids.push("run:gone".to_owned());
        let (store, manager) = fake_manager(entries);
        let (_listing, succeeded, failures) =
            run_startup_batch(&manager, &ids, BulkAction::Disable);
        assert_eq!(list_calls(&store), 2);
        assert_eq!(succeeded, 1);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].id, "run:gone");
        assert_eq!(failures[0].name, "run:gone");
        assert!(
            failures[0]
                .message
                .contains("startup entry no longer exists"),
            "{}",
            failures[0].message
        );
    }

    #[test]
    fn batch_dedupes_ids_case_insensitively() {
        let entries = vec![fake_entry("Alpha", true), fake_entry("Beta", true)];
        let mut ids: Vec<String> = entries.iter().map(|entry| entry.id.clone()).collect();
        ids.push(ids[0].to_uppercase());
        ids.push(ids[1].to_uppercase());
        // Reorder so the uppercase duplicates follow their lowercase first-seen ids.
        let (store, manager) = fake_manager(entries);
        let (_listing, succeeded, failures) =
            run_startup_batch(&manager, &ids, BulkAction::Disable);
        assert_eq!(succeeded, 2);
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(store.toggles.lock().unwrap().len(), 2);
    }

    #[test]
    fn batch_delete_removes_every_target() {
        let entries = vec![
            fake_entry("Alpha", true),
            fake_entry("Beta", true),
            fake_entry("Gamma", true),
        ];
        let ids: Vec<String> = entries
            .iter()
            .take(2)
            .map(|entry| entry.id.clone())
            .collect();
        let kept = entries[2].clone();
        let (store, manager) = fake_manager(entries);
        let (listing, succeeded, failures) = run_startup_batch(&manager, &ids, BulkAction::Delete);
        assert_eq!(list_calls(&store), 2);
        assert_eq!(succeeded, 2);
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(listing.entries, vec![kept]);
        assert_eq!(*store.deletes.lock().unwrap(), ids);
    }

    #[test]
    fn signature_failure_carries_the_app_id() {
        // Both pre-check failures in the VerifySignature handler (app gone, no
        // local uninstaller executable) report through this constructor, so the
        // GUI clears the spinner for the app the user actually clicked.
        match signature_failure(
            "app-9".to_owned(),
            "No local uninstaller executable was found for App".to_owned(),
        ) {
            GuiEvent::SignatureVerificationFailed { app_id, message } => {
                assert_eq!(app_id, "app-9");
                assert!(message.contains("No local uninstaller"), "{message}");
            }
            _ => panic!("expected a typed signature failure carrying the app id"),
        }
    }

    fn force_test_app(
        id: &str,
        source: rbu_core::AppSource,
        installer_type: rbu_core::InstallerType,
        location: Option<&str>,
    ) -> AppEntry {
        let mut app = AppEntry::new(id, id, source);
        app.installer_type = installer_type;
        app.install_location = location.map(PathBuf::from);
        app
    }

    #[test]
    fn force_preflight_keeps_the_safety_floor() {
        let apps = vec![
            force_test_app(
                "eligible",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Apps\Eligible"),
            ),
            force_test_app(
                "protected",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Apps\Protected"),
            ),
            force_test_app(
                "store",
                rbu_core::AppSource::AppX,
                rbu_core::InstallerType::AppX,
                Some(r"C:\Apps\Store"),
            ),
            force_test_app(
                "game",
                rbu_core::AppSource::Steam,
                rbu_core::InstallerType::Steam,
                Some(r"C:\Games\Game"),
            ),
            force_test_app(
                "msi",
                rbu_core::AppSource::Msi,
                rbu_core::InstallerType::Msi,
                Some(r"C:\Apps\Msi"),
            ),
            force_test_app(
                "noloc",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                None,
            ),
        ];
        let mut protected = BTreeSet::new();
        protected.insert("protected".to_owned());
        let (eligible, skipped) = force_preflight(&apps, &protected);
        assert_eq!(eligible.len(), 1);
        assert_eq!(eligible[0].id, "eligible");
        let reasons: BTreeMap<&str, ForceIneligibility> = skipped
            .iter()
            .map(|(name, reason)| (name.as_str(), *reason))
            .collect();
        assert_eq!(reasons["protected"], ForceIneligibility::Protected);
        assert_eq!(reasons["store"], ForceIneligibility::StoreAppX);
        assert_eq!(reasons["game"], ForceIneligibility::LauncherGame);
        assert_eq!(reasons["msi"], ForceIneligibility::MsiRegistration);
        assert_eq!(reasons["noloc"], ForceIneligibility::NoInstallLocation);
    }

    #[test]
    fn window_target_matches_longest_install_owner() {
        let apps = vec![
            force_test_app(
                "host",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Apps"),
            ),
            force_test_app(
                "nested",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Apps\Nested"),
            ),
        ];
        assert_eq!(
            match_window_app(&apps, Path::new(r"c:\apps\nested\bin\app.exe")),
            Some("nested".to_owned())
        );
        assert_eq!(
            match_window_app(&apps, Path::new(r"C:\Apps\Other\app.exe")),
            Some("host".to_owned())
        );
        assert_eq!(
            match_window_app(&apps, Path::new(r"D:\Elsewhere\app.exe")),
            None
        );
    }

    #[test]
    fn dropped_lnk_and_folder_never_execute_and_report_unresolved() {
        let apps = vec![
            force_test_app(
                "alpha",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Portable\Alpha"),
            ),
            force_test_app(
                "beta",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Portable\Beta"),
            ),
        ];
        let paths = vec![
            PathBuf::from(r"C:\Users\me\Desktop\Alpha.lnk"),
            PathBuf::from(r"C:\Portable"),
            PathBuf::from(r"C:\Users\me\Desktop\Broken.lnk"),
            PathBuf::from(r"C:\Unrelated"),
        ];
        let (ids, unresolved) = resolve_dropped_paths_with(&apps, &paths, |shortcut| {
            if shortcut.file_name().is_some_and(|name| name == "Alpha.lnk") {
                Ok(PathBuf::from(r"C:\Portable\Alpha\Alpha.exe"))
            } else {
                Err("shortcut has no target".into())
            }
        });
        assert_eq!(ids, vec!["alpha".to_owned(), "beta".to_owned()]);
        assert_eq!(unresolved.len(), 2);
        assert!(unresolved
            .iter()
            .any(|entry| entry.contains("Broken.lnk") && entry.contains("no target")));
        assert!(unresolved
            .iter()
            .any(|entry| entry.contains(r"C:\Unrelated")));
    }

    #[test]
    fn access_denied_maps_to_the_uipi_status_message() {
        assert_eq!(
            window_target_error_message(&rbu_win32::WindowTargetError::AccessDenied),
            "Cannot inspect that window (elevated or protected process)"
        );
    }

    #[test]
    fn force_remaining_index_keeps_every_other_installed_app() {
        let eligible = force_test_app(
            "eligible",
            rbu_core::AppSource::Registry,
            rbu_core::InstallerType::Unknown,
            Some(r"C:\Apps\Eligible"),
        );
        let unrelated = force_test_app(
            "unrelated",
            rbu_core::AppSource::Registry,
            rbu_core::InstallerType::Unknown,
            Some(r"C:\Apps\Unrelated"),
        );
        let skipped_msi = force_test_app(
            "skipped-msi",
            rbu_core::AppSource::Msi,
            rbu_core::InstallerType::Msi,
            Some(r"C:\Apps\Msi"),
        );
        let remaining = force_remaining_apps(
            &[eligible.clone(), unrelated.clone(), skipped_msi.clone()],
            &[eligible],
        );
        let ids: Vec<&str> = remaining.iter().map(|app| app.id.as_str()).collect();
        assert_eq!(ids, vec!["unrelated", "skipped-msi"]);
    }

    #[test]
    fn force_cleanup_always_enables_registry_backup() {
        assert!(!effective_backup(false, false));
        assert!(effective_backup(true, false));
        assert!(effective_backup(false, true));
        assert!(effective_backup(true, true));
    }

    #[test]
    fn dropped_broad_roots_are_refused_and_sibling_names_do_not_match() {
        let apps = vec![
            force_test_app(
                "app",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\App"),
            ),
            force_test_app(
                "programfiles-app",
                rbu_core::AppSource::Registry,
                rbu_core::InstallerType::Unknown,
                Some(r"C:\Program Files\Demo"),
            ),
        ];
        let broad = [
            r"C:\",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Windows",
        ]
        .map(PathBuf::from);
        let (ids, unresolved) = resolve_dropped_paths_with(&apps, &broad, |_| {
            Err("no shortcut resolution expected".into())
        });
        assert!(ids.is_empty(), "broad roots must select nothing: {ids:?}");
        assert_eq!(unresolved.len(), broad.len());
        assert!(unresolved
            .iter()
            .all(|entry| entry.contains("broad system or drive root refused")));

        let (ids, _) = resolve_dropped_paths_with(&apps, &[PathBuf::from(r"C:\App2")], |_| {
            Err("unexpected".into())
        });
        assert!(ids.is_empty(), "C:\\App2 must not overlap C:\\App: {ids:?}");
        let (ids, _) =
            resolve_dropped_paths_with(&apps, &[PathBuf::from(r"C:\App\bin\app.exe")], |_| {
                Err("unexpected".into())
            });
        assert_eq!(ids, vec!["app".to_owned()]);
    }

    #[test]
    fn hook_config_trims_blank_commands_and_keeps_real_ones() {
        let mut options = WizardOptions::default();
        assert!(hook_config_from(&options).is_empty());
        options.pre_uninstall_command = "  powershell.exe -File pre.ps1  ".into();
        options.post_uninstall_command = "   ".into();
        let config = hook_config_from(&options);
        assert_eq!(
            config.pre_uninstall.as_deref(),
            Some("powershell.exe -File pre.ps1")
        );
        assert_eq!(config.post_uninstall, None);
        options.post_uninstall_command = "powershell.exe -File post.ps1".into();
        assert_eq!(
            hook_config_from(&options).post_uninstall.as_deref(),
            Some("powershell.exe -File post.ps1")
        );
    }

    #[test]
    fn web_search_request_uses_native_default_or_explicit_encoded_url() {
        assert_eq!(
            web_search_request(SearchEngine::BrowserDefault, "  Alpha\nBeta  "),
            Ok(WebSearchRequest::DefaultBrowser("AlphaBeta".into()))
        );
        assert_eq!(
            web_search_request(SearchEngine::Google, "Alpha & Beta"),
            Ok(WebSearchRequest::Url(
                "https://www.google.com/search?q=Alpha%20%26%20Beta".into()
            ))
        );
        assert_eq!(
            web_search_request(SearchEngine::DuckDuckGo, "Alpha & Beta"),
            Ok(WebSearchRequest::Url(
                "https://duckduckgo.com/?q=Alpha%20%26%20Beta".into()
            ))
        );
        assert_eq!(
            web_search_request(SearchEngine::Brave, "Alpha"),
            Ok(WebSearchRequest::Url(
                "https://search.brave.com/search?q=Alpha".into()
            ))
        );
        assert_eq!(
            web_search_request(SearchEngine::Bing, "Alpha"),
            Ok(WebSearchRequest::Url(
                "https://www.bing.com/search?q=Alpha".into()
            ))
        );
        assert_eq!(
            web_search_request(SearchEngine::Google, " \n "),
            Err("Search query is empty")
        );
    }
}
