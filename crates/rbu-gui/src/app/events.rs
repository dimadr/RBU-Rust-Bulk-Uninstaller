//! Worker messages: draining `GuiEvent`s and icon results into app state.

use super::*;
use rbu_core::QueueEvent;

impl RbuApp {
    /// Returns the completion cue once for a non-dry-run finished queue.
    fn completion_decision(&mut self, event: &QueueEvent) -> Option<rbu_win32::NotifyDecision> {
        match event {
            QueueEvent::Started { dry_run, .. } => {
                self.queue_dry_run = *dry_run;
                self.completion_notified = false;
                let hwnd = rbu_win32::current_process_window_handle();
                if hwnd != 0 {
                    self.window_handle = hwnd;
                }
                None
            }
            QueueEvent::Finished { summary } => {
                if self.completion_notified {
                    return None;
                }
                self.completion_notified = true;
                if summary.aborted {
                    // Aborted runs (including manual user aborts) stay silent.
                    return None;
                }
                let decision = rbu_win32::should_notify(
                    self.queue_dry_run,
                    summary.results.len(),
                    summary.failed(),
                    self.flash_taskbar,
                    self.completion_chime,
                );
                (decision.flash || decision.chime).then_some(decision)
            }
            _ => None,
        }
    }

    /// Rebuild the Boot-column presence map from the current Startup entries
    /// and the model's latest install-owner index.
    pub(super) fn refresh_startup_presence(&mut self) {
        let presence = crate::state::startup::presence_for_entries(
            self.startup.entries(),
            self.model.install_owners(),
        );
        self.model.set_startup_presence(presence);
    }

    pub(super) fn drain_events(&mut self, ctx: &egui::Context) {
        for _ in 0..500 {
            let event = match self.event_rx.try_recv() {
                Ok(event) => event,
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.enrichment_active = false;
                    if self.scanning
                        || self.startup.loading
                        || self.startup.busy
                        || self.startup.batch_pending
                    {
                        self.scanning = false;
                        self.startup.loading = false;
                        self.startup.busy = false;
                        self.startup.batch_pending = false;
                        self.set_error("The engine worker is not running.");
                    }
                    break;
                }
            };
            match event {
                GuiEvent::Ready {
                    state_path,
                    warnings,
                    elevated,
                } => {
                    // The persisted UI state was applied by the constructor, so
                    // edits made before this event arrived survive untouched;
                    // the worker no longer re-sends a copy of the file.
                    // History arrives separately via HistoryLoaded, loaded by
                    // the worker so this thread does no filesystem I/O.
                    self.persist = Some(PersistService::spawn(state_path));
                    self.warnings.extend(warnings);
                    self.elevated = elevated;
                    self.engine_ready = true;
                    if let Some(restore) = &self.pending_restore {
                        restart::apply_pre_scan(
                            restore,
                            &mut self.tab,
                            &mut self.theme,
                            &mut self.model,
                        );
                        // Push the overlaid theme into the context now; the frame's
                        // regular apply call is a no-op once these are set.
                        theme::apply(
                            ctx,
                            self.theme,
                            &mut self.applied_theme,
                            &mut self.applied_dark,
                        );
                    }
                    if self.tab == Tab::Startup {
                        self.request_startup_load();
                    }
                }
                GuiEvent::ScanStarted => {
                    self.scanning = true;
                    self.enrichment_active = false;
                }
                GuiEvent::AppsLoaded(report) => {
                    let count = report.apps.len();
                    self.apps_loaded = true;
                    self.provider_failures = report.failures;
                    self.model.set_apps(report.apps);
                    restart::apply_after_scan(
                        &mut self.model,
                        &mut self.wizard,
                        &mut self.pending_restore,
                    );
                    // A rescan may have changed install owners: relink the
                    // already-loaded startup entries before the prefetch below.
                    self.refresh_startup_presence();
                    // Keep still-referenced textures across the rescan; only
                    // specs that no live app or startup entry names anymore are
                    // dropped.
                    self.icons
                        .retain_live(&self.model.apps, self.startup.entries());
                    self.scanning = false;
                    self.status = Some(StatusMessage {
                        text: format!("Loaded {count} apps"),
                        error: false,
                        at: Instant::now(),
                    });
                    // Prefetch startup data so the Boot column populates even
                    // when the Startup tab is never opened. Skipped when a load
                    // already started (e.g. Ready while already on Startup).
                    if self.engine_ready && !self.startup.loading {
                        self.request_startup_load();
                    }
                }
                GuiEvent::DeadRegistryReady(entries) => {
                    self.model.set_dead_registry(entries);
                }
                GuiEvent::HistoryLoaded { history, backups } => {
                    // The first snapshot is the initial load: only it auctions
                    // its warning to the banner, later reloads stay silent.
                    let initial = self.history.is_none();
                    let warning = history.warning().map(str::to_owned);
                    self.history = Some(history);
                    if initial {
                        if let Some(warning) = warning {
                            self.warnings.push(warning);
                        }
                    }
                    // A reloaded file starts at generation zero again, so the
                    // filter memo must not trust its old fingerprint.
                    self.history_ui.invalidate_view();
                    self.history_ui.install_backups(backups);
                }
                GuiEvent::UninstallerPaths(paths) => {
                    self.model.set_uninstaller_paths(paths);
                }
                GuiEvent::SignatureVerified { app_id, status } => {
                    let name = self
                        .model
                        .app(&app_id)
                        .map(|app| app.display_name.clone())
                        .unwrap_or_else(|| app_id.clone());
                    if self.model.set_certificate_status(&app_id, status) {
                        self.set_status(format!(
                            "{name}: {}",
                            crate::state::view_model::certificate_label(status)
                        ));
                    }
                }
                GuiEvent::SignatureVerificationFailed { app_id, message } => {
                    self.model.finish_verifying(&app_id);
                    self.set_error(message);
                }
                GuiEvent::EnrichmentStarted { generation } => {
                    self.enrichment_active = true;
                    self.enrichment_generation = generation;
                    ctx.request_repaint();
                }
                GuiEvent::EnrichmentSignature {
                    app_id,
                    generation,
                    status,
                } => {
                    if self.enrichment_active
                        && generation == self.enrichment_generation
                        && self.model.apply_background_signature(&app_id, status)
                    {
                        ctx.request_repaint();
                    }
                }
                // Diagnostic only: no toast spam, and stale generations are ignored.
                GuiEvent::EnrichmentSignatureFailed { .. } => {}
                GuiEvent::EnrichmentSize {
                    app_id,
                    generation,
                    bytes,
                } => {
                    if self.enrichment_active
                        && generation == self.enrichment_generation
                        && self.model.apply_estimated_size(&app_id, bytes)
                    {
                        ctx.request_repaint();
                    }
                }
                GuiEvent::EnrichmentFinished { generation } => {
                    if generation == self.enrichment_generation {
                        self.enrichment_active = false;
                        ctx.request_repaint();
                    }
                }
                GuiEvent::UninstallerDigest { digest, .. } => {
                    ctx.copy_text(digest);
                    self.set_status("Copied the uninstaller SHA-256 to the clipboard");
                }
                GuiEvent::DeadRegistryEntriesRemoved(results) => {
                    let removed = results
                        .iter()
                        .filter(|result| result.error.is_none())
                        .count();
                    self.record_dead_registry_history(&results);
                    self.dead_registry.on_removed(results);
                    if removed > 0 {
                        self.status = Some(StatusMessage {
                            text: format!("Removed {removed} dead registry entries"),
                            error: false,
                            at: Instant::now(),
                        });
                    }
                }
                GuiEvent::StartupLoading => {
                    self.startup.loading = true;
                }
                GuiEvent::StartupLoaded(listing) => {
                    let presence = crate::state::startup::presence_by_app(
                        &listing,
                        self.model.install_owners(),
                    );
                    self.model.set_startup_presence(presence);
                    self.startup.set_listing(listing);
                    // A reload can name new executables; keep the textures both
                    // tables still reference and drop the rest.
                    self.icons
                        .retain_live(&self.model.apps, self.startup.entries());
                }
                GuiEvent::StartupFailed(message) => {
                    self.startup.loading = false;
                    self.startup.busy = false;
                    self.startup.batch_pending = false;
                    self.startup.error = Some(message);
                }
                GuiEvent::StartupBatchFinished {
                    listing,
                    action,
                    succeeded,
                    failures,
                } => {
                    self.startup.apply_batch_finished(listing);
                    self.refresh_startup_presence();
                    self.icons
                        .retain_live(&self.model.apps, self.startup.entries());
                    if failures.is_empty() {
                        self.set_status(format!("{} {succeeded}", action.done()));
                    } else {
                        let mut message = format!(
                            "{} {succeeded} succeeded, {} failed",
                            action.done(),
                            failures.len()
                        );
                        for failure in &failures {
                            message.push_str(&format!("\n{}: {}", failure.name, failure.message));
                        }
                        self.startup.error = Some(message.clone());
                        self.set_error(message);
                    }
                }
                GuiEvent::Queue(event) => {
                    let notify = self.completion_decision(&event);
                    if self.wizard.open {
                        self.wizard.apply_event(event);
                    }
                    if let Some(decision) = notify {
                        rbu_win32::notify_uninstall_complete(
                            self.window_handle,
                            decision.flash,
                            decision.chime,
                        );
                    }
                }
                GuiEvent::UninstallFailed(message) => {
                    self.wizard.on_leftover_failure(message);
                }
                GuiEvent::HookAppFailed {
                    app_id,
                    display_name,
                    message,
                } => {
                    if self.wizard.open {
                        self.wizard
                            .on_pre_hook_failed(app_id, display_name, message);
                    } else {
                        tracing::warn!(app_id, message, "pre-uninstall hook failed");
                    }
                }
                GuiEvent::HookMessage { message } => {
                    if self.wizard.open {
                        self.wizard.push_hook_message(message);
                    } else {
                        tracing::info!(message, "uninstall hook message");
                    }
                }
                GuiEvent::LeftoverScanning => {
                    self.wizard.on_leftover_scanning();
                }
                GuiEvent::LeftoversReady {
                    candidates,
                    failures,
                    task_scopes,
                } => {
                    self.wizard.on_leftovers(candidates, failures);
                    self.wizard.set_task_scopes(task_scopes);
                }
                GuiEvent::CleanupStarted => {
                    let _ = self.wizard.begin_cleanup();
                }
                GuiEvent::CleanupFinished(report) => {
                    self.wizard.on_cleanup(report);
                }
                GuiEvent::CleanupFailed(message) => {
                    self.wizard.on_cleanup_failure(message);
                }
                GuiEvent::ManualActionFinished {
                    candidate_id,
                    result,
                } => {
                    self.wizard
                        .finish_manual_action(&candidate_id, result.clone());
                    match result {
                        Ok(message) => self.set_status(message),
                        Err(message) => self.set_error(message),
                    }
                }
                GuiEvent::RegistryBackupRestored(result) => {
                    self.history_ui.on_restored(result.clone());
                    match result {
                        Ok(message) => self.set_status(message),
                        Err(message) => self.set_error(message),
                    }
                }
                GuiEvent::ExportFinished(result) => {
                    self.export.on_finished(result.clone());
                    match result {
                        Ok(message) => self.set_status(message),
                        Err(message) => self.set_error(message),
                    }
                }
                GuiEvent::PresetSaveFinished(result) => {
                    self.preset_dialog_open = false;
                    match result {
                        Ok(Some(path)) => self.set_status(format!("Preset saved: {path}")),
                        Ok(None) => self.set_status("Preset save cancelled"),
                        Err(message) => self.set_error(message),
                    }
                }
                GuiEvent::PresetLoadFinished(result) => {
                    self.preset_dialog_open = false;
                    match result {
                        Ok(Some((preset, resolution))) => {
                            self.preset_modal.open_loaded(preset, resolution);
                        }
                        Ok(None) => self.set_status("Preset load cancelled"),
                        Err(message) => self.set_error(message),
                    }
                }
                GuiEvent::WindowTargetResolved { result } => {
                    self.target_drag_active = false;
                    match result {
                        Ok(target) => {
                            if let Some(app_id) = target.app_id.as_deref() {
                                let ids = [app_id.to_owned()];
                                self.focus_matched_apps(&ids);
                            } else {
                                let title = target.title.trim();
                                let label = if title.is_empty() {
                                    target.exe_path.display().to_string()
                                } else {
                                    format!("{} ({})", title, target.exe_path.display())
                                };
                                self.set_error(format!("No installed app matches {label}"));
                            }
                        }
                        Err(message) => self.set_error(message),
                    }
                }
                GuiEvent::DroppedTargetsResolved {
                    app_ids,
                    unresolved,
                } => {
                    if app_ids.is_empty() {
                        if unresolved.is_empty() {
                            self.set_error("No installed app matches the dropped item(s)");
                        } else {
                            self.set_error(format!(
                                "No installed app matches: {}",
                                unresolved.join(", ")
                            ));
                        }
                    } else {
                        self.focus_matched_apps(&app_ids);
                        if !unresolved.is_empty() {
                            self.set_status(format!(
                                "{} matching app(s); unresolved: {}",
                                app_ids.len(),
                                unresolved.join(", ")
                            ));
                        }
                    }
                }
                GuiEvent::PortableFolderPicked(folder) => {
                    self.portable_folder_dialog_open = false;
                    match folder {
                        Some(path) => {
                            let key = rbu_core::util::normalize_path_key(&path);
                            let already = self.custom_portable_folders.iter().any(|existing| {
                                rbu_core::util::normalize_path_key(existing) == key
                            });
                            if already {
                                self.set_status("That portable folder is already registered");
                            } else {
                                self.custom_portable_folders.push(path.clone());
                                self.settings_dirty = true;
                                if self
                                    .command_tx
                                    .send(GuiCommand::UpdatePortableFolders {
                                        folders: self.custom_portable_folders.clone(),
                                    })
                                    .is_err()
                                {
                                    self.set_error("The engine worker is not running.");
                                } else {
                                    self.set_status(format!(
                                        "Added portable folder: {}",
                                        path.display()
                                    ));
                                }
                            }
                        }
                        None => self.set_status("Folder selection cancelled"),
                    }
                }
                GuiEvent::ProgramFilesReady(report) => {
                    self.tools.program_files.on_ready(report);
                }
                GuiEvent::ProgramFilesFailed(message) => {
                    self.tools.program_files.on_failed(message);
                }
                GuiEvent::ProgramFilesDeleted { deletions, report } => {
                    self.tools.program_files.on_deleted(deletions, report);
                }
                GuiEvent::RestorePointFinished(result) => {
                    self.tools.restore.on_finished(result);
                }
                GuiEvent::OperationFailed(message) => {
                    self.portable_folder_dialog_open = false;
                    self.target_drag_active = false;
                    if self.dead_registry.busy {
                        self.dead_registry.on_failed(message.clone());
                    }
                    // A rejection issued while another operation runs can strand
                    // optimistic busy state set before the command was sent;
                    // clear every transient flag such a rejection may have set.
                    if matches!(
                        self.update_ui.phase,
                        crate::ui::update::UpdatePhase::Downloading { .. }
                            | crate::ui::update::UpdatePhase::Verifying
                    ) {
                        self.update_ui.on_failed(message.clone());
                    }
                    if self.history_ui.restoring {
                        self.history_ui.on_restored(Err(message.clone()));
                    }
                    self.model.verifying.clear();
                    if self.wizard.cleanup_pending {
                        self.wizard.on_cleanup_failure(message.clone());
                    }
                    if self.tools.program_files.scanning || self.tools.program_files.deleting {
                        self.tools.program_files.on_failed(message.clone());
                    }
                    if self.tools.restore.busy {
                        self.tools.restore.on_finished(Err(message.clone()));
                    }
                    if self.startup.loading || self.startup.busy || self.startup.batch_pending {
                        self.startup.loading = false;
                        self.startup.busy = false;
                        self.startup.batch_pending = false;
                        self.startup.error = Some(message.clone());
                    }
                    self.scanning = false;
                    self.wizard.leftover_scanning = false;
                    self.set_error(message);
                }
                GuiEvent::ElevationStarted => {
                    self.flush_persist(true);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                GuiEvent::UpdateDownloadProgress {
                    downloaded_bytes,
                    total_bytes,
                } => {
                    self.update_ui.on_progress(downloaded_bytes, total_bytes);
                }
                GuiEvent::UpdateReady { prepared } => {
                    // A cancelled download can still finish its last chunk; never
                    // apply an update the user backed out of.
                    if self.update_ui.on_ready() {
                        let _ = self.command_tx.send(GuiCommand::ApplyPreparedUpdate);
                        tracing::info!(version = %prepared.plan.version, "update verified");
                    }
                }
                GuiEvent::UpdateFailed(message) => {
                    self.update_ui.on_failed(message);
                }
                GuiEvent::UpdateApplied => {
                    // The updater owns the binaries now; exit before it replaces them.
                    self.flush_persist(true);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        if self.engine_ready && self.scanning {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    pub(super) fn drain_icon_results(&mut self, ctx: &egui::Context) {
        for _ in 0..200 {
            let Ok(result) = self.icon_service.results.try_recv() else {
                break;
            };
            self.icons.handle_result(ctx, result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::sort::SortKey;
    use crate::state::startup::BulkAction;
    use crate::ui::update::UpdatePhase;
    use crate::worker::icons::{IconRequest, IconResult, IconService};
    use crate::worker::StartupMutationFailure;
    use rbu_core::{AppEntry, AppSource, StartupEntry, StartupListing};

    fn test_app(ctx: &egui::Context) -> (RbuApp, std::sync::mpsc::Sender<GuiEvent>) {
        let (app, event_tx, _command_rx) = test_app_with_commands(ctx);
        (app, event_tx)
    }

    fn test_app_with_commands(
        ctx: &egui::Context,
    ) -> (
        RbuApp,
        std::sync::mpsc::Sender<GuiEvent>,
        std::sync::mpsc::Receiver<GuiCommand>,
    ) {
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        let (event_tx, event_rx) = std::sync::mpsc::channel::<GuiEvent>();
        let (requests, _request_rx) = std::sync::mpsc::channel::<IconRequest>();
        let (_result_tx, results) = std::sync::mpsc::channel::<IconResult>();
        let (_update_tx, update_rx) = std::sync::mpsc::channel::<crate::update::UpdateCheck>();
        let app = RbuApp {
            model: Default::default(),
            theme: ThemeSetting::System,
            pending_theme: None,
            search_engine: Default::default(),
            tab: Tab::Applications,
            pending_restore: None,
            command_tx,
            event_rx,
            icons: Default::default(),
            icon_service: IconService { requests, results },
            update_rx,
            update: None,
            update_ui: Default::default(),
            app_icon: ctx.load_texture(
                "test-app-icon",
                egui::ColorImage::from_rgba_unmultiplied([1, 1], &[255, 255, 255, 255]),
                egui::TextureOptions::LINEAR,
            ),
            persist: None,
            history: None,
            history_ui: Default::default(),
            settings_dirty: false,
            applied_theme: None,
            applied_dark: None,
            scanning: false,
            engine_ready: false,
            elevated: false,
            warnings: Vec::new(),
            provider_failures: Vec::new(),
            status: None,
            startup: Default::default(),
            wizard: Default::default(),
            tools: Default::default(),
            selected_popover: Default::default(),
            export: Default::default(),
            dead_registry: Default::default(),
            apps_loaded: false,
            note_editor: None,
            quiet_edit: Default::default(),
            search_id: egui::Id::new("rbu-app-search"),
            focus_search: false,
            show_treemap: true,
            treemap_scale: Default::default(),
            treemap_hide_games: false,
            wizard_prefs: Default::default(),
            sidebar_width: crate::state::settings::SIDEBAR_WIDTH_DEFAULT,
            sidebar_collapsed: false,
            inspector_width: crate::state::settings::INSPECTOR_WIDTH_DEFAULT,
            classic_bcu_row_tint: false,
            custom_portable_folders: Vec::new(),
            settings_modal_open: false,
            inspector_last_app: None,
            treemap_height: crate::state::settings::TREEMAP_HEIGHT_DEFAULT,
            treemap_panel_height: 0.0,
            group_by: GroupBy::default(),
            collapsed_groups: BTreeSet::new(),
            column_visibility: ColumnVisibility::default(),
            hover_sync: HoverSync::default(),
            flat_rows: crate::state::grouping::FlatRowsCache::default(),
            enrichment_active: false,
            enrichment_generation: 0,
            treemap: Default::default(),
            scroll_to_focused: None,
            window: None,
            window_dirty_at: None,
            target_drag_active: false,
            portable_folder_dialog_open: false,
            parallel_non_msi: 1,
            pre_uninstall_command: String::new(),
            post_uninstall_command: String::new(),
            flash_taskbar: true,
            completion_chime: false,
            onboarding_completed: true,
            onboarding: Default::default(),
            preset_modal: Default::default(),
            preset_dialog_open: false,
            window_handle: 0,
            queue_dry_run: false,
            completion_notified: false,
        };
        (app, event_tx, command_rx)
    }

    #[test]
    fn signature_verification_failed_clears_verifying_and_sets_error() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.model.mark_verifying("app-1");
        event_tx
            .send(GuiEvent::SignatureVerificationFailed {
                app_id: "app-1".to_owned(),
                message: "No local uninstaller executable was found for App".to_owned(),
            })
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.model.is_verifying("app-1"));
        let status = app.status.as_ref().expect("the failure sets a status");
        assert!(status.error);
        assert_eq!(
            status.text,
            "No local uninstaller executable was found for App"
        );
    }

    #[test]
    fn operation_failed_clears_update_history_and_verifying_busy_state() {
        for phase in [
            UpdatePhase::Downloading {
                downloaded: 1,
                total: 2,
            },
            UpdatePhase::Verifying,
        ] {
            let ctx = egui::Context::default();
            let (mut app, event_tx) = test_app(&ctx);
            app.model.mark_verifying("app-1");
            app.update_ui.phase = phase;
            app.history_ui.restoring = true;
            event_tx
                .send(GuiEvent::OperationFailed(
                    "Another operation is running".to_owned(),
                ))
                .unwrap();
            app.drain_events(&ctx);
            assert!(
                matches!(&app.update_ui.phase, UpdatePhase::Failed(message) if message == "Another operation is running"),
                "a busy update phase must fail, not spin forever"
            );
            assert!(!app.history_ui.restoring);
            assert!(app.model.verifying.is_empty());
            let status = app.status.as_ref().expect("the failure sets a status");
            assert!(status.error);
            assert_eq!(status.text, "Another operation is running");
        }
    }

    #[test]
    fn operation_failed_leaves_settled_update_phases_alone() {
        for phase in [
            UpdatePhase::Idle,
            UpdatePhase::Failed("earlier failure".to_owned()),
        ] {
            let was_idle = matches!(phase, UpdatePhase::Idle);
            let ctx = egui::Context::default();
            let (mut app, event_tx) = test_app(&ctx);
            app.update_ui.phase = phase;
            event_tx
                .send(GuiEvent::OperationFailed(
                    "Another operation is running".to_owned(),
                ))
                .unwrap();
            app.drain_events(&ctx);
            assert_eq!(matches!(app.update_ui.phase, UpdatePhase::Idle), was_idle);
            if let UpdatePhase::Failed(message) = &app.update_ui.phase {
                assert_eq!(message, "earlier failure");
            }
            assert!(app.status.as_ref().expect("error status").error);
        }
    }

    #[test]
    fn operation_failed_clears_other_transient_busy_flags() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.wizard.cleanup_pending = true;
        app.tools.program_files.scanning = true;
        app.tools.restore.busy = true;
        app.startup.loading = true;
        app.startup.busy = true;
        app.startup.batch_pending = true;
        app.scanning = true;
        app.wizard.leftover_scanning = true;
        event_tx
            .send(GuiEvent::OperationFailed(
                "Another operation is running".to_owned(),
            ))
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.wizard.cleanup_pending);
        assert!(app.wizard.error.is_some());
        assert!(!app.tools.program_files.scanning);
        assert!(app.tools.program_files.error.is_some());
        assert!(!app.tools.restore.busy);
        assert!(app.tools.restore.result.is_some());
        assert!(!app.startup.loading);
        assert!(!app.startup.busy);
        assert!(!app.startup.batch_pending);
        assert!(app.startup.error.is_some());
        assert!(!app.scanning);
        assert!(!app.wizard.leftover_scanning);
    }

    #[test]
    fn ready_event_preserves_early_user_edits() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        let dir = tempfile::tempdir().unwrap();
        // Edits made on the first frames, before the worker reports Ready.
        app.theme = ThemeSetting::Light;
        app.tab = Tab::Hidden;
        app.model.filters.unsigned_only = true;
        app.model.sort.key = SortKey::Size;
        app.show_treemap = false;
        event_tx
            .send(GuiEvent::Ready {
                state_path: dir.path().join("gui-state.json"),
                warnings: vec!["heads up".to_owned()],
                elevated: true,
            })
            .unwrap();
        app.drain_events(&ctx);
        assert!(app.engine_ready);
        assert!(app.persist.is_some());
        assert!(app.elevated);
        assert_eq!(app.warnings, vec!["heads up".to_owned()]);
        assert_eq!(app.theme, ThemeSetting::Light);
        assert_eq!(app.tab, Tab::Hidden);
        assert!(app.model.filters.unsigned_only);
        assert_eq!(app.model.sort.key, SortKey::Size);
        assert!(!app.show_treemap);
    }

    #[test]
    fn registry_backup_restored_error_clears_restoring() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.history_ui.restoring = true;
        event_tx
            .send(GuiEvent::RegistryBackupRestored(Err("boom".to_owned())))
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.history_ui.restoring);
        let status = app.status.as_ref().expect("the failure sets a status");
        assert!(status.error);
        assert_eq!(status.text, "boom");
    }

    #[test]
    fn batch_finished_unlocks_and_sets_status() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.startup.loading = true;
        app.startup.busy = true;
        app.startup.batch_pending = true;
        event_tx
            .send(GuiEvent::StartupBatchFinished {
                listing: StartupListing::default(),
                action: BulkAction::Enable,
                succeeded: 2,
                failures: Vec::new(),
            })
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.startup.loading);
        assert!(!app.startup.busy);
        assert!(!app.startup.batch_pending);
        assert!(app.startup.error.is_none());
        let status = app.status.as_ref().expect("the batch sets a status");
        assert!(!status.error);
        assert_eq!(status.text, "Enabled 2");
    }

    #[test]
    fn batch_with_failures_aggregates_every_failure_and_sets_startup_error() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.startup.busy = true;
        app.startup.batch_pending = true;
        event_tx
            .send(GuiEvent::StartupBatchFinished {
                listing: StartupListing::default(),
                action: BulkAction::Disable,
                succeeded: 1,
                failures: vec![
                    StartupMutationFailure {
                        id: "alpha".to_owned(),
                        name: "Alpha".to_owned(),
                        message: "startup error 5: denied — run elevated for machine-wide entries"
                            .to_owned(),
                    },
                    StartupMutationFailure {
                        id: "beta".to_owned(),
                        name: "Beta".to_owned(),
                        message: "startup error 42: boom".to_owned(),
                    },
                ],
            })
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.startup.busy);
        assert!(!app.startup.batch_pending);
        let error = app
            .startup
            .error
            .as_ref()
            .expect("aggregated startup error");
        assert!(error.contains("Disabled 1 succeeded, 2 failed"), "{error}");
        assert!(error.contains("Alpha: startup error 5: denied"), "{error}");
        assert!(error.contains("Beta: startup error 42: boom"), "{error}");
        let status = app.status.as_ref().expect("the failure sets a status");
        assert!(status.error);
        assert_eq!(&status.text, error);
    }

    #[test]
    fn busy_stays_true_until_completion_event() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.startup.busy = true;
        app.startup.batch_pending = true;
        event_tx
            .send(GuiEvent::StartupLoaded(StartupListing::default()))
            .unwrap();
        app.drain_events(&ctx);
        assert!(
            app.startup.busy && app.startup.batch_pending,
            "a stray listing must not unlock a pending batch"
        );
        assert!(app.startup.listing.is_some());
        event_tx
            .send(GuiEvent::StartupBatchFinished {
                listing: StartupListing::default(),
                action: BulkAction::Enable,
                succeeded: 1,
                failures: Vec::new(),
            })
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.startup.busy);
        assert!(!app.startup.batch_pending);
    }

    #[test]
    fn update_failed_moves_busy_phase_to_failed() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.update_ui.phase = UpdatePhase::Verifying;
        event_tx
            .send(GuiEvent::UpdateFailed("verification failed".to_owned()))
            .unwrap();
        app.drain_events(&ctx);
        assert!(
            matches!(&app.update_ui.phase, UpdatePhase::Failed(message) if message == "verification failed")
        );
    }

    fn startup_entry(name: &str, command: &str, enabled: bool) -> StartupEntry {
        StartupEntry::new(
            name,
            command,
            rbu_core::StartupSource::Run,
            rbu_core::StartupScope::User,
            enabled,
            format!(r"run:user:{name}"),
        )
    }

    #[test]
    fn stale_enrichment_events_are_ignored_and_current_generation_applies() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        let mut alpha = AppEntry::new("alpha", "Alpha", AppSource::Registry);
        alpha.certificate_status = rbu_core::CertificateStatus::Unchecked;
        let mut beta = AppEntry::new("beta", "Beta", AppSource::Registry);
        beta.certificate_status = rbu_core::CertificateStatus::Unchecked;
        app.model.set_apps(vec![alpha, beta]);
        app.model.mark_verifying("beta");

        event_tx
            .send(GuiEvent::EnrichmentStarted { generation: 4 })
            .unwrap();
        app.drain_events(&ctx);
        assert!(app.enrichment_active);
        assert_eq!(app.enrichment_generation, 4);

        // Stale-generation results leave the model untouched.
        event_tx
            .send(GuiEvent::EnrichmentSignature {
                app_id: "alpha".to_owned(),
                generation: 3,
                status: rbu_core::CertificateStatus::Valid,
            })
            .unwrap();
        event_tx
            .send(GuiEvent::EnrichmentSize {
                app_id: "alpha".to_owned(),
                generation: 3,
                bytes: 9_999,
            })
            .unwrap();
        app.drain_events(&ctx);
        assert_eq!(
            app.model.app("alpha").unwrap().certificate_status,
            rbu_core::CertificateStatus::Unchecked
        );
        assert_eq!(app.model.app("alpha").unwrap().estimated_size_bytes, None);
        assert_eq!(app.model.visible_total_bytes(), 0);

        // Matching-generation results apply incrementally.
        event_tx
            .send(GuiEvent::EnrichmentSignature {
                app_id: "alpha".to_owned(),
                generation: 4,
                status: rbu_core::CertificateStatus::Valid,
            })
            .unwrap();
        event_tx
            .send(GuiEvent::EnrichmentSize {
                app_id: "alpha".to_owned(),
                generation: 4,
                bytes: 4_096,
            })
            .unwrap();
        event_tx
            .send(GuiEvent::EnrichmentSignatureFailed {
                app_id: "beta".to_owned(),
                generation: 4,
                message: "No local uninstaller executable".to_owned(),
            })
            .unwrap();
        app.drain_events(&ctx);
        assert_eq!(
            app.model.app("alpha").unwrap().certificate_status,
            rbu_core::CertificateStatus::Valid
        );
        assert_eq!(
            app.model.app("alpha").unwrap().estimated_size_bytes,
            Some(4_096)
        );
        assert_eq!(app.model.visible_total_bytes(), 4_096);
        assert!(
            app.model.is_verifying("beta"),
            "diagnostic background failure must not clear the manual spinner"
        );
        assert!(app.status.is_none(), "background diagnostics never toast");

        // Stale completion does not end the active generation; the matching one does.
        event_tx
            .send(GuiEvent::EnrichmentFinished { generation: 3 })
            .unwrap();
        app.drain_events(&ctx);
        assert!(app.enrichment_active);
        event_tx
            .send(GuiEvent::EnrichmentFinished { generation: 4 })
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.enrichment_active);
    }

    #[test]
    fn enrichment_active_clears_on_rescan_start_and_worker_disconnect() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        event_tx
            .send(GuiEvent::EnrichmentStarted { generation: 1 })
            .unwrap();
        app.drain_events(&ctx);
        assert!(app.enrichment_active);

        event_tx.send(GuiEvent::ScanStarted).unwrap();
        app.drain_events(&ctx);
        assert!(
            !app.enrichment_active,
            "a rescan cancels the previous generation's indicator immediately"
        );

        event_tx
            .send(GuiEvent::EnrichmentStarted { generation: 2 })
            .unwrap();
        app.drain_events(&ctx);
        assert!(app.enrichment_active);
        drop(event_tx);
        app.drain_events(&ctx);
        assert!(
            !app.enrichment_active,
            "a dead worker must not leave the 100ms repaint loop running"
        );
    }

    #[test]
    fn apps_loaded_prefetches_startup_once_and_tab_switch_does_not_double_load() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, command_rx) = test_app_with_commands(&ctx);
        app.engine_ready = true;
        app.scanning = true;
        let mut acme = AppEntry::new("app-acme", "Acme", AppSource::Registry);
        acme.install_location = Some(std::path::PathBuf::from(r"C:\Apps\Acme"));
        event_tx
            .send(GuiEvent::AppsLoaded(rbu_core::DiscoveryReport {
                apps: vec![acme],
                failures: Vec::new(),
            }))
            .unwrap();
        app.drain_events(&ctx);
        assert!(app.startup.loading, "AppsLoaded starts the Boot prefetch");
        assert!(matches!(command_rx.try_recv(), Ok(GuiCommand::LoadStartup)));

        // Switching to Startup while the prefetch is in flight must not send a
        // second LoadStartup command.
        app.change_tab(Tab::Startup);
        app.drain_events(&ctx);
        assert!(command_rx.try_recv().is_err());

        let listing = StartupListing {
            entries: vec![
                startup_entry("Acme", r"C:\Apps\Acme\acme.exe", false),
                startup_entry("Acme Tray", r"C:\Apps\Acme\tray.exe", true),
            ],
            failures: Vec::new(),
        };
        event_tx.send(GuiEvent::StartupLoaded(listing)).unwrap();
        app.drain_events(&ctx);
        assert!(!app.startup.loading);
        assert_eq!(
            app.model.startup_presence("app-acme"),
            crate::state::startup::StartupPresence::Enabled(1)
        );

        // Once the listing is loaded, switching tabs does not reload it either.
        app.change_tab(Tab::Applications);
        app.change_tab(Tab::Startup);
        assert!(command_rx.try_recv().is_err());
    }

    #[test]
    fn rescan_relinks_startup_presence_with_the_new_install_owner_index() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        app.engine_ready = true;
        let listing = StartupListing {
            entries: vec![startup_entry("NewApp", r"C:\Apps\NewApp\newapp.exe", true)],
            failures: Vec::new(),
        };
        event_tx.send(GuiEvent::StartupLoaded(listing)).unwrap();
        app.drain_events(&ctx);
        assert_eq!(
            app.model.startup_presence("app-new"),
            crate::state::startup::StartupPresence::None
        );

        let mut new_app = AppEntry::new("app-new", "NewApp", AppSource::Registry);
        new_app.install_location = Some(std::path::PathBuf::from(r"C:\Apps\NewApp"));
        event_tx
            .send(GuiEvent::AppsLoaded(rbu_core::DiscoveryReport {
                apps: vec![new_app],
                failures: Vec::new(),
            }))
            .unwrap();
        app.drain_events(&ctx);
        assert_eq!(
            app.model.startup_presence("app-new"),
            crate::state::startup::StartupPresence::Enabled(1),
            "AppsLoaded rebuilds owners and re-links the already-loaded listing"
        );
    }

    #[test]
    fn window_target_selects_focuses_and_never_uninstalls() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, command_rx) = test_app_with_commands(&ctx);
        let mut acme = AppEntry::new("app-acme", "Acme", AppSource::Registry);
        acme.install_location = Some(std::path::PathBuf::from(r"C:\Apps\Acme"));
        app.model.set_apps(vec![acme]);
        app.target_drag_active = true;
        event_tx
            .send(GuiEvent::WindowTargetResolved {
                result: Ok(crate::worker::ResolvedTarget {
                    app_id: Some("app-acme".to_owned()),
                    exe_path: std::path::PathBuf::from(r"C:\Apps\Acme\acme.exe"),
                    title: "Acme".to_owned(),
                }),
            })
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.target_drag_active);
        assert_eq!(app.tab, Tab::Applications);
        assert_eq!(app.model.focused.as_deref(), Some("app-acme"));
        assert!(app.model.selected.contains("app-acme"));
        assert!(app.scroll_to_focused.is_some());
        assert!(
            command_rx.try_recv().is_err(),
            "a matched window must never auto-uninstall or send a worker command"
        );
    }

    #[test]
    fn window_target_without_match_sets_a_status_error() {
        let ctx = egui::Context::default();
        let (mut app, event_tx) = test_app(&ctx);
        event_tx
            .send(GuiEvent::WindowTargetResolved {
                result: Ok(crate::worker::ResolvedTarget {
                    app_id: None,
                    exe_path: std::path::PathBuf::from(r"C:\Unknown\app.exe"),
                    title: "Unknown".to_owned(),
                }),
            })
            .unwrap();
        app.drain_events(&ctx);
        let status = app.status.as_ref().expect("no match sets a status");
        assert!(status.error);
        assert!(status.text.contains("No installed app matches"));
        assert!(status.text.contains("Unknown"));
    }

    #[test]
    fn dropped_targets_select_all_matches_and_report_unresolved() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, command_rx) = test_app_with_commands(&ctx);
        let mut alpha = AppEntry::new("alpha", "Alpha", AppSource::Registry);
        alpha.install_location = Some(std::path::PathBuf::from(r"C:\Portable\Alpha"));
        let mut beta = AppEntry::new("beta", "Beta", AppSource::Registry);
        beta.install_location = Some(std::path::PathBuf::from(r"C:\Portable\Beta"));
        app.model.set_apps(vec![alpha, beta]);
        event_tx
            .send(GuiEvent::DroppedTargetsResolved {
                app_ids: vec!["alpha".to_owned(), "beta".to_owned()],
                unresolved: vec![r"C:\Missing\broken.lnk (shortcut has no target)".to_owned()],
            })
            .unwrap();
        app.drain_events(&ctx);
        assert_eq!(app.model.focused.as_deref(), Some("alpha"));
        assert!(app.model.selected.contains("alpha"));
        assert!(app.model.selected.contains("beta"));
        let status = app.status.as_ref().expect("multi-match status");
        assert!(
            status.text.contains("2 matching apps") || status.text.contains("2 matching app(s)")
        );
        assert!(status.text.contains("broken.lnk"));
        assert!(
            command_rx.try_recv().is_err(),
            "dropping paths never auto-uninstalls"
        );
    }

    #[test]
    fn portable_folder_event_dedupes_and_updates_the_worker() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, command_rx) = test_app_with_commands(&ctx);
        app.portable_folder_dialog_open = true;
        let folder = std::path::PathBuf::from(r"D:\Portable");
        event_tx
            .send(GuiEvent::PortableFolderPicked(Some(folder.clone())))
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.portable_folder_dialog_open);
        assert_eq!(app.custom_portable_folders, vec![folder.clone()]);
        assert!(app.settings_dirty);
        match command_rx.try_recv() {
            Ok(GuiCommand::UpdatePortableFolders { folders }) => {
                assert_eq!(folders, vec![folder.clone()]);
            }
            _ => panic!("picking a folder must trigger an orphan rescan update"),
        }

        app.portable_folder_dialog_open = true;
        event_tx
            .send(GuiEvent::PortableFolderPicked(Some(folder)))
            .unwrap();
        app.drain_events(&ctx);
        assert_eq!(app.custom_portable_folders.len(), 1);
        assert!(command_rx.try_recv().is_err());

        app.portable_folder_dialog_open = true;
        app.target_drag_active = true;
        event_tx
            .send(GuiEvent::OperationFailed("busy".to_owned()))
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.portable_folder_dialog_open);
        assert!(!app.target_drag_active);
    }

    #[test]
    fn completion_decision_fires_once_for_non_dry_run_and_never_for_dry_run() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, _command_rx) = test_app_with_commands(&ctx);
        app.flash_taskbar = true;
        app.completion_chime = false;

        let started = QueueEvent::Started {
            total: 1,
            dry_run: false,
        };
        assert!(app.completion_decision(&started).is_none());
        let failed_summary = rbu_core::QueueSummary {
            results: vec![rbu_core::QueueResult::new(
                "app",
                "App",
                rbu_core::InstallerType::Unknown,
                rbu_core::QueueItemStatus::Failed,
            )],
            aborted: false,
        };
        let finished = QueueEvent::Finished {
            summary: failed_summary,
        };
        let decision = app
            .completion_decision(&finished)
            .expect("a finished non-dry-run queue should notify");
        assert!(decision.flash);
        assert!(!decision.chime);
        assert!(
            app.completion_decision(&finished).is_none(),
            "the same Finished event must not alert twice"
        );

        let dry_started = QueueEvent::Started {
            total: 1,
            dry_run: true,
        };
        assert!(app.completion_decision(&dry_started).is_none());
        assert!(app.completion_decision(&finished).is_none());
        app.completion_decision(&started);
        assert!(app.completion_decision(&finished).is_some());
        drop(event_tx);
    }

    #[test]
    fn aborted_queue_never_alerts_while_completed_failed_run_still_alerts() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, _command_rx) = test_app_with_commands(&ctx);
        app.flash_taskbar = true;
        app.completion_chime = true;

        let started = QueueEvent::Started {
            total: 1,
            dry_run: false,
        };
        assert!(app.completion_decision(&started).is_none());
        let aborted = QueueEvent::Finished {
            summary: rbu_core::QueueSummary {
                results: vec![rbu_core::QueueResult::new(
                    "app",
                    "App",
                    rbu_core::InstallerType::Unknown,
                    rbu_core::QueueItemStatus::Cancelled,
                )],
                aborted: true,
            },
        };
        assert!(
            app.completion_decision(&aborted).is_none(),
            "a user-aborted queue must neither flash nor chime"
        );

        // The next normal run still alerts, including when some apps failed.
        assert!(app.completion_decision(&started).is_none());
        let finished = QueueEvent::Finished {
            summary: rbu_core::QueueSummary {
                results: vec![rbu_core::QueueResult::new(
                    "app",
                    "App",
                    rbu_core::InstallerType::Unknown,
                    rbu_core::QueueItemStatus::Failed,
                )],
                aborted: false,
            },
        };
        let decision = app
            .completion_decision(&finished)
            .expect("a completed run with partial failures must still alert");
        assert!(decision.flash && decision.chime);
        drop(event_tx);
    }

    #[test]
    fn loaded_preset_opens_review_modal_and_never_auto_starts_uninstall() {
        let ctx = egui::Context::default();
        let (mut app, event_tx, command_rx) = test_app_with_commands(&ctx);
        app.preset_dialog_open = true;
        event_tx
            .send(GuiEvent::PresetLoadFinished(Ok(Some((
                rbu_core::RbulPreset {
                    version: 1,
                    name: Some("Demo".into()),
                    filters: rbu_core::PresetFilters::default(),
                    apps: vec![rbu_core::PresetApp {
                        id: "app".into(),
                        name: "App".into(),
                        publisher: None,
                        source: None,
                    }],
                },
                rbu_core::PresetResolution {
                    explicit: vec![0],
                    matched: Vec::new(),
                    missing: Vec::new(),
                    ambiguous: Vec::new(),
                    selected: vec![0],
                },
            )))))
            .unwrap();
        app.drain_events(&ctx);
        assert!(!app.preset_dialog_open);
        assert!(app.preset_modal.open);
        assert!(
            !app.wizard.open,
            "loading a preset must never start uninstalling"
        );
        assert!(command_rx.try_recv().is_err());
    }

    #[test]
    fn first_run_onboarding_escape_marks_completed_and_dirty() {
        let ctx = egui::Context::default();
        let mut applied_theme = None;
        let mut applied_dark = None;
        crate::theme::install_fonts(&ctx);
        crate::theme::apply(
            &ctx,
            crate::state::settings::ThemeSetting::Light,
            &mut applied_theme,
            &mut applied_dark,
        );
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let (mut app, _event_tx, _command_rx) = test_app_with_commands(&ctx);
        app.onboarding_completed = false;
        app.settings_dirty = false;
        for events in [
            Vec::new(),
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: Some(egui::Key::Escape),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        ] {
            let _ = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 720.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| app.show_overlays(ui.ctx()),
            );
        }
        assert!(app.onboarding_completed);
        assert!(app.settings_dirty);
    }

    fn run_app_frame(
        ctx: &egui::Context,
        app: &mut RbuApp,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 800.0),
                )),
                events,
                ..Default::default()
            },
            |ui| app.draw(ui),
        )
    }

    fn context_menu_app(
        ctx: &egui::Context,
    ) -> (
        RbuApp,
        std::sync::mpsc::Sender<GuiEvent>,
        std::sync::mpsc::Receiver<GuiCommand>,
    ) {
        crate::theme::install_fonts(ctx);
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let (mut app, event_tx, command_rx) = test_app_with_commands(ctx);
        app.theme = ThemeSetting::Light;
        app.engine_ready = true;
        app.apps_loaded = true;
        app.tab = Tab::Applications;
        app.model.set_apps(vec![
            AppEntry::new("alpha", "Alpha", AppSource::Registry),
            AppEntry::new("beta", "Beta", AppSource::Registry),
        ]);
        (app, event_tx, command_rx)
    }

    fn painted_text_center(output: &egui::FullOutput, label: &str) -> egui::Pos2 {
        let painted = crate::test_support::texts(&output.shapes);
        painted
            .iter()
            .find(|(text, _)| text == label)
            .map(|(_, rect)| rect.center())
            .unwrap_or_else(|| {
                panic!(
                    "missing painted text {label:?}; got {:?}",
                    painted
                        .iter()
                        .map(|(text, _)| text.as_str())
                        .collect::<Vec<_>>()
                )
            })
    }

    fn click_at(
        ctx: &egui::Context,
        app: &mut RbuApp,
        pos: egui::Pos2,
        button: egui::PointerButton,
    ) -> egui::FullOutput {
        let _ = run_app_frame(ctx, app, vec![egui::Event::PointerMoved(pos)]);
        let _ = run_app_frame(
            ctx,
            app,
            vec![egui::Event::PointerButton {
                pos,
                button,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        run_app_frame(
            ctx,
            app,
            vec![egui::Event::PointerButton {
                pos,
                button,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
        )
    }

    #[test]
    fn first_secondary_click_opens_row_context_menu_without_opening_inspector() {
        let ctx = egui::Context::default();
        let (mut app, _event_tx, _command_rx) = context_menu_app(&ctx);
        app.model.toggle_selection("alpha");
        app.model.toggle_selection("beta");

        let initial = run_app_frame(&ctx, &mut app, Vec::new());
        assert!(app.model.focused.is_none());
        assert!(app.inspector_last_app.is_none());
        let row = painted_text_center(&initial, "Alpha");

        let _ = click_at(&ctx, &mut app, row, egui::PointerButton::Secondary);
        let opened_frame = run_app_frame(&ctx, &mut app, Vec::new());
        let opened = crate::test_support::texts(&opened_frame.shapes);
        assert!(
            opened.iter().any(|(text, _)| text == "Show details"),
            "first right-click must render the context menu: {opened:?}"
        );
        assert!(
            opened.iter().any(|(text, _)| text == "Uninstall"),
            "first right-click menu must include Uninstall: {opened:?}"
        );
        assert!(
            opened.iter().all(|(text, _)| text != "Unknown publisher"),
            "context menu must not paint the Inspector drawer"
        );
        assert!(
            app.model.focused.is_none(),
            "right-click must not focus a row or open the Inspector"
        );
        assert!(app.inspector_last_app.is_none());
        assert_eq!(
            app.model.selected.len(),
            2,
            "right-clicking an already-selected row must keep the multi-selection"
        );

        let next = run_app_frame(&ctx, &mut app, Vec::new());
        let stayed_open = crate::test_support::texts(&next.shapes);
        assert!(
            stayed_open.iter().any(|(text, _)| text == "Show details"),
            "context menu must stay open on the following frame: {stayed_open:?}"
        );
        assert!(
            stayed_open.iter().any(|(text, _)| text == "Uninstall"),
            "context menu items must survive the following frame"
        );
        assert!(
            stayed_open
                .iter()
                .all(|(text, _)| text != "Unknown publisher"),
            "the Inspector must remain closed after the menu settles"
        );
        assert!(app.model.focused.is_none());
        assert!(app.inspector_last_app.is_none());
    }

    #[test]
    fn context_menu_tag_safe_updates_sidebar_without_inspector_and_show_details_opens_it() {
        use crate::state::filters::AppTag;

        let ctx = egui::Context::default();
        let (mut app, _event_tx, _command_rx) = context_menu_app(&ctx);
        let settled = run_app_frame(&ctx, &mut app, Vec::new());
        let initial = crate::test_support::texts(&settled.shapes);
        assert!(
            initial.iter().any(|(text, _)| text == "Safe 0"),
            "sidebar must start with no Safe apps: {initial:?}"
        );
        let row = painted_text_center(&settled, "Alpha");

        let _ = click_at(&ctx, &mut app, row, egui::PointerButton::Secondary);
        let opened = run_app_frame(&ctx, &mut app, Vec::new());
        let tag = painted_text_center(&opened, "Tag");
        let tag_clicked = click_at(&ctx, &mut app, tag, egui::PointerButton::Primary);
        let submenu = run_app_frame(&ctx, &mut app, Vec::new());
        let _ = tag_clicked;
        let submenu_painted = crate::test_support::texts(&submenu.shapes);
        for item in ["Safe", "Bloatware", "Caution", "Clear tag"] {
            assert!(
                submenu_painted.iter().any(|(text, _)| text == item),
                "Tag submenu missing {item:?}: {submenu_painted:?}"
            );
        }
        let safe = painted_text_center(&submenu, "Safe");

        let _ = click_at(&ctx, &mut app, safe, egui::PointerButton::Primary);
        let after_tag = run_app_frame(&ctx, &mut app, Vec::new());
        assert!(
            app.model.tags_for("alpha").contains(&AppTag::Safe),
            "clicking Safe must tag the app"
        );
        assert!(
            app.snapshot()
                .app_tags
                .get("alpha")
                .is_some_and(|tags| tags.contains(&AppTag::Safe)),
            "the tag must be in the persisted snapshot"
        );
        assert!(app.settings_dirty, "adding a tag must request persistence");
        assert!(app.model.focused.is_none());
        assert!(app.inspector_last_app.is_none());
        let tagged = crate::test_support::texts(&after_tag.shapes);
        assert!(
            tagged.iter().any(|(text, _)| text == "Safe 1"),
            "sidebar Safe count must update on the next frame: {tagged:?}"
        );
        assert!(
            tagged.iter().all(|(text, _)| text != "Unknown publisher"),
            "tagging from the context menu must not open the Inspector"
        );

        let row = painted_text_center(&after_tag, "Alpha");
        let _ = click_at(&ctx, &mut app, row, egui::PointerButton::Secondary);
        let reopened = run_app_frame(&ctx, &mut app, Vec::new());
        let show_details = painted_text_center(&reopened, "Show details");
        let _ = click_at(&ctx, &mut app, show_details, egui::PointerButton::Primary);
        let inspector = run_app_frame(&ctx, &mut app, Vec::new());
        assert_eq!(app.model.focused.as_deref(), Some("alpha"));
        assert_eq!(app.inspector_last_app.as_deref(), Some("alpha"));
        let inspector_painted = crate::test_support::texts(&inspector.shapes);
        assert!(
            inspector_painted
                .iter()
                .any(|(text, _)| text == "Unknown publisher"),
            "Show details must paint the Inspector: {inspector_painted:?}"
        );

        let beta = painted_text_center(&inspector, "Beta");
        let _ = click_at(&ctx, &mut app, beta, egui::PointerButton::Secondary);
        let with_inspector = run_app_frame(&ctx, &mut app, Vec::new());
        let with_inspector_texts = crate::test_support::texts(&with_inspector.shapes);
        assert!(
            with_inspector_texts
                .iter()
                .any(|(text, _)| text == "Show details"),
            "right-click must open the menu while the Inspector is already open"
        );
        assert_eq!(
            app.model.focused.as_deref(),
            Some("alpha"),
            "right-click must not replace the open Inspector target"
        );
        let settled_with_inspector = run_app_frame(&ctx, &mut app, Vec::new());
        let settled_texts = crate::test_support::texts(&settled_with_inspector.shapes);
        assert!(
            settled_texts.iter().any(|(text, _)| text == "Show details"),
            "menu must stay open when the Inspector is already open"
        );
        assert!(settled_texts
            .iter()
            .any(|(text, _)| text == "Unknown publisher"));
    }
}
