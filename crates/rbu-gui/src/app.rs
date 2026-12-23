use std::collections::BTreeSet;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use egui::{Key, Modifiers};
use rbu_core::ProviderFailure;

use crate::persist::PersistService;
use crate::state::dead_registry::{DeadRegistryState, DeadRegistryTarget};
use crate::state::export::ExportState;
use crate::state::grouping::FlatRowsCache;
use crate::state::history::{now_seconds, RemovalOutcome, UninstallHistory, UninstallHistoryEntry};
use crate::state::restart::{self, RestartState, WizardResume};
use crate::state::settings::{
    PersistedState, SearchEngine, Tab, ThemeSetting, TreemapScale, WindowPlacement,
};
use crate::state::sort::source_label;
use crate::state::table_prefs::{ColumnVisibility, GroupBy, HoverSync};
use crate::state::tools::ToolsState;
use crate::state::view_model::{format_size, AppListModel};
use crate::state::wizard::{UninstallMode, WizardOptions, WizardPreferences, WizardState};
use crate::theme;
use crate::ui;
use crate::ui::chrome::WindowAction;
use crate::ui::history::HistoryUiState;
use crate::ui::notes::NoteEditor;
use crate::ui::startup::StartupUiState;
use crate::ui::table::{RowAction, ScrollRequest};
use crate::ui::update::UpdateUiState;
use crate::update::{self, UpdateInfo};
use crate::worker::icons::{IconCache, IconService};
use crate::worker::{self, GuiCommand, GuiEvent};

struct StatusMessage {
    text: String,
    error: bool,
    at: Instant,
}

pub struct RbuApp {
    model: AppListModel,
    theme: ThemeSetting,
    /// Theme chosen in the UI and applied at the start of the next frame.
    pending_theme: Option<ThemeSetting>,
    search_engine: SearchEngine,
    tab: Tab,
    pending_restore: Option<RestartState>,
    command_tx: Sender<GuiCommand>,
    event_rx: Receiver<GuiEvent>,
    icons: IconCache,
    icon_service: IconService,
    update_rx: Receiver<update::UpdateCheck>,
    update: Option<UpdateInfo>,
    update_ui: UpdateUiState,
    app_icon: egui::TextureHandle,
    persist: Option<PersistService>,
    /// Completed removals, loaded beside `gui-state.json` once the worker reports its path.
    history: Option<UninstallHistory>,
    history_ui: HistoryUiState,
    settings_dirty: bool,
    applied_theme: Option<ThemeSetting>,
    applied_dark: Option<bool>,
    scanning: bool,
    engine_ready: bool,
    elevated: bool,
    warnings: Vec<String>,
    provider_failures: Vec<ProviderFailure>,
    status: Option<StatusMessage>,
    startup: StartupUiState,
    wizard: WizardState,
    tools: ToolsState,
    selected_popover: ui::selected_popover::SelectedPopoverState,
    /// "Export selected apps" dialog and its last result.
    export: ExportState,
    dead_registry: DeadRegistryState,
    apps_loaded: bool,
    note_editor: Option<NoteEditor>,
    /// Draft text for the Inspector's custom quiet-flags field.
    quiet_edit: ui::inspector::QuietEdit,
    search_id: egui::Id,
    focus_search: bool,
    show_treemap: bool,
    treemap_scale: TreemapScale,
    treemap_hide_games: bool,
    /// The four saved wizard defaults the Tools ▾ Settings rows edit.
    wizard_prefs: WizardPreferences,
    /// Phase 1 shell state: sidebar width/collapse, persisted Inspector width,
    /// classic row tint, Settings modal visibility, and the closing Inspector's
    /// cached app id so its slide-out animation can finish.
    sidebar_width: f32,
    sidebar_collapsed: bool,
    inspector_width: f32,
    classic_bcu_row_tint: bool,
    custom_portable_folders: Vec<std::path::PathBuf>,
    settings_modal_open: bool,
    inspector_last_app: Option<String>,
    treemap_height: f32,
    /// Last rendered footprint panel height (layout-only, never persisted).
    /// Lets the panel hand egui the exact target height for one frame after a
    /// collapsed/expanded snap before re-enabling its resize handle.
    treemap_panel_height: f32,
    group_by: GroupBy,
    collapsed_groups: BTreeSet<String>,
    column_visibility: ColumnVisibility,
    hover_sync: HoverSync,
    /// Revision-keyed flattened table rows shared by painting and navigation.
    flat_rows: FlatRowsCache,
    /// Background enrichment is streaming certificate/size results for the
    /// current generation; drives the thin table progress indicator.
    enrichment_active: bool,
    enrichment_generation: u64,
    treemap: ui::treemap::TreemapCache,
    /// One-shot request to scroll the table to this app id.
    scroll_to_focused: Option<ScrollRequest>,
    /// Last reported window rectangle; `maximized` mirrors the live state while the
    /// coordinates keep the last non-maximized geometry.
    window: Option<WindowPlacement>,
    /// When the live rectangle last changed, so saves stay debounced.
    window_dirty_at: Option<Instant>,
    /// Target Window crosshair armed (click-to-arm or an unfinished drag).
    target_drag_active: bool,
    /// A native folder picker is open on the worker for portable folders.
    portable_folder_dialog_open: bool,
    parallel_non_msi: usize,
    pre_uninstall_command: String,
    post_uninstall_command: String,
    flash_taskbar: bool,
    completion_chime: bool,
    onboarding_completed: bool,
    onboarding: ui::onboarding::OnboardingState,
    preset_modal: ui::presets_modal::PresetModalState,
    /// A native `.rbul` save/load dialog is open on the worker.
    preset_dialog_open: bool,
    /// Last observed RBU top-level window handle for taskbar completion flash.
    window_handle: isize,
    /// Whether the current/last queue was a dry run (from its Started event).
    queue_dry_run: bool,
    /// Guards the once-per-finished-queue completion cue.
    completion_notified: bool,
}

/// The persisted UI state, applied before the first frame so the worker's
/// later `Ready` event never has to overwrite (and possibly revert) it.
struct SavedUiState {
    model: AppListModel,
    theme: ThemeSetting,
    search_engine: SearchEngine,
    tab: Tab,
    show_treemap: bool,
    treemap_scale: TreemapScale,
    treemap_hide_games: bool,
    wizard_prefs: WizardPreferences,
    sidebar_width: f32,
    sidebar_collapsed: bool,
    inspector_width: f32,
    classic_bcu_row_tint: bool,
    custom_portable_folders: Vec<std::path::PathBuf>,
    treemap_height: f32,
    group_by: GroupBy,
    collapsed_groups: BTreeSet<String>,
    column_visibility: ColumnVisibility,
    parallel_non_msi: usize,
    pre_uninstall_command: String,
    post_uninstall_command: String,
    flash_taskbar: bool,
    completion_chime: bool,
    onboarding_completed: bool,
}

impl SavedUiState {
    fn from_persisted(mut state: PersistedState) -> Self {
        state.sanitize_layout();
        let wizard_prefs = WizardPreferences::from_persisted(&state);
        let PersistedState {
            theme,
            search_engine,
            last_tab,
            show_treemap,
            treemap_scale,
            treemap_hide_games,
            filters,
            sort,
            notes,
            hidden_app_ids,
            protected_ids,
            quiet_overrides,
            sidebar_width,
            sidebar_collapsed,
            inspector_width,
            classic_bcu_row_tint,
            custom_portable_folders,
            treemap_height,
            group_by,
            collapsed_groups,
            column_visibility,
            parallel_non_msi,
            pre_uninstall_command,
            post_uninstall_command,
            flash_taskbar,
            completion_chime,
            onboarding_completed,
            app_tags,
            ..
        } = state;
        let mut model = AppListModel::default();
        model.filters = filters;
        model.sort = sort;
        model.load_notes(notes);
        model.show_hidden = last_tab == Tab::Hidden;
        model.set_hidden(hidden_app_ids);
        model.set_protected(protected_ids);
        model.set_quiet_overrides(quiet_overrides);
        model.load_tags(app_tags);
        model.recompute();
        Self {
            model,
            theme,
            search_engine,
            tab: last_tab,
            show_treemap,
            treemap_scale,
            treemap_hide_games,
            wizard_prefs,
            sidebar_width,
            sidebar_collapsed,
            inspector_width,
            classic_bcu_row_tint,
            custom_portable_folders,
            treemap_height,
            group_by,
            collapsed_groups,
            column_visibility,
            parallel_non_msi,
            pre_uninstall_command,
            post_uninstall_command,
            flash_taskbar,
            completion_chime,
            onboarding_completed,
        }
    }
}

impl RbuApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        restore: Option<RestartState>,
        window: Option<WindowPlacement>,
        state: PersistedState,
    ) -> Self {
        let saved = SavedUiState::from_persisted(state);
        theme::install_fonts(&cc.egui_ctx);
        let (command_tx, event_rx) = worker::spawn(cc.egui_ctx.clone());
        let icon_service = IconService::spawn(cc.egui_ctx.clone());
        let update_rx = update::spawn_check(cc.egui_ctx.clone());
        let app_icon = {
            let data =
                eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/rbu-64.png"))
                    .expect("bundled UI icon is a valid PNG");
            cc.egui_ctx.load_texture(
                "app-icon",
                egui::ColorImage::from_rgba_unmultiplied(
                    [data.width as usize, data.height as usize],
                    &data.rgba,
                ),
                egui::TextureOptions {
                    wrap_mode: egui::TextureWrapMode::ClampToEdge,
                    mipmap_mode: Some(egui::TextureFilter::Linear),
                    ..egui::TextureOptions::LINEAR
                },
            )
        };
        let mut app = Self {
            model: saved.model,
            theme: saved.theme,
            pending_theme: None,
            search_engine: saved.search_engine,
            tab: saved.tab,
            pending_restore: restore,
            command_tx,
            event_rx,
            icons: IconCache::default(),
            icon_service,
            update_rx,
            update: None,
            update_ui: UpdateUiState::default(),
            app_icon,
            persist: None,
            history: None,
            history_ui: HistoryUiState::default(),
            settings_dirty: false,
            applied_theme: None,
            applied_dark: None,
            scanning: false,
            engine_ready: false,
            elevated: false,
            warnings: Vec::new(),
            provider_failures: Vec::new(),
            status: None,
            startup: StartupUiState::default(),
            wizard: WizardState::default(),
            tools: ToolsState::default(),
            selected_popover: ui::selected_popover::SelectedPopoverState::default(),
            export: ExportState::default(),
            dead_registry: DeadRegistryState::default(),
            apps_loaded: false,
            note_editor: None,
            quiet_edit: ui::inspector::QuietEdit::default(),
            search_id: egui::Id::new("rbu-app-search"),
            focus_search: false,
            show_treemap: saved.show_treemap,
            treemap_scale: saved.treemap_scale,
            treemap_hide_games: saved.treemap_hide_games,
            wizard_prefs: saved.wizard_prefs,
            sidebar_width: saved.sidebar_width,
            sidebar_collapsed: saved.sidebar_collapsed,
            inspector_width: saved.inspector_width,
            classic_bcu_row_tint: saved.classic_bcu_row_tint,
            custom_portable_folders: saved.custom_portable_folders,
            settings_modal_open: false,
            inspector_last_app: None,
            treemap_height: saved.treemap_height,
            treemap_panel_height: 0.0,
            group_by: saved.group_by,
            collapsed_groups: saved.collapsed_groups,
            column_visibility: saved.column_visibility,
            hover_sync: HoverSync::default(),
            flat_rows: FlatRowsCache::default(),
            enrichment_active: false,
            enrichment_generation: 0,
            treemap: ui::treemap::TreemapCache::default(),
            scroll_to_focused: None,
            window,
            window_dirty_at: None,
            target_drag_active: false,
            portable_folder_dialog_open: false,
            parallel_non_msi: saved.parallel_non_msi,
            pre_uninstall_command: saved.pre_uninstall_command,
            post_uninstall_command: saved.post_uninstall_command,
            flash_taskbar: saved.flash_taskbar,
            completion_chime: saved.completion_chime,
            onboarding_completed: saved.onboarding_completed,
            onboarding: ui::onboarding::OnboardingState::default(),
            preset_modal: ui::presets_modal::PresetModalState::default(),
            preset_dialog_open: false,
            window_handle: 0,
            queue_dry_run: false,
            completion_notified: false,
        };
        if let Some(note) = update::take_swap_note() {
            app.warnings.push(note);
        }
        app
    }

    fn set_status(&mut self, text: impl Into<String>) {
        self.status = Some(StatusMessage {
            text: text.into(),
            error: false,
            at: Instant::now(),
        });
    }

    fn set_error(&mut self, text: impl Into<String>) {
        self.status = Some(StatusMessage {
            text: text.into(),
            error: true,
            at: Instant::now(),
        });
    }

    /// Starts an application rescan, rolling the busy flag back if the worker
    /// channel is gone so idle frames are not scheduled forever.
    fn request_rescan(&mut self) {
        self.scanning = true;
        if self.command_tx.send(GuiCommand::Rescan).is_err() {
            self.scanning = false;
            self.set_error("The engine worker is not running.");
        }
    }

    /// Starts a startup-list load with the same rollback as [`Self::request_rescan`].
    fn request_startup_load(&mut self) {
        // A prefetch after AppsLoaded and the Startup-tab switch must not queue
        // a second LoadStartup while the first is still in flight.
        if self.startup.loading {
            return;
        }
        self.startup.loading = true;
        if self.command_tx.send(GuiCommand::LoadStartup).is_err() {
            self.startup.loading = false;
            self.set_error("The engine worker is not running.");
        }
    }

    /// Rebuild the cached flattened table rows only when the model revision,
    /// grouping mode or collapsed set changed since the last frame/action.
    pub(super) fn refresh_flat_rows(&mut self) {
        let model = &self.model;
        self.flat_rows.refresh(
            model.revision,
            &model.apps,
            &model.filtered_indices,
            self.group_by,
            &self.collapsed_groups,
        );
    }

    /// Starting options for a new uninstall run: the four persisted preferences
    /// seed the Options and Safety cards.
    fn wizard_options(&self) -> WizardOptions {
        let mut options = self.wizard_prefs.options();
        // The run captures the current overrides: a new session must apply the
        // flags the Inspector shows, not only the four saved toggles.
        options.quiet_overrides = self.model.quiet_overrides.clone();
        options.parallel_non_msi = self.parallel_non_msi.clamp(1, 4);
        options.pre_uninstall_command = self.pre_uninstall_command.clone();
        options.post_uninstall_command = self.post_uninstall_command.clone();
        options
    }

    /// Applies a queued reboot-scheduling promotion to the recorded history.
    ///
    /// Consumes the wizard's pending update only once history is loaded, so
    /// an update queued before the worker reported its path is not dropped.
    fn apply_pending_reboot_history_update(&mut self) {
        if self.history.is_none() {
            return;
        }
        let Some((timestamp, display_names)) = self.wizard.pending_reboot_history_update().cloned()
        else {
            return;
        };
        let result = self
            .history
            .as_mut()
            .expect("checked above")
            .mark_reboot_scheduled(timestamp, &display_names);
        match result {
            Ok(changed) => {
                self.wizard.clear_reboot_history_update();
                if changed > 0 {
                    self.history_ui.invalidate_view();
                    // The outcome changed on disk; ask the worker for a fresh
                    // snapshot so an earlier in-flight load cannot win later.
                    let _ = self.command_tx.send(GuiCommand::LoadHistory);
                }
            }
            Err(error) => self.set_error(format!("Could not save uninstall history: {error}")),
        }
    }
}

mod actions;
mod bottom_bar;
mod events;
mod overlays;
mod persist;
mod shortcuts;
mod top_bar;
mod views;

#[cfg(test)]
use bottom_bar::startup_summary;
#[cfg(test)]
use top_bar::{
    compact_top_bar, top_bar_budget, top_bar_density, TopBarDensity, FULL_TOP_BAR_WIDTH,
    TIGHT_TOP_BAR_WIDTH,
};

impl RbuApp {
    pub(crate) fn draw(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        if let Some(next) = self.pending_theme.take() {
            if next != self.theme {
                self.theme = next;
                self.settings_dirty = true;
            }
        }
        let closing = ctx.input(|input| input.viewport().close_requested());
        self.drain_events(&ctx);
        self.handle_dropped_files(&ctx);
        self.record_wizard_history();
        self.apply_pending_reboot_history_update();
        self.sync_hidden_view();
        self.drain_icon_results(&ctx);
        while let Ok(check) = self.update_rx.try_recv() {
            match check {
                update::UpdateCheck::Available(info) => self.update = Some(info),
                update::UpdateCheck::Failed(message) => {
                    tracing::warn!("update check failed: {message}");
                    self.set_error(format!("Update check failed: {message}"));
                    self.warnings
                        .push(format!("RBU could not check for updates: {message}."));
                }
            }
        }
        theme::apply_to_frame(
            ui,
            self.theme,
            &mut self.applied_theme,
            &mut self.applied_dark,
        );
        self.handle_shortcuts(&ctx);
        ui::chrome::resize_edges(&ctx);
        self.track_window(&ctx);
        self.top_bar(ui);
        self.bottom_bar(ui);
        let has_sized = self.tab == Tab::Applications && self.model.has_sized();
        if has_sized && !self.wizard.open {
            self.footprint(ui);
        }
        if !self.wizard.open
            && (self.tab == Tab::Applications
                || (self.tab == Tab::Hidden && self.model.hidden_count() > 0))
        {
            self.sidebar(ui);
        }
        if matches!(self.tab, Tab::Applications | Tab::Hidden) && !self.wizard.open {
            self.inspector_panel(ui);
        }
        if self.tab == Tab::Startup && !self.wizard.open {
            self.startup_inspector_panel(ui);
        }
        let tokens = *theme::tokens(ui);
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(tokens.canvas)
                    .inner_margin(egui::Margin::symmetric(12, 10)),
            )
            .show(ui, |ui| self.central(ui));

        if self.wizard.should_rescan() {
            self.wizard.did_execute_apps = false;
            if !self.scanning {
                self.request_rescan();
            }
        }

        self.show_overlays(&ctx);

        // Closing the wizard happens inside this frame; record it before the
        // frame ends so a quick window close cannot drop the entry.
        self.record_wizard_history();
        if closing && self.window_dirty_at.is_some() {
            // Skip the debounce: the frame after this one may never come.
            self.settings_dirty = true;
        }
        self.flush_persist(closing);

        if self.scanning
            || (self.wizard.is_active() && self.wizard.is_busy())
            || self.startup.loading
            || self.startup.busy
            || self.enrichment_active
        {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

impl eframe::App for RbuApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // The close frame normally flushes, but an exit path that never sees one
        // must still persist whatever the last frame changed.
        self.flush_persist(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top_bar_goes_compact_below_1180() {
        assert!(compact_top_bar(960.0));
        assert!(compact_top_bar(1179.9));
        assert!(!compact_top_bar(1180.0));
    }

    #[test]
    fn startup_summary_leads_with_shown_rows_only_when_filtered() {
        // Unfiltered keeps the documented total.
        assert_eq!(
            startup_summary(50, 50, 44, false),
            "44 enabled · 50 startup items"
        );
        // Filtered leads with what survived the chips and search.
        assert_eq!(
            startup_summary(12, 50, 44, true),
            "12 shown / 50 startup items · 44 enabled"
        );
        // A filtered view that matches nothing still states the totals.
        assert_eq!(
            startup_summary(0, 50, 44, true),
            "0 shown / 50 startup items · 44 enabled"
        );
    }

    #[test]
    fn minimum_window_width_uses_the_tight_bar() {
        assert_eq!(top_bar_density(960.0), TopBarDensity::Tight);
        assert_eq!(top_bar_density(1079.9), TopBarDensity::Tight);
        assert_eq!(top_bar_density(1080.0), TopBarDensity::Compact);
        assert_eq!(top_bar_density(1180.0), TopBarDensity::Full);
    }

    #[test]
    fn hidden_tab_fits_every_density_budget() {
        // Applications | Startup | Hidden · N plus the full right group at 960px.
        assert!(
            top_bar_budget(TopBarDensity::Tight) <= 960.0,
            "tight bar needs {:.0}px",
            top_bar_budget(TopBarDensity::Tight)
        );
        assert!(
            top_bar_budget(TopBarDensity::Compact) <= TIGHT_TOP_BAR_WIDTH,
            "compact bar needs {:.0}px",
            top_bar_budget(TopBarDensity::Compact)
        );
        assert!(
            top_bar_budget(TopBarDensity::Full) <= FULL_TOP_BAR_WIDTH,
            "full bar needs {:.0}px",
            top_bar_budget(TopBarDensity::Full)
        );
    }

    #[test]
    fn saved_ui_state_applies_persisted_state_on_frame_zero() {
        use crate::state::filters::Filters;
        use crate::state::sort::{SortKey, SortSpec};
        use std::collections::{BTreeMap, BTreeSet};

        let state = PersistedState {
            theme: ThemeSetting::Dark,
            search_engine: SearchEngine::Brave,
            last_tab: Tab::Startup,
            filters: Filters {
                unsigned_only: true,
                ..Filters::default()
            },
            sort: SortSpec {
                key: SortKey::Certificate,
                ascending: true,
            },
            show_treemap: false,
            treemap_scale: TreemapScale::Balanced,
            treemap_hide_games: true,
            create_restore_point: false,
            kill_locking: true,
            quiet: false,
            backup_registry: false,
            notes: BTreeMap::from([("app-1".to_owned(), "keep".to_owned())]),
            hidden_app_ids: BTreeSet::from(["hidden-1".to_owned()]),
            protected_ids: BTreeSet::from(["protected-1".to_owned()]),
            quiet_overrides: BTreeMap::from([("app-2".to_owned(), "/quiet".to_owned())]),
            treemap_height: 240.0,
            group_by: GroupBy::Source,
            collapsed_groups: BTreeSet::from(["source:registry".to_owned()]),
            column_visibility: ColumnVisibility {
                boot: false,
                quiet: false,
                ..ColumnVisibility::default()
            },
            ..PersistedState::default()
        };

        let saved = SavedUiState::from_persisted(state);

        assert_eq!(saved.theme, ThemeSetting::Dark);
        assert_eq!(saved.search_engine, SearchEngine::Brave);
        assert_eq!(saved.tab, Tab::Startup);
        assert!(saved.model.filters.unsigned_only);
        assert_eq!(saved.model.sort.key, SortKey::Certificate);
        assert!(saved.model.sort.ascending);
        assert!(!saved.show_treemap);
        assert_eq!(saved.treemap_scale, TreemapScale::Balanced);
        assert!(saved.treemap_hide_games);
        assert_eq!(
            saved.wizard_prefs,
            WizardPreferences {
                quiet: false,
                kill_locking: true,
                restore_point: false,
                backup_registry: false,
            }
        );
        assert_eq!(
            saved.model.notes.get("app-1").map(String::as_str),
            Some("keep")
        );
        assert!(saved.model.is_hidden("hidden-1"));
        assert!(saved.model.is_protected("protected-1"));
        assert_eq!(saved.model.quiet_override_for("app-2"), Some("/quiet"));
        assert!(!saved.model.show_hidden);
        assert_eq!(saved.treemap_height, 240.0);
        assert_eq!(saved.group_by, GroupBy::Source);
        assert_eq!(
            saved.collapsed_groups,
            BTreeSet::from(["source:registry".to_owned()])
        );
        assert!(!saved.column_visibility.boot);
        assert!(saved.column_visibility.publisher);
    }
}
