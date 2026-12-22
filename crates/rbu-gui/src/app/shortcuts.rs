//! Keyboard: the shortcut gate, global shortcuts, and table navigation.

use super::*;

impl RbuApp {
    pub(super) fn modal_open(&self) -> bool {
        !self.onboarding_completed
            || self.wizard.open
            || self.wizard.consent.is_some()
            || self.note_editor.is_some()
            || !self.startup.delete_targets.is_empty()
            || self.dead_registry.open
            || self.update_ui.open
            || self.history_ui.open
            || self.export.open
            || self.settings_modal_open
            || self.preset_modal.open
            || self.preset_dialog_open
            || self.tools.modal_open()
            || self.selected_popover.is_open()
    }

    /// Whether the table may act on keys this frame.
    ///
    /// See [`crate::state::table_nav::table_keys_available`]: no modal/wizard or
    /// popup, and no widget owning the keyboard (search field, note editor, a
    /// Tab-focused control).
    pub(super) fn table_keys_available(&self, ctx: &egui::Context) -> bool {
        crate::state::table_nav::table_keys_available(ctx, self.modal_open())
    }

    pub(super) fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if self.modal_open() {
            self.target_drag_active = false;
            return;
        }

        // Target Window owns Esc/Space while armed, before any global shortcut
        // or table navigation runs. Esc cancels immediately without a command.
        if self.target_drag_active {
            if ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape)) {
                self.target_drag_active = false;
                self.set_status("Target Window cancelled");
                return;
            }
            if ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Space)) {
                self.capture_window_target();
                return;
            }
        }

        if ctx.input_mut(|input| input.consume_key(Modifiers::CTRL, Key::F)) {
            // Ctrl+F searches the tab in front of the user. Applications and
            // Hidden share one command bar, so Hidden must not switch tabs.
            if self.tab == Tab::Startup {
                self.startup.focus_search = true;
            } else {
                // The Applications/Hidden search lives in the collapsible
                // sidebar: Ctrl+F brings it back before focusing the field.
                if self.sidebar_collapsed {
                    self.sidebar_collapsed = false;
                    self.settings_dirty = true;
                }
                self.focus_search = true;
            }
        }

        if ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::F5)) {
            match self.tab {
                Tab::Startup => {
                    if !self.startup.busy {
                        self.request_startup_load();
                    }
                }
                Tab::Applications | Tab::Hidden => {
                    if !self.scanning {
                        self.request_rescan();
                    }
                }
            }
        }

        if !self.table_keys_available(ctx) {
            return;
        }
        self.table_keys(ctx);
    }

    /// Row navigation and selection for the table in front of the user.
    ///
    /// `Up`/`Down` step the visible rows and request a one-shot minimum scroll;
    /// `Space` toggles the focused row's selection checkbox; `Ctrl+A` selects
    /// every shown row; `Delete` keeps its tab-specific meaning. On Startup the
    /// keyboard never mutates Windows startup state: the status cell and the
    /// Inspector own enable/disable, so a stray keypress is harmless.
    pub(super) fn table_keys(&mut self, ctx: &egui::Context) {
        match self.tab {
            Tab::Startup => crate::ui::startup::handle_keys(&mut self.startup, ctx, self.elevated),
            Tab::Applications | Tab::Hidden => {
                if ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::ArrowDown)) {
                    let leaves = self.visible_leaf_indices();
                    if let Some(id) = self.model.step_focus_in(&leaves, 1) {
                        // `None` alignment: only scroll a row that is off screen, so
                        // a keyboard walk never re-centers the table.
                        self.scroll_to_focused = Some(ScrollRequest::minimal(id));
                    }
                }
                if ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::ArrowUp)) {
                    let leaves = self.visible_leaf_indices();
                    if let Some(id) = self.model.step_focus_in(&leaves, -1) {
                        self.scroll_to_focused = Some(ScrollRequest::minimal(id));
                    }
                }
                if let Some(id) = self.model.focused.clone() {
                    if ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Space)) {
                        // Only leaf rows currently visible (not inside a collapsed
                        // group) can be toggled from the keyboard.
                        let visible = self.visible_leaf_indices().iter().any(|index| {
                            self.model.apps.get(*index).is_some_and(|app| app.id == id)
                        });
                        if visible {
                            self.model.toggle_selection(&id);
                        }
                    }
                }
                // Select-all covers both list tabs; the Hidden view has its own
                // bulk Unhide action. Delete stays Applications-only: the Hidden
                // tab is a management view and never offers an uninstall.
                if ctx.input_mut(|input| input.consume_key(Modifiers::CTRL, Key::A)) {
                    self.model.toggle_select_all_filtered();
                }
                if self.tab != Tab::Applications || self.scanning {
                    return;
                }
                if !self.model.selected.is_empty()
                    && ctx.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Delete))
                {
                    self.open_uninstall(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::icons::{IconRequest, IconResult, IconService};
    use rbu_core::AppEntry;

    fn test_app(ctx: &egui::Context) -> RbuApp {
        let (command_tx, _command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        let (_event_tx, event_rx) = std::sync::mpsc::channel::<GuiEvent>();
        let (requests, _request_rx) = std::sync::mpsc::channel::<IconRequest>();
        let (_result_tx, results) = std::sync::mpsc::channel::<IconResult>();
        let (_update_tx, update_rx) = std::sync::mpsc::channel::<crate::update::UpdateCheck>();
        RbuApp {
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
        }
    }

    #[test]
    fn selected_apps_popover_suppresses_table_shortcuts() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        assert!(!app.modal_open());
        app.selected_popover.open_at(egui::Rect::from_min_size(
            egui::Pos2::new(10.0, 10.0),
            egui::Vec2::new(100.0, 26.0),
        ));
        assert!(app.modal_open());
        assert!(!app.table_keys_available(&ctx));
    }

    #[test]
    fn switching_hidden_tab_clears_selection() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.model.set_apps(vec![
            AppEntry::new("alpha", "Alpha", rbu_core::AppSource::Registry),
            AppEntry::new("beta", "Beta", rbu_core::AppSource::Registry),
        ]);
        app.model.toggle_selection("alpha");
        app.model.toggle_selection("beta");
        assert_eq!(app.model.selected_count(), 2);

        app.tab = Tab::Hidden;
        app.sync_hidden_view();
        assert_eq!(app.model.selected_count(), 0);
        assert!(app.model.show_hidden);

        app.tab = Tab::Applications;
        app.sync_hidden_view();
        assert!(!app.model.show_hidden);
        assert_eq!(app.model.selected_count(), 0);
    }

    #[test]
    fn export_modal_blocks_shortcuts() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        assert!(!app.modal_open());
        app.export.begin(vec!["alpha".to_owned()]);
        assert!(app.modal_open());
        assert!(!app.table_keys_available(&ctx));
    }

    #[test]
    fn settings_modal_blocks_shortcuts() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        assert!(!app.modal_open());
        app.settings_modal_open = true;
        assert!(app.modal_open());
        assert!(!app.table_keys_available(&ctx));
    }

    #[test]
    fn first_run_onboarding_blocks_shortcuts_until_completed() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.onboarding_completed = false;
        assert!(app.modal_open());
        assert!(!app.table_keys_available(&ctx));
        app.onboarding_completed = true;
        assert!(!app.modal_open());
    }

    #[test]
    fn settings_modal_suppresses_global_shortcut_events() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.settings_modal_open = true;
        app.sidebar_collapsed = true;
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;
        let input = egui::RawInput {
            events: vec![
                egui::Event::Key {
                    key: egui::Key::F,
                    physical_key: Some(egui::Key::F),
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::CTRL,
                },
                egui::Event::Key {
                    key: egui::Key::F5,
                    physical_key: Some(egui::Key::F5),
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            ..Default::default()
        };
        let _ = ctx.run_ui(input, |_ui| app.handle_shortcuts(&ctx));
        assert!(!app.focus_search, "Ctrl+F must not focus behind Settings");
        assert!(
            app.sidebar_collapsed,
            "Ctrl+F must not expand the sidebar behind Settings"
        );
        assert!(!app.scanning, "F5 must not start a rescan behind Settings");
        assert!(command_rx.try_recv().is_err());
    }

    #[test]
    fn ctrl_f_expands_collapsed_sidebar_and_focuses_search() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.sidebar_collapsed = true;
        let input = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::F,
                physical_key: Some(egui::Key::F),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::CTRL,
            }],
            ..Default::default()
        };
        let _ = ctx.run_ui(input, |_ui| app.handle_shortcuts(&ctx));
        assert!(!app.sidebar_collapsed);
        assert!(app.focus_search);
        assert!(app.settings_dirty);
    }

    #[test]
    fn inspector_last_app_clears_when_the_focused_app_disappears_on_rescan() {
        let ctx = egui::Context::default();
        crate::theme::install_fonts(&ctx);
        let mut app = test_app(&ctx);
        let mut alpha = rbu_core::AppEntry::new("alpha", "Alpha", rbu_core::AppSource::Registry);
        alpha.uninstall_string = Some("unins000.exe".to_owned());
        app.model.set_apps(vec![alpha]);
        app.model.focus("alpha");
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run_ui(input.clone(), |ui| app.inspector_panel(ui));
        assert_eq!(app.inspector_last_app.as_deref(), Some("alpha"));

        // The next scan no longer contains the focused app.
        app.model.set_apps(Vec::new());
        let _ = ctx.run_ui(input, |ui| app.inspector_panel(ui));
        assert_eq!(app.inspector_last_app, None);
    }

    #[test]
    fn pending_reboot_history_update_waits_for_history_and_retries_after_save_failure() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let dir = tempfile::tempdir().unwrap();
        let history_dir = dir.path().join("history");
        let path = history_dir.join("uninstall-history.json");
        let mut history = UninstallHistory::load(path);
        history
            .record(vec![UninstallHistoryEntry {
                timestamp: 100,
                display_name: "Target".into(),
                publisher: None,
                version: None,
                source: "Registry".into(),
                reclaimed_bytes: 10,
                outcome: RemovalOutcome::PartialCleanup,
                backup_dir: None,
            }])
            .unwrap();
        app.wizard
            .set_pending_reboot_history_update_for_test(100, vec!["Target".into()]);

        // Without loaded history, the pending promotion must not be dropped.
        app.apply_pending_reboot_history_update();
        assert!(app.wizard.pending_reboot_history_update().is_some());

        // A failed save keeps the promotion queued and the entry unchanged.
        app.history = Some(history);
        std::fs::remove_dir_all(&history_dir).unwrap();
        std::fs::write(&history_dir, b"not a directory").unwrap();
        app.apply_pending_reboot_history_update();
        assert!(app.wizard.pending_reboot_history_update().is_some());
        assert_eq!(
            app.history.as_ref().unwrap().entries()[0].outcome,
            RemovalOutcome::PartialCleanup
        );

        // Once saving is possible again, the retry applies it exactly once.
        std::fs::remove_file(&history_dir).unwrap();
        app.apply_pending_reboot_history_update();
        assert!(app.wizard.pending_reboot_history_update().is_none());
        let history = app.history.as_ref().unwrap();
        assert_eq!(history.entries().len(), 1);
        assert_eq!(
            history.entries()[0].outcome,
            RemovalOutcome::RebootScheduled
        );
        let generation = history.generation();
        app.apply_pending_reboot_history_update();
        assert_eq!(
            app.history.as_ref().unwrap().generation(),
            generation,
            "a second call is a no-op"
        );
    }

    fn press_f5(app: &mut RbuApp, ctx: &egui::Context) {
        let input = egui::RawInput {
            events: vec![egui::Event::Key {
                key: egui::Key::F5,
                physical_key: Some(egui::Key::F5),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        let _ = ctx.run_ui(input, |_ui| app.handle_shortcuts(ctx));
    }

    #[test]
    fn f5_on_applications_rescans_once_and_is_suppressed_while_scanning() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;

        press_f5(&mut app, &ctx);
        assert!(app.scanning);
        assert!(
            matches!(command_rx.try_recv(), Ok(GuiCommand::Rescan)),
            "F5 on Applications rescans"
        );

        press_f5(&mut app, &ctx);
        assert!(
            command_rx.try_recv().is_err(),
            "F5 while scanning dispatches nothing"
        );
    }

    #[test]
    fn f5_on_hidden_rescans() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.tab = Tab::Hidden;
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;

        press_f5(&mut app, &ctx);
        assert!(app.scanning);
        assert!(
            matches!(command_rx.try_recv(), Ok(GuiCommand::Rescan)),
            "F5 on Hidden rescans"
        );
    }

    #[test]
    fn f5_on_startup_loads_startup_without_scanning() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.tab = Tab::Startup;
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;

        press_f5(&mut app, &ctx);
        assert!(app.startup.loading);
        assert!(!app.scanning);
        assert!(
            matches!(command_rx.try_recv(), Ok(GuiCommand::LoadStartup)),
            "F5 on Startup reloads startup entries"
        );
        assert!(
            command_rx.try_recv().is_err(),
            "F5 on Startup sends exactly one command"
        );
    }

    #[test]
    fn f5_on_startup_is_suppressed_while_busy() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.tab = Tab::Startup;
        app.startup.busy = true;
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;

        press_f5(&mut app, &ctx);
        assert!(!app.startup.loading);
        assert!(!app.scanning);
        assert!(
            command_rx.try_recv().is_err(),
            "F5 on Startup dispatches nothing while busy"
        );
    }

    #[test]
    fn dead_worker_channel_rolls_back_scanning_on_f5() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        drop(command_rx);
        app.command_tx = command_tx;

        press_f5(&mut app, &ctx);
        assert!(!app.scanning);
        assert!(app.status.as_ref().is_some_and(|status| status.error));
    }

    #[test]
    fn dead_worker_channel_rolls_back_startup_loading_on_f5() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.tab = Tab::Startup;
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        drop(command_rx);
        app.command_tx = command_tx;

        press_f5(&mut app, &ctx);
        assert!(!app.startup.loading);
        assert!(app.status.as_ref().is_some_and(|status| status.error));
    }

    #[test]
    fn phase2_row_actions_update_view_state_and_use_flattened_leaf_ranges() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.model.set_apps(vec![
            AppEntry::new("alpha", "Alpha", rbu_core::AppSource::Registry),
            AppEntry::new("beta", "Beta", rbu_core::AppSource::Registry),
            AppEntry::new("gamma", "Gamma", rbu_core::AppSource::Msi),
        ]);
        app.settings_dirty = false;
        let visibility = ColumnVisibility {
            boot: false,
            quiet: false,
            ..ColumnVisibility::default()
        };
        app.apply_actions(
            &ctx,
            vec![
                RowAction::SetColumnVisibility(visibility),
                RowAction::SetGroupBy(GroupBy::Source),
                RowAction::ToggleGroupCollapsed("source:registry".to_owned()),
            ],
        );
        assert_eq!(app.column_visibility, visibility);
        assert_eq!(app.group_by, GroupBy::Source);
        assert!(app.collapsed_groups.contains("source:registry"));
        assert!(app.settings_dirty);

        // No visible leaf named Alpha (it is collapsed): Shift+Click degrades
        // to the plain toggle of the clicked visible leaf.
        app.model.anchor = Some("alpha".to_owned());
        app.model.selected.clear();
        app.apply_actions(
            &ctx,
            vec![RowAction::ToggleSelection {
                id: "gamma".to_owned(),
                extend: true,
            }],
        );
        assert_eq!(
            app.model.selected,
            BTreeSet::from(["gamma".to_owned()]),
            "collapsed apps are outside the flattened range"
        );

        // Expanding puts all three leaves back; the range spans Registry + MSI.
        app.apply_actions(
            &ctx,
            vec![RowAction::ToggleGroupCollapsed(
                "source:registry".to_owned(),
            )],
        );
        assert!(app.collapsed_groups.is_empty());
        app.model.selected.clear();
        app.model.anchor = Some("alpha".to_owned());
        app.apply_actions(
            &ctx,
            vec![RowAction::ToggleSelection {
                id: "gamma".to_owned(),
                extend: true,
            }],
        );
        assert_eq!(app.model.selected.len(), 3);
        assert!(app.model.selected.contains("beta"));
    }

    #[test]
    fn grouped_arrow_keys_skip_a_collapsed_focused_group_and_scroll_to_the_visible_leaf() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.model.set_apps(vec![
            AppEntry::new("alpha", "Alpha", rbu_core::AppSource::Registry),
            AppEntry::new("beta", "Beta", rbu_core::AppSource::Registry),
            AppEntry::new("gamma", "Gamma", rbu_core::AppSource::Msi),
        ]);
        app.group_by = GroupBy::Source;
        app.collapsed_groups = BTreeSet::from(["source:registry".to_owned()]);
        app.model.focus("alpha");

        let key = |key: egui::Key, app: &mut RbuApp| {
            let input = egui::RawInput {
                events: vec![egui::Event::Key {
                    key,
                    physical_key: Some(key),
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                ..Default::default()
            };
            let _ = ctx.run_ui(input, |_ui| app.handle_shortcuts(&ctx));
        };
        key(egui::Key::ArrowDown, &mut app);
        assert_eq!(app.model.focused.as_deref(), Some("gamma"));
        assert_eq!(
            app.scroll_to_focused
                .as_ref()
                .map(|scroll| { (scroll.id.as_str(), scroll.align) }),
            Some(("gamma", None)),
            "Down from a collapsed focused app lands on the visible leaf with minimal scroll"
        );

        app.scroll_to_focused = None;
        key(egui::Key::ArrowUp, &mut app);
        assert_eq!(app.model.focused.as_deref(), Some("gamma"));
        assert_eq!(
            app.scroll_to_focused
                .as_ref()
                .map(|scroll| scroll.id.as_str()),
            Some("gamma")
        );
    }

    #[test]
    fn snapshot_carries_phase2_view_preferences() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        app.treemap_height = 224.0;
        app.group_by = GroupBy::Publisher;
        app.collapsed_groups = BTreeSet::from(["publisher:adobe".to_owned()]);
        app.column_visibility = ColumnVisibility {
            boot: false,
            version: false,
            ..ColumnVisibility::default()
        };
        let snapshot = app.snapshot();
        assert_eq!(snapshot.version, crate::state::settings::STATE_VERSION);
        assert_eq!(snapshot.treemap_height, 224.0);
        assert_eq!(snapshot.group_by, GroupBy::Publisher);
        assert_eq!(
            snapshot.collapsed_groups,
            BTreeSet::from(["publisher:adobe".to_owned()])
        );
        assert!(!snapshot.column_visibility.boot);
        assert!(!snapshot.column_visibility.version);
        assert!(snapshot.column_visibility.quiet);
    }

    #[test]
    fn footprint_collapse_restores_persisted_height_and_only_drag_persists() {
        use crate::test_support::texts;

        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        let mut applied_theme = None;
        let mut applied_dark = None;
        theme::apply(
            &ctx,
            ThemeSetting::Light,
            &mut applied_theme,
            &mut applied_dark,
        );
        ctx.all_styles_mut(|style| style.animation_time = 0.0);
        let mut app = test_app(&ctx);
        let mut alpha = AppEntry::new("alpha", "Alpha", rbu_core::AppSource::Registry);
        alpha.estimated_size_bytes = Some(100_000_000);
        app.model.set_apps(vec![alpha]);
        app.show_treemap = true;
        app.treemap_height = 160.0;
        app.settings_dirty = false;
        let run = |ctx: &egui::Context,
                   app: &mut RbuApp,
                   events: Vec<egui::Event>,
                   size: egui::Vec2|
         -> egui::FullOutput {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events,
                ..Default::default()
            };
            ctx.run_ui(input, |ui| app.footprint(ui))
        };
        let screen = egui::vec2(1280.0, 800.0);
        let _ = run(&ctx, &mut app, Vec::new(), screen);
        let expanded = run(&ctx, &mut app, Vec::new(), screen);
        assert!(texts(&expanded.shapes)
            .iter()
            .any(|(text, _)| text == "Alpha"));
        assert_eq!(app.treemap_height, 160.0);
        assert!(
            !app.settings_dirty,
            "layout paint must never persist height"
        );

        // Collapsing shows the header only but keeps the expanded height for
        // the next expand — clamping to the header is layout, not preference.
        app.show_treemap = false;
        app.settings_dirty = false;
        let collapsed = run(&ctx, &mut app, Vec::new(), screen);
        assert!(!texts(&collapsed.shapes)
            .iter()
            .any(|(text, _)| text == "Alpha"));
        assert_eq!(app.treemap_height, 160.0);
        assert!(!app.settings_dirty);

        app.show_treemap = true;
        let restored = run(&ctx, &mut app, Vec::new(), screen);
        assert!(texts(&restored.shapes)
            .iter()
            .any(|(text, _)| text == "Alpha"));
        assert_eq!(app.treemap_height, 160.0);

        // Probe around the painted title for the splitter's hover cursor.
        let title_top = texts(&restored.shapes)
            .into_iter()
            .find(|(text, _)| text == "Disk Footprint")
            .map(|(_, rect)| rect.top())
            .expect("footprint title painted");
        let mut handle_y = None;
        let mut seen_cursor = egui::CursorIcon::Default;
        for step in 0..=70 {
            let y = title_top - 60.0 + step as f32;
            let out = run(
                &ctx,
                &mut app,
                vec![egui::Event::PointerMoved(egui::pos2(640.0, y))],
                screen,
            );
            if out.platform_output.cursor_icon != egui::CursorIcon::Default {
                seen_cursor = out.platform_output.cursor_icon;
            }
            if out.platform_output.cursor_icon == egui::CursorIcon::ResizeVertical {
                handle_y = Some(y);
                break;
            }
        }
        let handle = egui::pos2(
            640.0,
            handle_y.unwrap_or_else(|| {
                panic!(
                    "no footprint splitter handle (title_top={title_top}, seen={seen_cursor:?}, panel_height={})",
                    app.treemap_panel_height
                )
            }),
        );
        let _ = run(
            &ctx,
            &mut app,
            vec![egui::Event::PointerMoved(handle)],
            screen,
        );
        let _ = run(
            &ctx,
            &mut app,
            vec![egui::Event::PointerButton {
                pos: handle,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            }],
            screen,
        );
        let end = egui::pos2(640.0, handle.y - 40.0);
        let _ = run(&ctx, &mut app, vec![egui::Event::PointerMoved(end)], screen);
        let _ = run(&ctx, &mut app, vec![egui::Event::PointerMoved(end)], screen);
        let _ = run(
            &ctx,
            &mut app,
            vec![egui::Event::PointerButton {
                pos: end,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
            screen,
        );
        let _ = run(&ctx, &mut app, Vec::new(), screen);
        let dragged = app.treemap_height;
        assert!(
            (176.0..=240.0).contains(&dragged),
            "dragging the splitter should persist the live height, got {dragged}"
        );

        // A viewport clamp (short window) must not overwrite the persisted
        // preference: the height only changes on actual drag frames.
        app.settings_dirty = false;
        let _ = run(&ctx, &mut app, Vec::new(), egui::vec2(1280.0, 300.0));
        let _ = run(&ctx, &mut app, Vec::new(), screen);
        assert_eq!(app.treemap_height, dragged);
        assert_eq!(
            app.treemap_height, dragged,
            "returning to the tall window keeps the persisted height"
        );
    }

    fn key_event(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    #[test]
    fn escape_cancels_armed_target_without_sending_a_command() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;
        app.target_drag_active = true;
        let input = egui::RawInput {
            events: vec![key_event(egui::Key::Escape)],
            ..Default::default()
        };
        let _ = ctx.run_ui(input, |_ui| app.handle_shortcuts(&ctx));
        assert!(!app.target_drag_active);
        assert!(command_rx.try_recv().is_err());
        assert!(app
            .status
            .as_ref()
            .is_some_and(|status| status.text.contains("cancelled")));
    }

    #[test]
    fn space_captures_the_window_target_on_the_worker_command_channel() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;
        app.target_drag_active = true;
        let _ = ctx.run_ui(egui::RawInput::default(), |ui| {
            ui.add(egui::Button::new("Target Window")).request_focus();
        });
        let mut target_button_reclicked = false;
        let input = egui::RawInput {
            events: vec![key_event(egui::Key::Space)],
            ..Default::default()
        };
        let _ = ctx.run_ui(input, |ui| {
            app.handle_shortcuts(&ctx);
            let button = ui.add(egui::Button::new("Target Window"));
            if button.clicked() {
                target_button_reclicked = true;
            }
        });
        assert!(!app.target_drag_active);
        assert!(matches!(
            command_rx.try_recv(),
            Ok(GuiCommand::ResolveWindowTarget)
        ));
        assert!(
            !target_button_reclicked,
            "Space must be consumed before egui can click the focused Target Window button"
        );
    }

    #[test]
    fn force_action_skips_ineligible_and_protected_apps_and_starts_unconfirmed() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let mut eligible =
            AppEntry::new("eligible", "Eligible Tool", rbu_core::AppSource::Registry);
        eligible.install_location = Some(std::path::PathBuf::from(r"C:\Apps\Eligible"));
        let mut protected =
            AppEntry::new("protected", "Protected Tool", rbu_core::AppSource::Registry);
        protected.install_location = Some(std::path::PathBuf::from(r"C:\Apps\Protected"));
        let mut msi = AppEntry::new("msi", "Msi Tool", rbu_core::AppSource::Msi);
        msi.installer_type = rbu_core::InstallerType::Msi;
        msi.install_location = Some(std::path::PathBuf::from(r"C:\Apps\Msi"));
        let mut store = AppEntry::new("store", "Store Tool", rbu_core::AppSource::AppX);
        store.install_location = Some(std::path::PathBuf::from(r"C:\Apps\Store"));
        app.model.set_apps(vec![eligible, protected, msi, store]);
        app.model
            .set_protected(["protected".to_owned()].into_iter().collect());
        app.model.selected = ["eligible", "protected", "msi", "store"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        app.open_force_uninstall(None);
        assert!(app.wizard.open);
        assert_eq!(
            app.wizard.options.mode,
            crate::state::wizard::UninstallMode::Force
        );
        assert_eq!(
            app.wizard
                .apps
                .iter()
                .map(|app| app.id.as_str())
                .collect::<Vec<_>>(),
            vec!["eligible"]
        );
        assert!(!app.wizard.force_confirmed);
        assert!(!app.wizard.can_start());
        assert_eq!(app.wizard.protected_skipped, vec!["Protected Tool"]);
        assert_eq!(app.wizard.force_skipped.len(), 2);
        assert!(app
            .wizard
            .force_skipped
            .iter()
            .any(|entry| entry.contains("Msi Tool")));

        app.wizard.close();
        app.model.selected = ["store".to_owned()].into_iter().collect();
        app.open_force_uninstall(None);
        assert!(
            !app.wizard.open,
            "no eligible apps must not open the wizard"
        );
        let status = app.status.as_ref().expect("refusal sets an error");
        assert!(status.error);
        assert!(status.text.contains("unavailable"), "{}", status.text);
    }

    #[test]
    fn protecting_an_app_syncs_the_worker_force_guard() {
        let ctx = egui::Context::default();
        let mut app = test_app(&ctx);
        let (command_tx, command_rx) = std::sync::mpsc::channel::<GuiCommand>();
        app.command_tx = command_tx;
        app.model.set_apps(vec![AppEntry::new(
            "alpha",
            "Alpha",
            rbu_core::AppSource::Registry,
        )]);
        app.apply_actions(&ctx, vec![RowAction::ToggleProtect("alpha".to_owned())]);
        match command_rx.try_recv() {
            Ok(GuiCommand::SetProtectedIds { ids }) => {
                assert_eq!(ids, vec!["alpha".to_owned()]);
            }
            _ => panic!("protection change must reach the worker's Force guard"),
        }
    }
}
