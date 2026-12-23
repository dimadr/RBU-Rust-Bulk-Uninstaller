use std::collections::BTreeSet;
use std::sync::mpsc::Sender;

use egui::{Align, Key, Layout, Margin, Modifiers, RichText, ScrollArea, Ui};
use rbu_core::{AppEntry, AppSource, CleanupStatus, QueueControl, QueueItemStatus, QueueResult};

use crate::state::view_model::{format_size, installer_label, quiet_label};
use crate::state::wizard::{is_machine_wide, is_risky, WizardOptions, WizardState, WizardStep};
use crate::theme;
use crate::ui::{
    badge, cleanup_status_label, cleanup_status_tone, confidence_tone, danger_button,
    fluent_checkbox, fluent_checkbox_row, ghost_button, notice, primary_button, secondary_button,
    section_title, status_label, status_tone, Tone,
};
use crate::worker::GuiCommand;

mod consent;
mod done;
mod leftovers;
mod options;
mod review;
mod running;

const STEPS: [(WizardStep, &str); 4] = [
    (WizardStep::Review, "Review"),
    (WizardStep::Options, "Options"),
    (WizardStep::Running, "Progress"),
    (WizardStep::Leftovers, "Leftovers"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepState {
    Complete,
    Current,
    Upcoming,
}

fn step_state(step: WizardStep, candidate: WizardStep) -> StepState {
    if step == WizardStep::Done {
        return StepState::Complete;
    }
    let current = STEPS
        .iter()
        .position(|(value, _)| *value == step)
        .unwrap_or(0);
    let index = STEPS
        .iter()
        .position(|(value, _)| *value == candidate)
        .unwrap_or(0);
    match index.cmp(&current) {
        std::cmp::Ordering::Less => StepState::Complete,
        std::cmp::Ordering::Equal => StepState::Current,
        std::cmp::Ordering::Greater => StepState::Upcoming,
    }
}

pub struct WizardOutput {
    pub restart: bool,
    pub remove_dead: Vec<String>,
    /// `Some` when the Options or Safety card changed a persisted choice,
    /// carrying the run's full options so the app can save them as defaults.
    pub saved_options: Option<WizardOptions>,
}

fn header_summary(apps: &[AppEntry]) -> String {
    let count = apps.len();
    let known_size: u64 = apps.iter().filter_map(|app| app.estimated_size_bytes).sum();
    let noun = if count == 1 { "app" } else { "apps" };
    if known_size == 0 {
        format!("{count} {noun}")
    } else {
        format!("{count} {noun} · {}", format_size(Some(known_size)))
    }
}

pub fn show(
    ui: &mut Ui,
    wizard: &mut WizardState,
    commands: &Sender<GuiCommand>,
    elevated: bool,
    dead: &BTreeSet<String>,
) -> WizardOutput {
    let tokens = *theme::tokens(ui);
    if wizard.step == WizardStep::Done
        && ui.input_mut(|input| input.consume_key(Modifiers::NONE, Key::Escape))
    {
        wizard.close();
    }
    ui.set_max_width(980.0);
    ui.horizontal(|ui| {
        ui.label(theme::semibold("Bulk Uninstall", 16.0));
        ui.add_space(8.0);
        ui.label(
            RichText::new(header_summary(&wizard.apps))
                .size(11.0)
                .color(tokens.text_muted),
        );
    });
    if let Some(error) = &wizard.error {
        ui.add_space(6.0);
        notice(ui, Tone::Danger, error);
    }
    ui.add_space(10.0);
    step_indicator(ui, wizard.step);
    ui.add_space(12.0);

    let mut output = WizardOutput {
        restart: false,
        remove_dead: Vec::new(),
        saved_options: None,
    };
    let options = wizard.options.clone();
    match wizard.step {
        WizardStep::Review => {
            output.restart = review::show(ui, wizard, elevated, dead, &mut output.remove_dead)
        }
        WizardStep::Options => output.restart = options::show(ui, wizard, commands, elevated),
        WizardStep::Running => {
            output.remove_dead = running::show(ui, wizard, commands, dead).unwrap_or_default()
        }
        WizardStep::Leftovers => leftovers::show(ui, wizard, commands, elevated),
        WizardStep::Done => {
            output.remove_dead =
                done::show(ui, wizard, commands, elevated, dead).unwrap_or_default()
        }
    }
    if wizard.options != options {
        output.saved_options = Some(wizard.options.clone());
    }

    consent::show(ui.ctx(), wizard, commands);
    output
}

fn step_indicator(ui: &mut Ui, step: WizardStep) {
    let tokens = *theme::tokens(ui);
    ui.horizontal(|ui| {
        for (index, (candidate, label)) in STEPS.iter().enumerate() {
            let state = step_state(step, *candidate);
            let (fill, stroke, color) = match state {
                StepState::Complete => (tokens.accent_soft, tokens.accent_text, tokens.accent_text),
                StepState::Current => (tokens.accent, tokens.accent, egui::Color32::WHITE),
                StepState::Upcoming => (tokens.surface, tokens.border, tokens.text_muted),
            };
            let (rect, _) = ui.allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::hover());
            ui.painter().circle_filled(rect.center(), 10.0, fill);
            ui.painter()
                .circle_stroke(rect.center(), 10.0, egui::Stroke::new(1.0, stroke));
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                format!("{}", index + 1),
                egui::FontId::new(10.0, egui::FontFamily::Proportional),
                color,
            );
            ui.label(
                RichText::new(*label)
                    .size(12.0)
                    .color(if state == StepState::Upcoming {
                        tokens.text_faint
                    } else {
                        tokens.text
                    }),
            );
            if index + 1 < STEPS.len() {
                let (line, _) = ui.allocate_exact_size(egui::vec2(20.0, 1.0), egui::Sense::hover());
                ui.painter().rect_filled(line, 0.0, tokens.border);
            }
        }
        if step == WizardStep::Done {
            ui.add_space(6.0);
            badge(ui, "Complete", Tone::Success, "Bulk uninstall finished");
        }
    });
}

fn dead_action_label(count: usize) -> String {
    if count == 1 {
        "Remove dead registry entry…".to_string()
    } else {
        format!("Remove {count} dead registry entries…")
    }
}

fn card(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    crate::ui::card_frame(ui).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        add(ui);
    });
}

fn elevation_notice(ui: &mut Ui, wizard: &mut WizardState, elevated: bool) -> bool {
    if elevated || !wizard.options.quiet {
        return false;
    }
    let per_machine = wizard
        .apps
        .iter()
        .filter(|app| is_machine_wide(app))
        .count();
    if per_machine == 0 {
        return false;
    }
    notice(
        ui,
        Tone::Warning,
        &format!(
            "{per_machine} selected app(s) are per-machine installs. Quiet uninstall likely needs administrator rights; msiexec /qn cannot show an elevation prompt."
        ),
    );
    ui.add_space(4.0);
    let mut restart = false;
    ui.horizontal(|ui| {
        if secondary_button(ui, "Restart as admin").clicked() {
            restart = true;
        }
        if secondary_button(ui, "Use interactive mode").clicked() {
            wizard.options.quiet = false;
        }
    });
    ui.add_space(8.0);
    restart
}

#[cfg(test)]
mod tests {
    use super::{step_state, StepState};
    use crate::state::wizard::WizardStep;
    use rbu_core::{AppEntry, AppSource};

    #[test]
    fn step_states_track_current_progress() {
        assert_eq!(
            step_state(WizardStep::Review, WizardStep::Review),
            StepState::Current
        );
        assert_eq!(
            step_state(WizardStep::Options, WizardStep::Review),
            StepState::Complete
        );
        assert_eq!(
            step_state(WizardStep::Options, WizardStep::Running),
            StepState::Upcoming
        );
        assert_eq!(
            step_state(WizardStep::Leftovers, WizardStep::Running),
            StepState::Complete
        );
        assert_eq!(
            step_state(WizardStep::Leftovers, WizardStep::Leftovers),
            StepState::Current
        );
    }

    #[test]
    fn done_marks_every_step_complete() {
        for (step, _) in super::STEPS {
            assert_eq!(
                step_state(WizardStep::Done, step),
                StepState::Complete,
                "done state should complete {step:?}"
            );
        }
    }

    fn sample_apps() -> Vec<AppEntry> {
        let mut alpha = AppEntry::new("alpha", "Alpha Suite", AppSource::Registry);
        alpha.publisher = Some("Alpha Corp".into());
        alpha.version = Some("1.2.3".into());
        alpha.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\Alpha"));
        alpha.uninstall_string = Some(r#""C:\Program Files\Alpha\unins000.exe" /S"#.into());
        alpha.estimated_size_bytes = Some(48_000_000);
        let mut beta = AppEntry::new("beta", "Beta Tools", AppSource::Msi);
        beta.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\Beta"));
        beta.uninstall_string = Some(r"msiexec.exe /X{GUID}".into());
        vec![alpha, beta]
    }

    /// Painted audit of the wizard: no text escapes the 980px content column, the
    /// step indicator and cards paint, and every structural hairline is opaque in
    /// both themes.
    #[test]
    fn wizard_review_and_options_paint_inside_the_content_column() {
        use crate::state::wizard::WizardState;
        use crate::test_support::{
            clipped_text, hairline_rects, is_opaque, paint, text_color, text_past, THEMES,
        };
        use std::collections::BTreeSet;
        use std::sync::mpsc;

        for theme_setting in THEMES {
            for options in [false, true] {
                let mut wizard = WizardState::default();
                wizard.open(sample_apps());
                if options {
                    wizard.begin_options();
                }
                let (commands, _rx) = mpsc::channel();
                let dead = BTreeSet::new();
                let shapes = paint(1100.0, 900.0, theme_setting, |ui| {
                    super::show(ui, &mut wizard, &commands, true, &dead);
                });

                assert!(
                    text_color(&shapes, "Bulk Uninstall").is_some(),
                    "{theme_setting:?}: the wizard header is missing"
                );
                for label in ["Review", "Options", "Progress", "Leftovers"] {
                    assert!(
                        text_color(&shapes, label).is_some(),
                        "{theme_setting:?}: step {label} is missing"
                    );
                }
                // The footer primary belongs to the current step.
                let primary = if options { "Start uninstall" } else { "Next" };
                assert!(
                    text_color(&shapes, primary).is_some(),
                    "{theme_setting:?}: {primary} is missing from the footer"
                );
                if options {
                    // Both option cards carry the persistent rows.
                    for label in [
                        "Quiet mode",
                        "Automatically end locking processes",
                        "Create restore point",
                        "Back up registry leftovers before cleanup",
                    ] {
                        assert!(
                            text_color(&shapes, label).is_some(),
                            "{theme_setting:?}: the {label} row is missing"
                        );
                    }
                }
                assert!(
                    clipped_text(&shapes).is_empty(),
                    "{theme_setting:?}: a row was clipped: {:?}",
                    clipped_text(&shapes)
                );
                assert!(
                    text_past(&shapes, 1100.0).is_empty(),
                    "{theme_setting:?}: text escaped the wizard column"
                );
                for (rect, color) in hairline_rects(&shapes) {
                    assert!(
                        is_opaque(color),
                        "{theme_setting:?}: translucent hairline {color:?} at {rect:?}"
                    );
                }
            }
        }
    }

    /// The consent modal shows the app's display name and a live remaining
    /// seconds countdown instead of the raw app id and a static total.
    #[test]
    fn consent_modal_shows_the_display_name_and_live_countdown() {
        use crate::state::wizard::{ConsentPrompt, WizardState};
        use crate::test_support::{paint, text_color, texts, THEMES};
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        for theme_setting in THEMES {
            let mut wizard = WizardState::default();
            wizard.open(sample_apps());
            let requested_at = Instant::now();
            wizard.consent = Some(ConsentPrompt {
                app_id: "alpha".into(),
                display_name: "Alpha Suite".into(),
                processes: vec![rbu_core::runner::LockingProcess {
                    name: "alpha.exe".into(),
                    pid: 4242,
                }],
                timeout_ms: 30_000,
                requested_at,
            });
            let (commands, _rx) = mpsc::channel();
            // Two seconds into the prompt the label must count down to 28.
            let now = requested_at + Duration::from_secs(2);
            let shapes = paint(1100.0, 900.0, theme_setting, |ui| {
                super::consent::show_at(ui.ctx(), &mut wizard, &commands, now);
            });
            assert!(
                text_color(&shapes, "Processes are locking files").is_some(),
                "{theme_setting:?}: the consent modal did not paint"
            );
            assert!(
                text_color(&shapes, "End processes and continue").is_some(),
                "{theme_setting:?}: the destructive consent action is missing"
            );
            let labels: Vec<String> = texts(&shapes).into_iter().map(|(label, _)| label).collect();
            assert!(
                labels.iter().any(|label| label
                    == "The uninstaller for Alpha Suite is waiting for 1 process(es)."),
                "{theme_setting:?}: the modal must show the display name, not the app id: {labels:?}"
            );
            assert!(
                labels
                    .iter()
                    .any(|label| label == "Consent times out in 28 seconds."),
                "{theme_setting:?}: the countdown must show live remaining time: {labels:?}"
            );
        }
    }

    #[test]
    fn cleanup_results_use_the_readable_kind_label() {
        use crate::state::wizard::WizardState;
        use crate::test_support::{paint, texts, THEMES};
        use rbu_core::{CleanupReport, CleanupResult, CleanupStatus, JunkKind};
        use std::collections::BTreeSet;

        let report = CleanupReport {
            results: vec![CleanupResult {
                candidate_id: "junk:1".into(),
                kind: JunkKind::InstallDirectory,
                display: r"C:\Program Files\Demo".into(),
                status: CleanupStatus::Cleaned,
                message: "removed".into(),
            }],
            backup_directory: None,
            aborted: false,
            locked_paths: Vec::new(),
        };

        for theme_setting in THEMES {
            let mut wizard = WizardState::default();
            wizard.cleanup = Some(report.clone());
            let dead = BTreeSet::new();
            let (commands, _inbox) = std::sync::mpsc::channel();
            let shapes = paint(900.0, 700.0, theme_setting, |ui| {
                let _ = super::done::show(ui, &mut wizard, &commands, false, &dead);
            });
            let labels: Vec<String> = texts(&shapes).into_iter().map(|(label, _)| label).collect();
            assert!(
                labels.iter().any(|label| label == "install directory"),
                "{theme_setting:?}: the readable kind label is missing: {labels:?}"
            );
            assert!(
                !labels.iter().any(|label| label == "InstallDirectory"),
                "{theme_setting:?}: Debug formatting leaked into the UI"
            );
        }
    }

    #[test]
    fn the_done_screen_keeps_locked_leftovers_and_offers_no_reboot_delete() {
        use crate::state::wizard::{sample_candidate, WizardState};
        use crate::test_support::{paint, texts, THEMES};
        use rbu_core::{CleanupReport, CleanupResult, CleanupStatus, ConfidenceLevel, JunkKind};
        use std::collections::BTreeSet;

        let path = r"C:\Program Files\Demo";
        let mut candidate = sample_candidate(
            "junk:locked",
            JunkKind::InstallDirectory,
            ConfidenceLevel::Good,
            false,
        );
        candidate.path = Some(path.into());

        for theme_setting in THEMES {
            let mut wizard = WizardState::default();
            wizard.on_leftovers(vec![candidate.clone()], Vec::new());
            wizard.on_cleanup(CleanupReport {
                results: vec![CleanupResult {
                    candidate_id: "junk:locked".into(),
                    kind: JunkKind::InstallDirectory,
                    display: path.into(),
                    status: CleanupStatus::Failed,
                    message: "sharing violation".into(),
                }],
                backup_directory: None,
                aborted: false,
                locked_paths: vec![std::path::PathBuf::from(path)],
            });

            let dead = BTreeSet::new();
            let (commands, _inbox) = std::sync::mpsc::channel();
            let shapes = paint(1200.0, 900.0, theme_setting, |ui| {
                let _ = super::done::show(ui, &mut wizard, &commands, false, &dead);
            });
            let labels: Vec<String> = texts(&shapes).into_iter().map(|(label, _)| label).collect();
            let shown = labels.join(" ");
            assert!(
                shown.contains("1 leftover(s) are held open by a running process"),
                "{theme_setting:?}: the kept leftovers must be named with their count: {shown}"
            );
            assert!(
                shown.contains("disabled in this build"),
                "{theme_setting:?}: the user must learn why there is no reboot action: {shown}"
            );
            assert!(
                !labels.iter().any(|label| label.starts_with("Schedule ")),
                "{theme_setting:?}: nothing may schedule a reboot delete: {labels:?}"
            );
        }
    }

    /// The manual-review actions in both themes: services can jump to their
    /// registry key or open the Services console, and a scheduled task can be
    /// disabled unless it is machine-wide on an unelevated run.
    #[test]
    fn manual_review_actions_paint_and_gate_in_both_themes() {
        use crate::state::settings::ThemeSetting;
        use crate::state::wizard::{sample_candidate, WizardState};
        use crate::test_support::{clipped_text, paint, text_color, text_runs, THEMES};
        use rbu_core::{
            ConfidenceLevel, JunkKind, RegistryHive, RegistryKey, RegistryView, StartupScope,
        };
        use std::collections::BTreeMap;
        use std::sync::mpsc;

        fn leftovers() -> (WizardState, BTreeMap<String, StartupScope>) {
            let mut wizard = WizardState::default();
            wizard.open(sample_apps());
            wizard.start();
            let mut task =
                sample_candidate("task", JunkKind::ScheduledTask, ConfidenceLevel::Good, true);
            task.path = Some(std::path::PathBuf::from(
                r"C:\Windows\System32\Tasks\Vendor\Updater",
            ));
            task.display = "Vendor\\Updater".into();
            let mut service =
                sample_candidate("service", JunkKind::Service, ConfidenceLevel::Good, true);
            service.registry_key = Some(RegistryKey::new(
                RegistryHive::Hklm,
                RegistryView::Native64,
                r"SYSTEM\CurrentControlSet\Services\AcmeSvc",
            ));
            service.display = r"SYSTEM\CurrentControlSet\Services\AcmeSvc".into();
            wizard.on_leftovers(vec![task, service], Vec::new());
            let scopes = BTreeMap::from([("task".to_string(), StartupScope::Machine)]);
            wizard.set_task_scopes(scopes.clone());
            (wizard, scopes)
        }

        for theme_setting in THEMES {
            let tokens = crate::theme::tokens_for(theme_setting == ThemeSetting::Dark);
            let (mut wizard, _) = leftovers();
            let (commands, _rx) = mpsc::channel();
            let dead = std::collections::BTreeSet::new();
            let shapes = paint(1100.0, 900.0, theme_setting, |ui| {
                super::show(ui, &mut wizard, &commands, false, &dead);
            });
            for label in [
                "Disable task",
                "Open in Regedit",
                "Open Services",
                "manual review",
            ] {
                assert!(
                    text_color(&shapes, label).is_some(),
                    "{theme_setting:?}: {label:?} is not painted"
                );
            }
            // A machine-wide task on an unelevated run is gated, not offered:
            // its label is painted below full strength, the enabled one is not.
            let blocked = text_runs(&shapes, "Disable task");
            let enabled = text_runs(&shapes, "Open in Regedit");
            assert_eq!(blocked.len(), 1, "{theme_setting:?}: {blocked:?}");
            assert_eq!(enabled.len(), 1, "{theme_setting:?}: {enabled:?}");
            assert!(
                blocked[0].opacity < 0.999 || blocked[0].color != tokens.text,
                "{theme_setting:?}: the blocked action must read as disabled, got {:?}",
                blocked[0]
            );
            assert!(
                enabled[0].is_exactly(tokens.text),
                "{theme_setting:?}: the Regedit action must stay enabled, got {:?}",
                enabled[0]
            );
            assert!(
                clipped_text(&shapes).is_empty(),
                "{theme_setting:?}: manual-review rows are clipped: {:?}",
                clipped_text(&shapes)
            );
        }

        // Elevated, the same row offers the action.
        let (mut wizard, _) = leftovers();
        let (commands, _rx) = mpsc::channel();
        let dead = std::collections::BTreeSet::new();
        let shapes = paint(1100.0, 900.0, ThemeSetting::Light, |ui| {
            super::show(ui, &mut wizard, &commands, true, &dead);
        });
        let runs = text_runs(&shapes, "Disable task");
        assert_eq!(runs.len(), 1, "{runs:?}");
        assert!(
            runs[0].is_exactly(crate::theme::tokens_for(false).text),
            "an elevated run may disable a machine-wide task, got {:?}",
            runs[0]
        );
    }

    /// The row reports the action's progress and outcome, in tone.
    #[test]
    fn manual_review_row_reports_progress_and_result() {
        use crate::state::settings::ThemeSetting;
        use crate::state::wizard::{sample_candidate, WizardState};
        use crate::test_support::{paint, text_runs};
        use rbu_core::{ConfidenceLevel, JunkKind};
        use std::sync::mpsc;

        let mut wizard = WizardState::default();
        wizard.open(sample_apps());
        wizard.start();
        let mut task =
            sample_candidate("task", JunkKind::ScheduledTask, ConfidenceLevel::Good, true);
        task.path = Some(std::path::PathBuf::from(
            r"C:\Windows\System32\Tasks\Vendor\Updater",
        ));
        wizard.on_leftovers(vec![task], Vec::new());
        let (commands, _rx) = mpsc::channel();
        let dead = std::collections::BTreeSet::new();
        let tokens = crate::theme::tokens_for(false);

        wizard.begin_manual_action("task");
        let shapes = paint(1100.0, 900.0, ThemeSetting::Light, |ui| {
            super::show(ui, &mut wizard, &commands, true, &dead);
        });
        let busy = text_runs(&shapes, "Disabling…");
        assert_eq!(busy.len(), 1, "{busy:?}");
        assert!(
            busy[0].is_exactly(tokens.text_muted),
            "an in-flight action names itself, got {:?}",
            busy[0]
        );
        // The button keeps one label and is blocked while the action runs.
        let gated = text_runs(&shapes, "Disable task");
        assert!(
            gated
                .first()
                .is_some_and(|run| !run.is_exactly(tokens.text)),
            "an in-flight action may not be started twice, got {gated:?}"
        );

        wizard.finish_manual_action("task", Ok("Task disabled: \\Vendor\\Updater".into()));
        let shapes = paint(1100.0, 900.0, ThemeSetting::Light, |ui| {
            super::show(ui, &mut wizard, &commands, true, &dead);
        });
        let done = text_runs(&shapes, "Task disabled: \\Vendor\\Updater");
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(
            done[0].is_exactly(tokens.success),
            "a finished action reports in the success tone, got {:?}",
            done[0]
        );
        let retry = text_runs(&shapes, "Disable task");
        assert!(
            retry.first().is_some_and(|run| run.is_exactly(tokens.text)),
            "the row stays retryable after a success, got {retry:?}"
        );

        wizard.finish_manual_action("task", Err("Access is denied.".into()));
        let shapes = paint(1100.0, 900.0, ThemeSetting::Light, |ui| {
            super::show(ui, &mut wizard, &commands, true, &dead);
        });
        let refused = text_runs(&shapes, "Access is denied.");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].is_exactly(tokens.danger),
            "a refused action reports in the danger tone, got {:?}",
            refused[0]
        );
    }

    #[test]
    fn review_warns_about_launcher_protocol_apps() {
        use crate::state::settings::ThemeSetting;
        use crate::state::wizard::WizardState;
        use crate::test_support::{paint, texts};
        use std::collections::BTreeSet;
        use std::sync::mpsc;

        let mut launcher = AppEntry::new("launcher", "Launcher Game", AppSource::Registry);
        launcher.uninstall_string = Some("steam://uninstall/123".into());
        let mut normal = AppEntry::new("normal", "Normal App", AppSource::Registry);
        normal.uninstall_string = Some(r#""C:\Program Files\Normal\unins000.exe" /S"#.into());

        for (app, expected) in [(launcher, true), (normal, false)] {
            let mut wizard = WizardState::default();
            wizard.open(vec![app]);
            let (commands, _rx) = mpsc::channel();
            let dead = BTreeSet::new();
            let shapes = paint(1100.0, 900.0, ThemeSetting::Light, |ui| {
                let _ = super::show(ui, &mut wizard, &commands, true, &dead);
            });
            let labels = texts(&shapes);
            let warned = labels
                .iter()
                .any(|(label, _)| label.contains("external launcher and cannot run unattended"));
            assert_eq!(
                warned, expected,
                "launcher-protocol warning mismatch for the review row: {labels:?}"
            );
        }
    }

    #[test]
    fn done_offers_open_backup_folder_only_when_a_backup_exists() {
        use crate::state::settings::ThemeSetting;
        use crate::state::wizard::WizardState;
        use crate::test_support::{paint, texts};
        use rbu_core::CleanupReport;
        use std::collections::BTreeSet;

        let dir = tempfile::tempdir().unwrap();
        for backup in [Some(dir.path().to_path_buf()), None] {
            let mut wizard = WizardState::default();
            wizard.cleanup = Some(CleanupReport {
                results: Vec::new(),
                backup_directory: backup.clone(),
                aborted: false,
                locked_paths: Vec::new(),
            });
            let dead = BTreeSet::new();
            let (commands, _rx) = std::sync::mpsc::channel();
            let shapes = paint(900.0, 700.0, ThemeSetting::Light, |ui| {
                let _ = super::done::show(ui, &mut wizard, &commands, false, &dead);
            });
            let labels: Vec<String> = texts(&shapes).into_iter().map(|(label, _)| label).collect();
            assert_eq!(
                labels.iter().any(|label| label == "Open backup folder"),
                backup.is_some(),
                "backup button presence mismatch for {backup:?}: {labels:?}"
            );
        }
    }

    #[test]
    fn running_step_copies_the_live_log_to_the_clipboard() {
        use crate::state::settings::ThemeSetting;
        use crate::state::wizard::WizardState;
        use crate::test_support::texts;
        use std::collections::BTreeSet;
        use std::sync::mpsc;

        let ctx = egui::Context::default();
        crate::theme::install_fonts(&ctx);
        let mut applied_theme = None;
        let mut applied_dark = None;
        crate::theme::apply(
            &ctx,
            ThemeSetting::Light,
            &mut applied_theme,
            &mut applied_dark,
        );
        let mut wizard = WizardState::default();
        wizard.open(sample_apps());
        wizard.start();
        let (commands, _rx) = mpsc::channel();
        let dead = BTreeSet::new();
        let frame = |wizard: &mut WizardState, events: Vec<egui::Event>| -> egui::FullOutput {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1100.0, 900.0),
                )),
                events,
                ..Default::default()
            };
            ctx.run_ui(input, |ui| {
                let _ = super::running::show(ui, wizard, &commands, &dead);
            })
        };

        let _ = frame(&mut wizard, vec![]);
        let output = frame(&mut wizard, vec![]);
        let copy = texts(&output.shapes)
            .into_iter()
            .find(|(label, _)| label == "Copy log")
            .map(|(_, rect)| rect.center())
            .expect("Copy log button");
        let mut commands_seen = Vec::new();
        let output = frame(&mut wizard, vec![egui::Event::PointerMoved(copy)]);
        commands_seen.extend(output.platform_output.commands);
        for pressed in [true, false] {
            let output = frame(
                &mut wizard,
                vec![egui::Event::PointerButton {
                    pos: copy,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                }],
            );
            commands_seen.extend(output.platform_output.commands);
        }
        let output = frame(&mut wizard, vec![]);
        let expected = wizard.log.join("\n");
        assert!(
            commands_seen.iter().any(|command| {
                matches!(command, egui::OutputCommand::CopyText(text) if *text == expected)
            }),
            "Copy log did not copy the live log: {commands_seen:?}"
        );
        assert!(wizard.log_copied_at.is_some());
        assert!(
            texts(&output.shapes)
                .iter()
                .any(|(label, _)| label == "Copied"),
            "the copied confirmation is missing"
        );
    }

    #[test]
    fn escape_on_done_closes_an_executed_wizard_and_requests_rescan() {
        use crate::state::wizard::{WizardState, WizardStep};
        use std::collections::BTreeSet;
        use std::sync::mpsc;

        let ctx = egui::Context::default();
        crate::theme::install_fonts(&ctx);
        let mut wizard = WizardState::default();
        wizard.open(sample_apps());
        wizard.start();
        wizard.step = WizardStep::Done;
        let (commands, _rx) = mpsc::channel();
        let dead = BTreeSet::new();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1100.0, 900.0),
            )),
            events: vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: Some(egui::Key::Escape),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
            ..Default::default()
        };
        let _ = ctx.run_ui(input, |ui| {
            let _ = super::show(ui, &mut wizard, &commands, false, &dead);
        });
        assert!(!wizard.open, "Escape on Done must close the wizard");
        assert!(wizard.should_rescan());
    }

    #[test]
    fn wizard_header_uses_plain_pluralization_and_omits_zero_size() {
        use crate::state::view_model::format_size;
        use crate::state::wizard::WizardState;
        use crate::test_support::{paint, texts, THEMES};
        use std::collections::BTreeSet;
        use std::sync::mpsc;

        let mut unknown = AppEntry::new("unknown", "Unknown Size", AppSource::Registry);
        unknown.estimated_size_bytes = None;
        let mut known_a = AppEntry::new("known-a", "Known A", AppSource::Registry);
        known_a.estimated_size_bytes = Some(24_000_000);
        let mut known_b = AppEntry::new("known-b", "Known B", AppSource::Registry);
        known_b.estimated_size_bytes = Some(24_000_000);

        for theme in THEMES {
            for (apps, expected) in [
                (vec![unknown.clone()], "1 app".to_string()),
                (vec![unknown.clone(), unknown.clone()], "2 apps".to_string()),
                (
                    vec![known_a.clone(), known_b.clone()],
                    format!("2 apps · {}", format_size(Some(48_000_000))),
                ),
            ] {
                let mut wizard = WizardState::default();
                wizard.open(apps);
                let (commands, _rx) = mpsc::channel();
                let dead = BTreeSet::new();
                let shapes = paint(1100.0, 900.0, theme, |ui| {
                    super::show(ui, &mut wizard, &commands, false, &dead);
                });
                let labels: Vec<String> =
                    texts(&shapes).into_iter().map(|(text, _)| text).collect();
                assert!(
                    labels.iter().any(|label| label == &expected),
                    "{theme:?}: expected header {expected:?}, got {labels:?}"
                );
                assert!(
                    !labels
                        .iter()
                        .any(|label| label.contains("app(s)") || label.contains("0 B")),
                    "{theme:?}: header leaked placeholder grammar or zero size: {labels:?}"
                );
            }
        }
    }
}
