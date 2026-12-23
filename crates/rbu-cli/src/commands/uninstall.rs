use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::path::Path;

use rbu_core::{
    CleanupEngine, CleanupOptions, CleanupReport, ConfidenceLevel, DeleteMode, JunkReport,
    QueueControl, QueueEvent, QueueEvents, QueueItemStatus, QueueResult, QueueSummary, RunnerDeps,
    UninstallOptions, UninstallQueue,
};
use serde::Serialize;

use crate::cli::UninstallArgs;
use crate::context::Context;
use crate::exit::{CommandError, ExitStatus};
use crate::output;

#[derive(Serialize)]
struct UninstallOutput {
    uninstall: QueueSummary,
    cleanup: Option<CleanupReport>,
    junk: Option<JunkReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preset: Option<PresetOutput>,
}

#[derive(Serialize)]
struct PresetOutput {
    name: Option<String>,
    matched: usize,
    missing: Vec<String>,
}

pub fn run(args: UninstallArgs, context: &Context) -> Result<ExitStatus, CommandError> {
    // A boot-time delete follows whatever sits at a path when the machine
    // restarts, so there is no way to make it safe against a swapped parent.
    // The flag stays documented and is refused before anything is discovered.
    if args.schedule_reboot_delete {
        return Err(CommandError::usage(
            "--schedule-reboot-delete is disabled in this build: a delete scheduled for reboot cannot be made safe. Remove the flag; locked leftovers are skipped instead",
        ));
    }
    if args.targets.is_empty() && args.preset.is_none() {
        return Err(CommandError::fatal(
            "provide at least one APP_ID_OR_LIST_FILE or --preset <PATH>",
            args.json,
        ));
    }
    if args.preset.is_some() && !args.targets.is_empty() {
        return Err(CommandError::fatal(
            "--preset cannot be combined with explicit app targets",
            args.json,
        ));
    }
    let target_ids = if args.preset.is_none() {
        Some(resolve_targets(&args.targets, args.json)?)
    } else {
        None
    };
    let discovered = context.discovery().discover();
    for failure in &discovered.failures {
        eprintln!("warning: {}: {}", failure.provider, failure.message);
    }

    let mut preset_output = None;
    let mut unresolved = 0;
    let selected = if let Some(path) = args.preset.as_deref() {
        let (name, selected, missing) = load_preset_selection(path, &discovered.apps, args.json)?;
        unresolved = missing.len();
        if !missing.is_empty() && !args.json {
            eprintln!(
                "warning: preset app(s) not installed: {}",
                missing.join(", ")
            );
        }
        preset_output = Some(PresetOutput {
            name,
            matched: selected.len(),
            missing,
        });
        selected
    } else {
        let target_ids = target_ids.expect("explicit targets resolved above");
        let by_id: HashMap<String, rbu_core::AppEntry> = discovered
            .apps
            .iter()
            .cloned()
            .map(|app| (app.id.to_ascii_lowercase(), app))
            .collect();
        let mut seen = HashSet::new();
        let mut selected = Vec::new();
        let mut unknown = Vec::new();
        for id in &target_ids {
            if !seen.insert(id.to_ascii_lowercase()) {
                continue;
            }
            match by_id.get(&id.to_ascii_lowercase()) {
                Some(app) => selected.push(app.clone()),
                None => unknown.push(id.clone()),
            }
        }
        if !unknown.is_empty() {
            return Err(CommandError::fatal(
                format!("application id(s) not found: {}", unknown.join(", ")),
                args.json,
            ));
        }
        selected
    };

    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let options = uninstall_options(&args, interactive);

    let (eligible, noninteractive_skipped): (Vec<_>, Vec<_>) = if args.dry_run || interactive {
        (selected.clone(), Vec::new())
    } else {
        selected.iter().cloned().partition(can_run_noninteractive)
    };

    let had_eligible = !eligible.is_empty();
    let mut summary = if had_eligible {
        run_queue(eligible, options, context.runner_deps(), args.json)?
    } else {
        QueueSummary::default()
    };
    for app in noninteractive_skipped {
        if !args.json {
            eprintln!(
                "skipping {}: no silent uninstall command in non-interactive mode",
                app.display_name
            );
        }
        let mut result = QueueResult::new(
            app.id,
            app.display_name,
            app.installer_type,
            QueueItemStatus::Skipped,
        );
        result.message = Some("no silent uninstall command in non-interactive mode".into());
        summary.results.push(result);
    }

    let cleanup = if let Some(level) = args.remove_junk {
        Some(run_cleanup(
            level,
            args.dry_run,
            &discovered.apps,
            &summary,
            context,
        ))
    } else {
        None
    };
    let junk = cleanup.as_ref().map(|(_, report)| report.clone());
    let cleanup_report = cleanup.map(|(cleanup, _)| cleanup);

    // A preset that did not resolve completely leaves the run partial, in a
    // dry run too: what was printed is not what the preset asks for.
    let status = status_for(&summary, cleanup_report.as_ref(), args.dry_run, unresolved);

    if args.json {
        output::print_json(
            &UninstallOutput {
                uninstall: summary,
                cleanup: cleanup_report,
                junk,
                preset: preset_output,
            },
            true,
        )?;
    } else {
        print_text_summary(&summary, cleanup_report.as_ref())?;
    }
    Ok(status)
}

fn resolve_targets(targets: &[String], json: bool) -> Result<Vec<String>, CommandError> {
    if targets.len() == 1 && Path::new(&targets[0]).is_file() {
        let text = std::fs::read_to_string(&targets[0]).map_err(|error| {
            CommandError::fatal(
                format!("failed to read target list {}: {error}", targets[0]),
                json,
            )
        })?;
        // `rbu_core::parse_app_id_list` is the reader the GUI's export is
        // tested against, so a list written by either surface always parses.
        let ids = rbu_core::parse_app_id_list(&text);
        if ids.is_empty() {
            return Err(CommandError::fatal(
                format!("target list is empty: {}", targets[0]),
                json,
            ));
        }
        return Ok(ids);
    }
    Ok(targets.to_vec())
}

fn can_run_noninteractive(app: &rbu_core::AppEntry) -> bool {
    app.source == rbu_core::AppSource::AppX || app.quiet_uninstall_string.is_some()
}

fn select_preset_apps(
    preset: &rbu_core::RbulPreset,
    apps: &[rbu_core::AppEntry],
) -> (Vec<rbu_core::AppEntry>, Vec<String>) {
    let resolution = rbu_core::resolve_preset(preset, apps);
    let selected = resolution
        .selected
        .iter()
        .filter_map(|index| apps.get(*index))
        .cloned()
        .collect();
    (selected, resolution.missing)
}

/// Why a preset cannot be run as written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PresetProblem {
    /// A name fragment that fits more than one installed application.
    Ambiguous(Vec<String>),
    /// Nothing in the preset is installed.
    Empty,
}

fn check_preset(resolution: &rbu_core::PresetResolution) -> Result<(), PresetProblem> {
    if !resolution.ambiguous.is_empty() {
        return Err(PresetProblem::Ambiguous(
            resolution
                .ambiguous
                .iter()
                .map(|entry| entry.reference.clone())
                .collect(),
        ));
    }
    if resolution.selected.is_empty() {
        return Err(PresetProblem::Empty);
    }
    Ok(())
}

impl PresetProblem {
    fn message(&self) -> String {
        match self {
            // Picking one of them would uninstall something the preset never
            // named, so nothing runs until the preset is explicit.
            Self::Ambiguous(references) => format!(
                "preset entr{} match more than one installed application ({}); use the exact application id or the full name",
                if references.len() == 1 { "y" } else { "ies" },
                references.join(", ")
            ),
            Self::Empty => "preset matched no installed applications".to_string(),
        }
    }
}

type LoadedPresetSelection = (Option<String>, Vec<rbu_core::AppEntry>, Vec<String>);

fn load_preset_selection(
    path: &Path,
    apps: &[rbu_core::AppEntry],
    json: bool,
) -> Result<LoadedPresetSelection, CommandError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        CommandError::fatal(
            format!("failed to read preset {}: {error}", path.display()),
            json,
        )
    })?;
    let preset =
        rbu_core::parse_preset_json(&text).map_err(|error| CommandError::fatal(error, json))?;
    let resolution = rbu_core::resolve_preset(&preset, apps);
    check_preset(&resolution).map_err(|problem| CommandError::fatal(problem.message(), json))?;
    let (selected, missing) = select_preset_apps(&preset, apps);
    if selected.is_empty() {
        return Err(CommandError::fatal(
            "preset matched no installed applications",
            json,
        ));
    }
    Ok((preset.name, selected, missing))
}

/// Translate the command-line flags into the queue options the core runner
/// understands. `--kill-locking` is the CLI spelling of the GUI's
/// `kill_locking` wizard option.
fn uninstall_options(args: &UninstallArgs, interactive: bool) -> UninstallOptions {
    UninstallOptions {
        dry_run: args.dry_run,
        quiet: args.quiet || !interactive,
        create_restore_point: args.restore_point,
        auto_kill_locking_processes: args.kill_locking,
        ..UninstallOptions::default()
    }
}

fn run_queue(
    apps: Vec<rbu_core::AppEntry>,
    options: UninstallOptions,
    deps: RunnerDeps,
    json: bool,
) -> Result<QueueSummary, CommandError> {
    let (queue, events) = UninstallQueue::new(apps, options, deps);
    let handle = std::thread::spawn(move || queue.run());
    let QueueEvents { events, control } = events;
    let mut finished = None;
    for event in events {
        if !json {
            print_progress(&event);
        }
        match event {
            QueueEvent::AppAwaitingKillConsent { .. } => {
                let _ = control.send(QueueControl::SkipCurrent);
                if !json {
                    eprintln!("  locking processes detected; skipping (non-interactive)");
                }
            }
            QueueEvent::Finished { summary } => {
                finished = Some(summary);
                break;
            }
            _ => {}
        }
    }
    let summary = handle
        .join()
        .map_err(|_| CommandError::fatal("uninstall worker panicked", json))?;
    Ok(finished.unwrap_or(summary))
}

fn print_progress(event: &QueueEvent) {
    match event {
        QueueEvent::Started { total, dry_run } => {
            eprintln!(
                "{} application(s){}",
                total,
                if *dry_run { " (dry run)" } else { "" }
            );
        }
        QueueEvent::RestorePointCreating => eprintln!("creating restore point"),
        QueueEvent::RestorePointCreated => eprintln!("restore point created"),
        QueueEvent::RestorePointFailed { message } => eprintln!("restore point failed: {message}"),
        QueueEvent::AppStarted { display_name, .. } => eprintln!("uninstalling {display_name}"),
        QueueEvent::AppRetrying {
            attempt,
            reason,
            delay_ms,
            ..
        } => eprintln!("  retry {attempt} after {delay_ms} ms: {reason}"),
        QueueEvent::AppAwaitingKillConsent { .. } => {}
        QueueEvent::AppKillingProcesses { processes, .. } => {
            eprintln!("  terminating {} locking process(es)", processes.len());
        }
        QueueEvent::AppFinished { result } => eprintln!("{}", finished_line(result)),
        QueueEvent::Finished { .. } => {}
    }
}

/// Progress line for one finished app. A skip carries its free-text reason on
/// the result, and printing it keeps the CLI from silently dropping why an app
/// was skipped.
fn finished_line(result: &QueueResult) -> String {
    let label = queue_status_label(result.status);
    let reason = match result.status {
        QueueItemStatus::Skipped => result
            .message
            .as_deref()
            .map(str::trim)
            .filter(|reason| !reason.is_empty()),
        _ => None,
    };
    match reason {
        Some(reason) => format!("  {}: {label} ({reason})", result.display_name),
        None => format!("  {}: {label}", result.display_name),
    }
}

fn queue_status_label(status: QueueItemStatus) -> &'static str {
    match status {
        QueueItemStatus::Pending => "pending",
        QueueItemStatus::Running => "running",
        QueueItemStatus::Succeeded => "succeeded",
        QueueItemStatus::RebootRequired => "reboot required",
        QueueItemStatus::Failed => "failed",
        QueueItemStatus::TimedOut => "timed out",
        QueueItemStatus::Skipped => "skipped",
        QueueItemStatus::DryRun => "dry run",
        QueueItemStatus::Cancelled => "cancelled",
    }
}

fn cleanup_status_label(status: rbu_core::CleanupStatus) -> &'static str {
    match status {
        rbu_core::CleanupStatus::Cleaned => "cleaned",
        rbu_core::CleanupStatus::Recycled => "recycled",
        rbu_core::CleanupStatus::ScheduledForReboot => "scheduled for reboot",
        rbu_core::CleanupStatus::Skipped => "skipped",
        rbu_core::CleanupStatus::Failed => "failed",
        rbu_core::CleanupStatus::DryRun => "dry run",
    }
}

fn job_statuses(dry_run: bool) -> impl Fn(QueueItemStatus) -> bool {
    move |status| {
        matches!(
            status,
            QueueItemStatus::Succeeded | QueueItemStatus::RebootRequired
        ) || (dry_run && status == QueueItemStatus::DryRun)
    }
}

fn junk_partition(
    apps: &[rbu_core::AppEntry],
    summary: &QueueSummary,
    dry_run: bool,
) -> (Vec<rbu_core::AppEntry>, Vec<rbu_core::AppEntry>) {
    let accepted: HashSet<&str> = summary
        .results
        .iter()
        .filter(|result| job_statuses(dry_run)(result.status))
        .map(|result| result.app_id.as_str())
        .collect();
    let mut uninstalled = Vec::new();
    let mut remaining = Vec::new();
    for app in apps {
        if accepted.contains(app.id.as_str()) {
            uninstalled.push(app.clone());
        } else {
            remaining.push(app.clone());
        }
    }
    (uninstalled, remaining)
}

fn run_cleanup(
    level: ConfidenceLevel,
    dry_run: bool,
    apps: &[rbu_core::AppEntry],
    summary: &QueueSummary,
    context: &Context,
) -> (CleanupReport, JunkReport) {
    let (uninstalled, remaining) = junk_partition(apps, summary, dry_run);
    let junk = context.junk_scanner().scan(&uninstalled, &remaining);

    let backup_root = context
        .paths
        .local_appdata
        .as_ref()
        .map(|root: &std::path::PathBuf| {
            rbu_core::staging::backup_run_directory(root, "uninstall")
        });
    let options = CleanupOptions {
        min_confidence: level,
        allow_questionable: level <= ConfidenceLevel::Questionable,
        delete_mode: DeleteMode::RecycleBin,
        // Refused above when asked for; never on by default.
        schedule_reboot_delete: false,
        backup_root,
        dry_run,
        ..CleanupOptions::default()
    };
    let cleanup = CleanupEngine::new(
        context.fs.clone(),
        context.registry.clone(),
        context.registry_writer.clone(),
        context.remover.clone(),
        context.writer.clone(),
        context.paths.clone(),
        options,
    )
    .with_reboot_deleter(context.reboot_deleter())
    .run(&junk.candidates, &uninstalled, &remaining);
    (cleanup, junk)
}

/// `unresolved` counts the preset entries that named no installed application.
fn status_for(
    summary: &QueueSummary,
    cleanup: Option<&CleanupReport>,
    dry_run: bool,
    unresolved: usize,
) -> ExitStatus {
    if summary.aborted {
        return ExitStatus::Failure;
    }
    if dry_run {
        return if unresolved > 0 {
            ExitStatus::Partial
        } else {
            ExitStatus::Success
        };
    }
    let cleanup_failed = cleanup.is_some_and(|report| {
        report.aborted
            || report
                .results
                .iter()
                .any(|result| result.status == rbu_core::CleanupStatus::Failed)
    });
    if summary.failed() > 0 || summary.skipped() > 0 || cleanup_failed || unresolved > 0 {
        return ExitStatus::Partial;
    }
    // Nothing failed, but the machine is not clean until Windows restarts.
    if cleanup.is_some_and(rbu_core::CleanupReport::requires_reboot) {
        return ExitStatus::Reboot;
    }
    if summary.reboot_required() > 0 {
        return ExitStatus::Reboot;
    }
    ExitStatus::Success
}

fn print_text_summary(
    summary: &QueueSummary,
    cleanup: Option<&CleanupReport>,
) -> Result<(), CommandError> {
    let mut text = String::from("STATUS\tAPP_ID\tNAME\tMESSAGE\n");
    for result in &summary.results {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            queue_status_label(result.status),
            output::cell(&result.app_id),
            output::cell(&result.display_name),
            output::cell(result.message.as_deref().unwrap_or("")),
        ));
    }
    if let Some(cleanup) = cleanup {
        text.push_str("\nCLEANUP\tKIND\tDISPLAY\tMESSAGE\n");
        for result in &cleanup.results {
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                cleanup_status_label(result.status),
                result.kind.label(),
                output::cell(&result.display),
                output::cell(&result.message),
            ));
        }
        if cleanup.requires_reboot() {
            text.push_str(&format!(
                "\n{} item(s) scheduled for deletion on reboot; restart Windows to finish\n",
                cleanup.scheduled_for_reboot()
            ));
        }
        if let Some(directory) = &cleanup.backup_directory {
            text.push_str(&format!("\nregistry backup: {}\n", directory.display()));
        }
    }
    output::print_text(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::AppEntry;

    fn app(id: &str) -> AppEntry {
        AppEntry::new(id, id, rbu_core::AppSource::Registry)
    }

    fn result(id: &str, status: QueueItemStatus) -> QueueResult {
        QueueResult::new(id, id, rbu_core::InstallerType::Unknown, status)
    }

    #[test]
    fn junk_partition_keeps_only_completed_uninstalls() {
        let apps = vec![app("ok"), app("reboot"), app("failed"), app("skipped")];
        let summary = QueueSummary {
            results: vec![
                result("ok", QueueItemStatus::Succeeded),
                result("reboot", QueueItemStatus::RebootRequired),
                result("failed", QueueItemStatus::Failed),
                result("skipped", QueueItemStatus::Skipped),
            ],
            aborted: false,
        };
        let (uninstalled, remaining) = junk_partition(&apps, &summary, false);
        assert_eq!(
            uninstalled
                .iter()
                .map(|app| app.id.as_str())
                .collect::<Vec<_>>(),
            ["ok", "reboot"]
        );
        assert_eq!(
            remaining
                .iter()
                .map(|app| app.id.as_str())
                .collect::<Vec<_>>(),
            ["failed", "skipped"]
        );
    }

    #[test]
    fn junk_partition_accepts_dry_run_only_in_dry_run() {
        let apps = vec![app("planned")];
        let summary = QueueSummary {
            results: vec![result("planned", QueueItemStatus::DryRun)],
            aborted: false,
        };
        assert!(junk_partition(&apps, &summary, false).0.is_empty());
        assert_eq!(junk_partition(&apps, &summary, true).0.len(), 1);
    }

    #[test]
    fn skipped_only_run_is_partial_not_failure() {
        let summary = QueueSummary {
            results: vec![result("skipped", QueueItemStatus::Skipped)],
            aborted: false,
        };
        assert_eq!(status_for(&summary, None, false, 0), ExitStatus::Partial);
    }

    fn succeeded(id: &str) -> QueueSummary {
        QueueSummary {
            results: vec![result(id, QueueItemStatus::Succeeded)],
            aborted: false,
        }
    }

    #[test]
    fn a_preset_with_missing_apps_is_partial_even_in_a_dry_run() {
        assert_eq!(
            status_for(&succeeded("ok"), None, true, 0),
            ExitStatus::Success
        );
        assert_eq!(
            status_for(&succeeded("ok"), None, true, 2),
            ExitStatus::Partial,
            "a dry run of an incomplete preset is not a clean run"
        );
        assert_eq!(
            status_for(&succeeded("ok"), None, false, 1),
            ExitStatus::Partial
        );
    }

    #[test]
    fn an_aborted_run_is_a_failure_whatever_else_happened() {
        let aborted = QueueSummary {
            results: vec![result("ok", QueueItemStatus::Succeeded)],
            aborted: true,
        };
        assert_eq!(status_for(&aborted, None, false, 1), ExitStatus::Failure);
    }

    #[test]
    fn an_ambiguous_preset_is_refused_before_anything_runs() {
        let mut both = app("a");
        both.display_name = "Same App".into();
        let mut other = app("b");
        other.display_name = "Same App".into();
        let apps = vec![both, other];
        // A reference by name alone fits both installations.
        let preset =
            rbu_core::parse_preset_json(r#"{"version":1,"apps":[{"id":"","name":"Same App"}]}"#)
                .expect("preset");
        let resolution = rbu_core::resolve_preset(&preset, &apps);
        let problem = check_preset(&resolution).expect_err("two apps share the name");
        assert_eq!(
            problem,
            PresetProblem::Ambiguous(vec!["Same App".to_string()])
        );
        let message = problem.message();
        assert!(
            message.contains("more than one installed application"),
            "{message}"
        );
        assert!(message.contains("Same App"), "{message}");
        assert!(!apps.is_empty());
    }

    #[test]
    fn an_exact_id_resolves_where_a_name_would_be_ambiguous() {
        let mut both = app("a");
        both.display_name = "Same App".into();
        let mut other = app("b");
        other.display_name = "Same App".into();
        let apps = vec![both, other];
        let preset =
            rbu_core::parse_preset_json(r#"{"version":1,"apps":[{"id":"b","name":"Same App"}]}"#)
                .expect("preset");
        let resolution = rbu_core::resolve_preset(&preset, &apps);
        check_preset(&resolution).expect("an exact id is never ambiguous");
        assert_eq!(
            resolution.selected,
            vec![1],
            "only the named id is selected"
        );
    }

    #[test]
    fn skipped_finished_line_includes_the_reason() {
        let mut skipped = result("demo", QueueItemStatus::Skipped);
        skipped.display_name = "Demo App".into();
        skipped.message = Some("uninstaller executable missing".into());
        let line = finished_line(&skipped);
        assert!(line.contains("Demo App"), "{line}");
        assert!(line.contains("skipped"), "{line}");
        assert!(
            line.contains("uninstaller executable missing"),
            "users must see why the app was skipped: {line}"
        );
    }

    #[test]
    fn finished_line_only_shows_reasons_for_skips() {
        let mut blank = result("demo", QueueItemStatus::Skipped);
        blank.message = Some("   ".into());
        assert_eq!(finished_line(&blank), "  demo: skipped");

        let mut succeeded = result("demo", QueueItemStatus::Succeeded);
        succeeded.message = Some("uninstaller exited 0".into());
        assert_eq!(finished_line(&succeeded), "  demo: succeeded");
    }

    #[test]
    fn noninteractive_allows_appx_without_quiet_string() {
        let mut appx = app("appx");
        appx.source = rbu_core::AppSource::AppX;
        assert!(can_run_noninteractive(&appx));

        let mut registry = app("registry");
        registry.source = rbu_core::AppSource::Registry;
        assert!(!can_run_noninteractive(&registry));
        registry.quiet_uninstall_string = Some("uninstall.exe /S".into());
        assert!(can_run_noninteractive(&registry));
    }

    #[test]
    fn kill_locking_maps_onto_the_queue_option() {
        let mut args = UninstallArgs {
            targets: vec!["app-1".into()],
            preset: None,
            quiet: false,
            remove_junk: None,
            restore_point: false,
            kill_locking: false,
            schedule_reboot_delete: false,
            dry_run: false,
            json: false,
        };
        assert!(!uninstall_options(&args, true).auto_kill_locking_processes);

        args.kill_locking = true;
        assert!(uninstall_options(&args, true).auto_kill_locking_processes);
    }

    #[test]
    fn noninteractive_runs_force_quiet_mode() {
        let args = UninstallArgs {
            targets: vec!["app-1".into()],
            preset: None,
            quiet: false,
            remove_junk: None,
            restore_point: false,
            kill_locking: false,
            schedule_reboot_delete: false,
            dry_run: false,
            json: false,
        };
        assert!(!uninstall_options(&args, true).quiet);
        assert!(uninstall_options(&args, false).quiet);
    }

    #[test]
    fn preset_resolution_selects_installed_apps_and_reports_missing() {
        let apps = vec![app("app-1"), app("app-2")];
        let preset = rbu_core::RbulPreset {
            version: 1,
            name: Some("Demo".into()),
            filters: rbu_core::PresetFilters::default(),
            apps: vec![
                rbu_core::PresetApp {
                    id: "app-2".into(),
                    name: "app-2".into(),
                    publisher: None,
                    source: None,
                },
                rbu_core::PresetApp {
                    id: "missing".into(),
                    name: "Missing App".into(),
                    publisher: None,
                    source: None,
                },
            ],
        };
        let (selected, missing) = select_preset_apps(&preset, &apps);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "app-2");
        assert_eq!(missing, vec!["Missing App".to_string()]);
    }

    #[test]
    fn preset_loader_handles_v1_filters_missing_apps_and_rejects_bad_files() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rbu-preset-cli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let apps = vec![app("app-1"), app("app-2")];

        let path = dir.join("filter.rbul");
        std::fs::write(
            &path,
            r#"{"version":1,"name":"Filtered","filters":{"names":["app-2"]}}"#,
        )
        .unwrap();
        let (name, selected, missing) = load_preset_selection(&path, &apps, true).unwrap();
        assert_eq!(name.as_deref(), Some("Filtered"));
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].id, "app-2");
        assert!(missing.is_empty());

        // Unknown hook/command JSON fields are ignored, never executed.
        std::fs::write(
            &path,
            r#"{"version":1,"apps":[{"id":"app-1","name":"app-1"},{"id":"gone","name":"Gone"}],"hooks":{"pre":"calc.exe"}}"#,
        )
        .unwrap();
        let (_, selected, missing) = load_preset_selection(&path, &apps, true).unwrap();
        assert_eq!(selected[0].id, "app-1");
        assert_eq!(missing, vec!["Gone".to_string()]);

        for raw in [
            r#"{"version":2,"apps":[{"id":"app-1","name":"app-1"}]}"#,
            r#"{"version":0}"#,
            r#"not json"#,
        ] {
            std::fs::write(&path, raw).unwrap();
            assert!(
                load_preset_selection(&path, &apps, true).is_err(),
                "must reject {raw}"
            );
        }

        std::fs::write(
            &path,
            r#"{"version":1,"apps":[{"id":"gone","name":"Gone"}]}"#,
        )
        .unwrap();
        assert!(load_preset_selection(&path, &apps, true).is_err());
        assert!(load_preset_selection(&dir.join("missing.rbul"), &apps, true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
