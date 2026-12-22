//! Sequential and parallel uninstall queue with a structured event stream.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::command::{
    is_plain_program_name, parse_command, program_location, quiet_override_tokens, CommandSpec,
    ProgramLocation,
};
use crate::hooks::{run_hook_with_cancel, validate_hook, HookConfig, HookPhase};
use crate::model::{AppEntry, AppSource, InstallerType};
use crate::paths::SystemPaths;
use crate::ports::{FileSystem, RegistryReader, RestorePointService};
use crate::runner::events::{
    QueueControl, QueueEvent, QueueEvents, QueueItemStatus, QueueResult, QueueSummary,
};
use crate::runner::process::{
    AppxRemover, LockingProcess, ProcessControl, ProcessLauncher, ProcessOutcome, RunnerError,
    Sleeper,
};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const CONSENT_POLL: Duration = Duration::from_millis(50);
const MAX_MANUAL_RETRIES: u32 = 3;

/// Argument names that mark a vendor uninstaller as silent. Prefixes (`-`, `/`)
/// and casing are normalized by [`is_silent_argument`] before matching.
const SILENT_FLAGS: &[&str] = &[
    "s",
    "silent",
    "quiet",
    "q",
    "qn",
    "qb",
    "passive",
    "verysilent",
    "norestart",
    "noupdate",
    "noreboot",
    "noinstall",
    "nolicensetool",
    "suppressmsgboxes",
    "suppressprompt",
    "silentuninstall",
    "uninstallsilent",
    "hideui",
    "h",
    "sall",
];

fn is_silent_argument(argument: &str) -> bool {
    let token = argument.trim_matches(|ch: char| ch == '"' || ch == '\'');
    let lowered = token.to_ascii_lowercase();
    let lowered = lowered.trim_start_matches(['-', '/']);
    SILENT_FLAGS.iter().any(|flag| {
        lowered == *flag
            || lowered.starts_with(&format!("{flag}="))
            || lowered.starts_with(&format!("{flag}:"))
    })
}

/// Stable launch orders for a queue, with interactive work first.
///
/// The returned values are indices into `apps`. MSI and launcher-protocol apps
/// keep their caller position because RBU cannot silently redirect them.
pub fn plan_queue_orders(
    apps: &[AppEntry],
    options: &UninstallOptions,
    fs: &dyn FileSystem,
) -> Vec<usize> {
    fn silent_tokens(app: &AppEntry, options: &UninstallOptions) -> Option<String> {
        if !options.quiet {
            return None;
        }
        match options
            .quiet_overrides
            .get(&app.id)
            .and_then(|extra| quiet_override_tokens(extra).ok())
        {
            Some(tokens) if !tokens.is_empty() => Some(tokens.join(" ")),
            _ => None,
        }
    }

    fn is_loud(app: &AppEntry, options: &UninstallOptions, fs: &dyn FileSystem) -> bool {
        if app.installer_type == InstallerType::Msi
            || app
                .uninstaller_command()
                .is_some_and(crate::util::is_launcher_protocol)
        {
            return false;
        }
        let override_tokens = silent_tokens(app, options);
        let commands = if options.quiet {
            [
                app.quiet_uninstall_string.as_deref(),
                app.uninstall_string.as_deref(),
            ]
        } else {
            [app.uninstall_string.as_deref(), None]
        };
        commands
            .into_iter()
            .flatten()
            .find(|value| !value.trim().is_empty())
            .is_none_or(|raw| {
                let parsed = parse_command(raw, fs);
                let silent = override_tokens.is_some()
                    || (!parsed.arguments.is_empty()
                        && parsed
                            .arguments
                            .iter()
                            .any(|argument| is_silent_argument(argument)));
                !silent
            })
    }

    let mut loud = Vec::new();
    let mut quiet = Vec::new();
    for (index, app) in apps.iter().enumerate() {
        if is_loud(app, options, fs) {
            loud.push(index);
        } else {
            quiet.push(index);
        }
    }
    loud.extend(quiet);
    loud
}

/// Options controlling a bulk uninstall run.
#[derive(Debug, Clone)]
pub struct UninstallOptions {
    pub dry_run: bool,
    pub quiet: bool,
    pub create_restore_point: bool,
    pub parallel_non_msi: usize,
    pub timeout: Duration,
    pub max_retries: u32,
    pub retry_delay: Duration,
    pub auto_kill_locking_processes: bool,
    pub consent_timeout: Duration,
    /// Optional pre/post hook commands; empty config disables both.
    pub hooks: HookConfig,
    /// Per-app extra silent arguments, keyed by stable app id. In quiet mode
    /// they are tokenized and appended to the resolved uninstaller; an empty or
    /// malformed entry is ignored so a stale override never fails a run.
    pub quiet_overrides: BTreeMap<String, String>,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            quiet: true,
            create_restore_point: true,
            parallel_non_msi: 1,
            timeout: Duration::from_secs(15 * 60),
            max_retries: 2,
            retry_delay: Duration::from_secs(2),
            auto_kill_locking_processes: false,
            consent_timeout: Duration::from_secs(60),
            hooks: HookConfig::default(),
            quiet_overrides: BTreeMap::new(),
        }
    }
}

/// Services the queue needs from the platform.
pub struct RunnerDeps {
    pub launcher: Arc<dyn ProcessLauncher>,
    pub restore_points: Arc<dyn RestorePointService>,
    pub process_control: Arc<dyn ProcessControl>,
    pub appx_remover: Arc<dyn AppxRemover>,
    pub registry: Arc<dyn RegistryReader>,
    pub fs: Arc<dyn FileSystem>,
    pub sleeper: Arc<dyn Sleeper>,
    /// Whether the current RBU process is elevated.
    pub elevated: bool,
    /// Well-known folders, for the roots a bare uninstaller name is trusted in.
    pub paths: SystemPaths,
}

/// Bulk uninstall state machine.
pub struct UninstallQueue {
    apps: Vec<AppEntry>,
    options: UninstallOptions,
    deps: RunnerDeps,
    control_rx: Receiver<QueueControl>,
    event_tx: Sender<QueueEvent>,
}

impl UninstallQueue {
    /// Create a queue and the channels used by a CLI or GUI.
    pub fn new(
        apps: Vec<AppEntry>,
        options: UninstallOptions,
        deps: RunnerDeps,
    ) -> (Self, QueueEvents) {
        let (event_tx, events) = mpsc::channel();
        let (control_tx, control_rx) = mpsc::channel();
        (
            Self {
                apps,
                options,
                deps,
                control_rx,
                event_tx,
            },
            QueueEvents {
                events,
                control: control_tx,
            },
        )
    }

    /// Run the queue to completion and return the final summary.
    pub fn run(self) -> QueueSummary {
        let Self {
            apps,
            options,
            deps,
            control_rx,
            event_tx,
        } = self;

        let shared = Arc::new(Shared {
            events: Mutex::new(event_tx),
            controls: Mutex::new(control_rx),
            abort: AtomicBool::new(false),
            skip_current: AtomicBool::new(false),
            skipped: Mutex::new(HashSet::new()),
            consents: Mutex::new(HashSet::new()),
            retry_requests: Mutex::new(Vec::new()),
            manual_retries: Mutex::new(HashMap::new()),
            retry_queued: Mutex::new(HashSet::new()),
            active_work: AtomicUsize::new(0),
            running_apps: Mutex::new(HashSet::new()),
            retrying_apps: Mutex::new(HashSet::new()),
            hook_ran: Mutex::new(HashSet::new()),
            terminate_requests: Mutex::new(HashSet::new()),
            active_processes: Mutex::new(HashSet::new()),
            results: Mutex::new((0..apps.len()).map(|_| None).collect()),
            options: options.clone(),
            deps,
        });

        shared.emit(QueueEvent::Started {
            total: apps.len(),
            dry_run: options.dry_run,
        });

        let order = plan_queue_orders(&apps, &options, shared.deps.fs.as_ref());

        if options.dry_run {
            for &index in &order {
                let app = &apps[index];
                let result = dry_run_result(app, &shared);
                shared.store_result(index, result.clone());
                shared.emit(QueueEvent::AppFinished { result });
            }
            return shared.finish(&apps, false);
        }

        let executable = apps.iter().any(has_executable_work);
        if options.create_restore_point && executable {
            shared.emit(QueueEvent::RestorePointCreating);
            let description = format!("rbu: uninstall {} application(s)", apps.len());
            match shared.deps.restore_points.create(&description) {
                Ok(()) => shared.emit(QueueEvent::RestorePointCreated),
                Err(error) => {
                    shared.emit(QueueEvent::RestorePointFailed {
                        message: error.to_string(),
                    });
                    return shared.finish(&apps, true);
                }
            }
        }

        if options.parallel_non_msi <= 1 {
            run_sequential(&shared, &apps, &order);
        } else {
            run_parallel(&shared, &apps, &order);
        }
        drain_pending_retries(&shared, &apps);

        let aborted = shared.aborted();
        shared.finish(&apps, aborted)
    }
}

/// Launcher protocol handlers need a shell handoff RBU does not perform yet.
///
/// The decision is based on the command actually selected, not on the source:
/// a game entry that dedupe merged with a real Uninstall entry still runs its
/// concrete uninstaller.
fn unsupported_launcher_protocol(app: &AppEntry) -> Option<&'static str> {
    let command = app.uninstaller_command()?;
    if !crate::util::is_launcher_protocol(command) {
        return None;
    }
    if command.trim().to_ascii_lowercase().starts_with("steam://") {
        Some("Steam protocol uninstalls are not supported yet")
    } else {
        Some("launcher protocol uninstalls are not supported yet")
    }
}

fn has_executable_work(app: &AppEntry) -> bool {
    if app.source == AppSource::AppX || app.installer_type == InstallerType::AppX {
        return true;
    }
    app.uninstall_string
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
        || app
            .quiet_uninstall_string
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
}

fn run_parallel(shared: &Arc<Shared>, apps: &[AppEntry], order: &[usize]) {
    let mut msi = VecDeque::new();
    let mut others = VecDeque::new();
    for &index in order {
        let app = &apps[index];
        if app.installer_type == InstallerType::Msi {
            msi.push_back(index);
        } else {
            others.push_back(index);
        }
    }

    let workers = shared.options.parallel_non_msi.max(1);
    let queue = Arc::new(Mutex::new(others));
    let msi_queue = Arc::new(Mutex::new(msi));
    let stop = Arc::new(AtomicBool::new(false));

    thread::scope(|scope| {
        if !lock(&msi_queue).is_empty() {
            let shared = Arc::clone(shared);
            let msi_queue = Arc::clone(&msi_queue);
            let stop = Arc::clone(&stop);
            scope.spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    shared.poll_controls();
                    if shared.aborted() {
                        break;
                    }
                    let queued = lock(&msi_queue).pop_front();
                    let index = queued.or_else(|| shared.take_retry_for_lane(apps, Some(true)));
                    if let Some(index) = index {
                        shared.begin_work();
                        run_one(&shared, index, &apps[index]);
                        shared.end_work();
                        continue;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });
        }

        for _ in 0..workers {
            let shared = Arc::clone(shared);
            let queue = Arc::clone(&queue);
            let stop = Arc::clone(&stop);
            scope.spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    shared.poll_controls();
                    if shared.aborted() {
                        break;
                    }
                    let queued = lock(&queue).pop_front();
                    let index = queued.or_else(|| shared.take_retry_for_lane(apps, Some(false)));
                    if let Some(index) = index {
                        shared.begin_work();
                        run_one(&shared, index, &apps[index]);
                        shared.end_work();
                        continue;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });
        }

        // Workers stay alive until every lane, active job and retry request is
        // drained. This avoids the old drain race where the last worker exited
        // between a Retry send and its next control poll.
        loop {
            shared.poll_controls();
            if shared.aborted() {
                break;
            }
            if shared.active_work() == 0
                && lock(&queue).is_empty()
                && lock(&msi_queue).is_empty()
                && shared.retry_requests_empty()
            {
                shared.poll_controls();
                if shared.aborted() {
                    break;
                }
                if shared.active_work() == 0
                    && lock(&queue).is_empty()
                    && lock(&msi_queue).is_empty()
                    && shared.retry_requests_empty()
                {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        stop.store(true, Ordering::SeqCst);
    });
}

fn run_sequential(shared: &Arc<Shared>, apps: &[AppEntry], order: &[usize]) {
    let mut initial: VecDeque<usize> = order.iter().copied().collect();
    loop {
        shared.poll_controls();
        if shared.aborted() {
            break;
        }
        if let Some(index) = initial
            .pop_front()
            .or_else(|| shared.take_retry_for_lane(apps, None))
        {
            run_one(shared, index, &apps[index]);
            continue;
        }
        break;
    }
}

fn drain_pending_retries(shared: &Arc<Shared>, apps: &[AppEntry]) {
    loop {
        shared.poll_controls();
        if shared.aborted() {
            break;
        }
        let Some(index) = shared.take_retry_for_lane(apps, None) else {
            // Close the gap between the last worker checking controls and the
            // final Finished event: a Retry sent during worker exit still runs.
            shared.poll_controls();
            if shared.aborted() {
                break;
            }
            let Some(index) = shared.take_retry_for_lane(apps, None) else {
                break;
            };
            shared.begin_work();
            run_one(shared, index, &apps[index]);
            shared.end_work();
            continue;
        };
        shared.begin_work();
        run_one(shared, index, &apps[index]);
        shared.end_work();
    }
}

fn run_one(shared: &Arc<Shared>, index: usize, app: &AppEntry) {
    shared.mark_running(&app.id);
    run_one_inner(shared, index, app);
    if shared.take_hook_ran(&app.id) {
        run_post_hook(shared, app);
    }
    // Keep the app marked running through its post-hook so a manual Retry
    // cannot overlap the hook for the same app.
    shared.unmark_running(&app.id);
}

fn run_pre_hook(shared: &Shared, app: &AppEntry) -> Result<(), String> {
    if shared.options.dry_run {
        return Ok(());
    }
    let Some(raw) = shared.options.hooks.command_for(HookPhase::Pre) else {
        return Ok(());
    };
    let spec = validate_hook(Some(raw), shared.deps.fs.as_ref())
        .map_err(|error| format!("pre-uninstall hook invalid: {error}"))?
        .ok_or_else(|| "pre-uninstall hook is empty".to_string())?;
    match run_hook_with_cancel(
        shared.deps.launcher.as_ref(),
        &spec,
        app,
        HookPhase::Pre,
        shared.options.timeout,
        || {
            shared.poll_controls();
            shared.aborted()
        },
    ) {
        Ok(outcome) if outcome.succeeded() => Ok(()),
        Ok(outcome) => Err(format!(
            "pre-uninstall hook failed: {}",
            outcome.message.unwrap_or_else(|| "non-zero exit".into())
        )),
        Err(error) => Err(format!("pre-uninstall hook failed: {error}")),
    }
}

fn run_post_hook(shared: &Shared, app: &AppEntry) {
    if shared.options.dry_run {
        return;
    }
    if shared.aborted() {
        return;
    }
    let Some(raw) = shared.options.hooks.command_for(HookPhase::Post) else {
        return;
    };
    let result = validate_hook(Some(raw), shared.deps.fs.as_ref()).and_then(|spec| {
        let spec = spec.ok_or_else(|| "post-uninstall hook is empty".to_string())?;
        run_hook_with_cancel(
            shared.deps.launcher.as_ref(),
            &spec,
            app,
            HookPhase::Post,
            shared.options.timeout,
            || {
                shared.poll_controls();
                shared.aborted()
            },
        )
        .map_err(|error| format!("post-uninstall hook failed: {error}"))
    });
    match result {
        Ok(outcome) if outcome.succeeded() => {}
        Ok(outcome) => tracing::warn!(
            app_id = %app.id,
            message = outcome.message.as_deref().unwrap_or("post-uninstall hook failed"),
            "post-uninstall hook warning; uninstall result unchanged"
        ),
        Err(message) => tracing::warn!(
            app_id = %app.id,
            message = %message,
            "post-uninstall hook warning; uninstall result unchanged"
        ),
    }
}

fn pre_hook_failure_result(shared: &Shared, app: &AppEntry, message: String) -> QueueResult {
    if shared.aborted() {
        result_for(
            app,
            QueueItemStatus::Cancelled,
            0,
            Some("queue aborted".into()),
        )
    } else {
        result_for(app, QueueItemStatus::Failed, 0, Some(message))
    }
}

fn run_one_inner(shared: &Arc<Shared>, index: usize, app: &AppEntry) {
    shared.poll_controls();

    if shared.aborted() {
        return;
    }
    // A TerminateHung sent just as a previous attempt exited must never kill
    // the next manual retry of this app.
    shared.clear_terminate_request(&app.id);
    // Consume the one-shot flag even when the app is already skipped by id.
    let skip_current = shared.take_skip_current();
    if skip_current || shared.is_skipped(&app.id) {
        let result = result_for(app, QueueItemStatus::Skipped, 0, Some("skipped".into()));
        finish_result(shared, index, result);
        return;
    }

    if let Some(reason) = unsupported_launcher_protocol(app) {
        let result = result_for(app, QueueItemStatus::Skipped, 0, Some(reason.into()));
        finish_result(shared, index, result);
        return;
    }

    if app.source == AppSource::AppX || app.installer_type == InstallerType::AppX {
        if let Err(message) = run_pre_hook(shared, app) {
            let result = pre_hook_failure_result(shared, app, message);
            finish_result(shared, index, result);
            return;
        }
        shared.mark_hook_ran(&app.id);
        run_appx(shared, index, app);
        return;
    }

    let (command, interactive) = match command_for(app, shared) {
        Ok(value) => value,
        Err(message) => {
            let result = result_for(app, QueueItemStatus::Skipped, 0, Some(message));
            finish_result(shared, index, result);
            return;
        }
    };
    let chromium_uninstaller = is_chromium_uninstaller(&command);
    // Only a path we can address at exit time counts as removal evidence. A
    // bare executable name resolved via PATH stays unknown rather than becoming
    // a false positive when the name is absent from RBU's working directory.
    let known_uninstaller = (command.program.is_absolute()
        || shared.deps.fs.exists(&command.program))
    .then(|| command.program.clone());

    if let Err(reason) = shared.acquire_locks(app) {
        let status = if shared.aborted() {
            QueueItemStatus::Cancelled
        } else {
            QueueItemStatus::Skipped
        };
        let result = result_for(app, status, 0, Some(reason));
        finish_result(shared, index, result);
        return;
    }

    if let Err(message) = run_pre_hook(shared, app) {
        let result = pre_hook_failure_result(shared, app, message);
        finish_result(shared, index, result);
        return;
    }

    let mut attempt = 0u32;
    let max_attempts = if interactive {
        1
    } else {
        shared.options.max_retries + 1
    };
    let mut last_code = None;

    loop {
        shared.poll_controls();
        if shared.aborted() {
            let result = result_for(
                app,
                QueueItemStatus::Cancelled,
                attempt,
                Some("queue aborted".into()),
            );
            finish_result(shared, index, result);
            return;
        }
        if shared.take_skip_current() || shared.is_skipped(&app.id) {
            let result = result_for(
                app,
                QueueItemStatus::Skipped,
                attempt,
                Some("skipped".into()),
            );
            finish_result(shared, index, result);
            return;
        }

        attempt += 1;
        shared.emit(QueueEvent::AppStarted {
            app_id: app.id.clone(),
            display_name: app.display_name.clone(),
            attempt,
            command: command.command_line(),
        });

        shared.mark_hook_ran(&app.id);
        match run_process(shared, &app.id, &command) {
            Ok(RunOutcome::Exited(code)) => {
                last_code = Some(code);
                match classify_exit(code, chromium_uninstaller) {
                    ExitKind::Success | ExitKind::Reboot | ExitKind::Cancelled => {
                        let status = match classify_exit(code, chromium_uninstaller) {
                            ExitKind::Success => QueueItemStatus::Succeeded,
                            ExitKind::Reboot => QueueItemStatus::RebootRequired,
                            _ => QueueItemStatus::Cancelled,
                        };
                        let message = match status {
                            QueueItemStatus::RebootRequired => Some("reboot required".into()),
                            QueueItemStatus::Cancelled => {
                                Some("uninstall cancelled by user or installer".into())
                            }
                            _ => None,
                        };
                        let result = result_for(app, status, attempt, message).with_exit(code);
                        finish_result(shared, index, result);
                        return;
                    }
                    ExitKind::Retryable
                        if removal_verified(
                            app,
                            shared.deps.registry.as_ref(),
                            shared.deps.fs.as_ref(),
                            known_uninstaller.as_deref(),
                        ) =>
                    {
                        let result = result_for(
                            app,
                            QueueItemStatus::Succeeded,
                            attempt,
                            Some(format!(
                                "Uninstaller exited with code {code}, but the app was removed"
                            )),
                        )
                        .with_exit(code);
                        finish_result(shared, index, result);
                        return;
                    }
                    ExitKind::Retryable
                        if code == 1603
                            && app.installer_type == InstallerType::Msi
                            && !interactive
                            && !shared.deps.elevated =>
                    {
                        let result = result_for(
                            app,
                            QueueItemStatus::Failed,
                            attempt,
                            Some(
                                "Exit 1603: Windows Installer cannot elevate in /qn quiet mode; restart RBU as admin or disable Quiet mode"
                                    .into(),
                            ),
                        )
                            .with_exit(code);
                        finish_result(shared, index, result);
                        return;
                    }
                    ExitKind::Retryable
                        if code == 1618 && app.installer_type == InstallerType::Msi =>
                    {
                        let retry_allowed = attempt < max_attempts;
                        if !retry_allowed {
                            let result = result_for(
                                app,
                                QueueItemStatus::Failed,
                                attempt,
                                Some("Windows Installer remained busy".into()),
                            )
                            .with_exit(code);
                            finish_result(shared, index, result);
                            return;
                        }
                        match wait_before_retry(shared, app, attempt, Some(code), "installer busy")
                        {
                            RetryWaitOutcome::Elapsed => {}
                            RetryWaitOutcome::Skipped => {
                                let result = result_for(
                                    app,
                                    QueueItemStatus::Skipped,
                                    attempt,
                                    Some("skipped".into()),
                                );
                                finish_result(shared, index, result);
                                return;
                            }
                            RetryWaitOutcome::Aborted => {
                                let result = result_for(
                                    app,
                                    QueueItemStatus::Cancelled,
                                    attempt,
                                    Some("queue aborted".into()),
                                );
                                finish_result(shared, index, result);
                                return;
                            }
                        }
                    }
                    ExitKind::Retryable => {
                        let message = failure_message(code, chromium_uninstaller);
                        let retry_allowed = attempt < max_attempts;
                        if !retry_allowed {
                            let result =
                                result_for(app, QueueItemStatus::Failed, attempt, Some(message))
                                    .with_exit(code);
                            finish_result(shared, index, result);
                            return;
                        }
                        match wait_before_retry(
                            shared,
                            app,
                            attempt,
                            Some(code),
                            "uninstall failed",
                        ) {
                            RetryWaitOutcome::Elapsed => {}
                            RetryWaitOutcome::Skipped => {
                                let result = result_for(
                                    app,
                                    QueueItemStatus::Skipped,
                                    attempt,
                                    Some("skipped".into()),
                                );
                                finish_result(shared, index, result);
                                return;
                            }
                            RetryWaitOutcome::Aborted => {
                                let result = result_for(
                                    app,
                                    QueueItemStatus::Cancelled,
                                    attempt,
                                    Some("queue aborted".into()),
                                );
                                finish_result(shared, index, result);
                                return;
                            }
                        }
                    }
                }
            }
            Ok(RunOutcome::Terminated) => {
                let result = result_for(
                    app,
                    QueueItemStatus::Failed,
                    attempt,
                    Some("Terminated by user".into()),
                )
                .with_exit(last_code.unwrap_or(0));
                finish_result(shared, index, result);
                return;
            }
            Ok(RunOutcome::TimedOut) => {
                let retry_allowed = attempt < max_attempts;
                if !retry_allowed {
                    let result = result_for(
                        app,
                        QueueItemStatus::TimedOut,
                        attempt,
                        Some("uninstall timed out".into()),
                    );
                    finish_result(shared, index, result);
                    return;
                }
                match wait_before_retry(shared, app, attempt, None, "uninstall timed out") {
                    RetryWaitOutcome::Elapsed => {}
                    RetryWaitOutcome::Skipped => {
                        let result = result_for(
                            app,
                            QueueItemStatus::Skipped,
                            attempt,
                            Some("skipped".into()),
                        );
                        finish_result(shared, index, result);
                        return;
                    }
                    RetryWaitOutcome::Aborted => {
                        let result = result_for(
                            app,
                            QueueItemStatus::Cancelled,
                            attempt,
                            Some("queue aborted".into()),
                        );
                        finish_result(shared, index, result);
                        return;
                    }
                }
            }
            Ok(RunOutcome::Skipped) => {
                let result = result_for(
                    app,
                    QueueItemStatus::Skipped,
                    attempt,
                    Some("skipped".into()),
                );
                finish_result(shared, index, result);
                return;
            }
            Ok(RunOutcome::Aborted) => {
                let result = result_for(
                    app,
                    QueueItemStatus::Cancelled,
                    attempt,
                    Some("queue aborted".into()),
                );
                finish_result(shared, index, result);
                return;
            }
            Err(error) => {
                let result = result_for(
                    app,
                    QueueItemStatus::Failed,
                    attempt,
                    Some(error.to_string()),
                );
                // A launch that never produced a process has no exit code; only
                // report the last observed code when the installer actually ran.
                let result = match last_code {
                    Some(code) => result.with_exit(code),
                    None => result,
                };
                finish_result(shared, index, result);
                return;
            }
        }
    }
}

fn run_appx(shared: &Arc<Shared>, index: usize, app: &AppEntry) {
    let Some(full_name) = app.id.strip_prefix("appx:") else {
        let result = result_for(
            app,
            QueueItemStatus::Skipped,
            0,
            Some("missing AppX package full name".into()),
        );
        finish_result(shared, index, result);
        return;
    };
    shared.emit(QueueEvent::AppStarted {
        app_id: app.id.clone(),
        display_name: app.display_name.clone(),
        attempt: 1,
        command: format!("RemovePackageAsync({full_name})"),
    });
    match shared.deps.appx_remover.remove(full_name) {
        Ok(()) => {
            let result = result_for(app, QueueItemStatus::Succeeded, 1, None);
            finish_result(shared, index, result);
        }
        Err(error) => {
            let result = result_for(
                app,
                QueueItemStatus::Failed,
                1,
                Some(format!("AppX removal failed: {error}")),
            );
            finish_result(shared, index, result);
        }
    }
}

fn command_for(app: &AppEntry, shared: &Shared) -> Result<(CommandSpec, bool), String> {
    let (raw, interactive) = if shared.options.quiet {
        if let Some(quiet) = app
            .quiet_uninstall_string
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            (quiet, false)
        } else if let Some(normal) = app
            .uninstall_string
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            (normal, true)
        } else {
            return Err("no uninstall command".into());
        }
    } else if let Some(normal) = app
        .uninstall_string
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    {
        (normal, true)
    } else {
        return Err("no uninstall command".into());
    };

    let parsed = parse_command(raw, shared.deps.fs.as_ref());
    if parsed.program.as_os_str().is_empty() {
        return Err("uninstall command has no executable".into());
    }
    // A relative program (`bin\uninstall.exe`, `.\uninstall.exe`, `C:un.exe`)
    // is located through the current directory and the loader's search order,
    // neither of which the entry controls: refused rather than guessed. A bare
    // name is joined to a search directory, so it has to be a plain file name.
    match program_location(&parsed.program) {
        ProgramLocation::Relative => {
            return Err(format!(
                "uninstaller program must be an absolute path or a bare name, not a path relative to the current directory: {}",
                parsed.program.display()
            ));
        }
        ProgramLocation::Bare if !is_plain_program_name(&parsed.program) => {
            return Err(format!(
                "uninstaller program is not a usable file name: {}",
                parsed.program.display()
            ));
        }
        ProgramLocation::Absolute
            if !parsed.program_exists
                && !parsed.program.as_os_str().to_string_lossy().contains('%') =>
        {
            return Err(format!(
                "uninstaller not found: {}",
                parsed.program.display()
            ));
        }
        _ => {}
    }

    let working_directory = app
        .install_location
        .as_ref()
        .filter(|path| shared.deps.fs.is_dir(path))
        .cloned();
    let mut spec = CommandSpec::from_parsed(&parsed);
    spec.working_directory = working_directory;
    // The package manager's name proves nothing about the executable it
    // starts: `winget` is trusted in the folders WinGet itself lives in, not
    // in whichever `PATH` entry comes first. The same holds for any bare name
    // in a registry uninstall string, which may only start from the
    // application's own folder or the Windows directory.
    spec.owner_roots = Some(owner_roots(app, &shared.deps.paths));
    // Quiet overrides only make sense for a silent run: the user is supplying
    // the silent switches the installer could not be classified for. They go
    // straight into argv, never through a shell, and they turn the interactive
    // fallback into a silent invocation.
    let mut overridden = false;
    if shared.options.quiet {
        if let Some(tokens) = shared
            .options
            .quiet_overrides
            .get(&app.id)
            .and_then(|extra| quiet_override_tokens(extra).ok())
        {
            if !tokens.is_empty() {
                spec.push_arguments(tokens);
                overridden = true;
            }
        }
    }
    Ok((spec, interactive && !overridden))
}

/// Folders a bare program name in `app`'s uninstall command may start from.
pub fn owner_roots(app: &AppEntry, paths: &SystemPaths) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = app.install_location.iter().cloned().collect();
    let manager: Vec<Option<PathBuf>> = match app.source {
        AppSource::Winget => vec![paths
            .local_appdata
            .as_ref()
            .map(|root| root.join(r"Microsoft\WindowsApps"))],
        AppSource::Scoop => vec![
            paths.scoop_root.as_ref().map(|root| root.join("shims")),
            paths
                .scoop_root
                .as_ref()
                .map(|root| root.join(r"apps\scoop\current")),
        ],
        AppSource::Chocolatey => vec![paths
            .chocolatey_lib
            .as_ref()
            .and_then(|lib| lib.parent().map(|root| root.join("bin")))],
        _ => Vec::new(),
    };
    roots.extend(manager.into_iter().flatten());
    roots
}

/// Outcome of one launched process, distinguishing control-driven stops from
/// a real exit so no exit code is ever fabricated for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunOutcome {
    Exited(i32),
    TimedOut,
    Terminated,
    Skipped,
    Aborted,
}

fn run_process(
    shared: &Shared,
    app_id: &str,
    command: &CommandSpec,
) -> Result<RunOutcome, RunnerError> {
    let mut process = shared.deps.launcher.launch(command)?;
    shared.set_active_process(app_id);
    let started = Instant::now();

    loop {
        shared.poll_controls();
        if shared.aborted() {
            let _ = process.terminate();
            shared.clear_active_process(app_id);
            return Ok(RunOutcome::Aborted);
        }
        if shared.take_skip_current() {
            let _ = process.terminate();
            shared.clear_active_process(app_id);
            return Ok(RunOutcome::Skipped);
        }

        if shared.take_terminate_request(app_id) {
            let _ = process.terminate();
            shared.clear_active_process(app_id);
            return Ok(RunOutcome::Terminated);
        }

        let elapsed = started.elapsed();
        if elapsed >= shared.options.timeout {
            let _ = process.terminate();
            shared.clear_active_process(app_id);
            return Ok(RunOutcome::TimedOut);
        }
        let slice = POLL_INTERVAL.min(shared.options.timeout - elapsed);
        match process.wait(slice) {
            Ok(ProcessOutcome::Exited(code)) => {
                // A control may have arrived while wait was blocked; Abort must
                // win over a just-finished process so every lane stops.
                shared.poll_controls();
                shared.clear_active_process(app_id);
                if shared.aborted() {
                    return Ok(RunOutcome::Aborted);
                }
                return Ok(RunOutcome::Exited(code));
            }
            Ok(ProcessOutcome::TimedOut) => continue,
            Err(error) => {
                let _ = process.terminate();
                shared.clear_active_process(app_id);
                return Err(error);
            }
        }
    }
}

/// Why a retry wait ended: the delay elapsed, or a control stopped it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryWaitOutcome {
    Elapsed,
    Skipped,
    Aborted,
}

fn wait_before_retry(
    shared: &Shared,
    app: &AppEntry,
    attempt: u32,
    exit_code: Option<i32>,
    reason: &str,
) -> RetryWaitOutcome {
    let factor = 1u32 << attempt.saturating_sub(1).min(5);
    let delay = shared.options.retry_delay.saturating_mul(factor);
    shared.emit(QueueEvent::AppRetrying {
        app_id: app.id.clone(),
        attempt: attempt + 1,
        exit_code,
        delay_ms: delay.as_millis().min(u128::from(u32::MAX)) as u64,
        reason: reason.to_string(),
    });

    shared.set_retrying(&app.id, true);
    let deadline = Instant::now() + delay;
    while Instant::now() < deadline {
        shared.poll_controls();
        if shared.aborted() {
            shared.set_retrying(&app.id, false);
            return RetryWaitOutcome::Aborted;
        }
        if shared.take_skip_current() || shared.is_skipped(&app.id) {
            shared.set_retrying(&app.id, false);
            return RetryWaitOutcome::Skipped;
        }
        if shared.take_retry_request(&app.id) {
            shared.set_retrying(&app.id, false);
            return RetryWaitOutcome::Elapsed;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        shared
            .deps
            .sleeper
            .sleep(remaining.min(Duration::from_millis(100)));
    }
    shared.poll_controls();
    shared.set_retrying(&app.id, false);
    if shared.aborted() {
        return RetryWaitOutcome::Aborted;
    }
    if shared.take_skip_current() || shared.is_skipped(&app.id) {
        return RetryWaitOutcome::Skipped;
    }
    let _ = shared.take_retry_request(&app.id);
    RetryWaitOutcome::Elapsed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitKind {
    Success,
    Reboot,
    Cancelled,
    Retryable,
}

fn is_chromium_uninstaller(command: &CommandSpec) -> bool {
    command
        .program
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("setup.exe"))
        && command
            .arguments
            .iter()
            .any(|argument| argument.as_str().eq_ignore_ascii_case("--uninstall"))
}

fn classify_exit(code: i32, chromium: bool) -> ExitKind {
    match code {
        0 => ExitKind::Success,
        3010 | 1641 => ExitKind::Reboot,
        1602 | 1223 => ExitKind::Cancelled,
        19 if chromium => ExitKind::Success,
        29 if chromium => ExitKind::Reboot,
        21 if chromium => ExitKind::Cancelled,
        _ => ExitKind::Retryable,
    }
}

fn failure_message(code: i32, chromium: bool) -> String {
    if chromium && code == 20 {
        "Chromium uninstaller failed: UNINSTALL_FAILED (20); the app is still installed".into()
    } else if chromium {
        format!("Chromium uninstaller exited with code {code}; the app is still installed")
    } else {
        format!("uninstaller exited with code {code}")
    }
}

/// A non-zero exit still counts as removed only when at least one reliable
/// ownership signal was checked and every known signal is now absent.
fn removal_verified(
    app: &AppEntry,
    registry: &dyn RegistryReader,
    fs: &dyn FileSystem,
    uninstaller: Option<&Path>,
) -> bool {
    let mut checked = false;
    if let Some(key) = app.registry_key.as_ref() {
        checked = true;
        match registry.key_exists(key) {
            Ok(false) => {}
            Ok(true) | Err(_) => return false,
        }
    }
    if let Some(path) = uninstaller.filter(|path| !path.as_os_str().is_empty()) {
        checked = true;
        if fs.exists(path) {
            return false;
        }
    }
    checked
}

fn dry_run_result(app: &AppEntry, shared: &Shared) -> QueueResult {
    if let Some(reason) = unsupported_launcher_protocol(app) {
        return result_for(app, QueueItemStatus::DryRun, 0, Some(reason.into()));
    }
    if app.source == AppSource::AppX || app.installer_type == InstallerType::AppX {
        return result_for(
            app,
            QueueItemStatus::DryRun,
            0,
            Some(format!(
                "RemovePackageAsync({})",
                app.id.trim_start_matches("appx:")
            )),
        );
    }
    match command_for(app, shared) {
        Ok((command, _)) => result_for(
            app,
            QueueItemStatus::DryRun,
            0,
            Some(command.command_line()),
        ),
        Err(message) => result_for(app, QueueItemStatus::DryRun, 0, Some(message)),
    }
}

fn result_for(
    app: &AppEntry,
    status: QueueItemStatus,
    attempts: u32,
    message: Option<String>,
) -> QueueResult {
    QueueResult {
        app_id: app.id.clone(),
        display_name: app.display_name.clone(),
        installer_type: app.installer_type,
        status,
        exit_code: None,
        attempts,
        message,
    }
}

fn finish_result(shared: &Shared, index: usize, result: QueueResult) {
    // Commit before emitting: a receiver reacting to AppFinished with Retry
    // must observe the stored failure and the cleared in-flight marker.
    shared.store_result(index, result.clone());
    lock(&shared.retry_queued).remove(&index);
    shared.clear_active_process(&result.app_id);
    shared.emit(QueueEvent::AppFinished { result });
}

trait WithExit {
    fn with_exit(self, code: i32) -> Self;
}

impl WithExit for QueueResult {
    fn with_exit(mut self, code: i32) -> Self {
        self.exit_code = Some(code);
        self
    }
}

struct Shared {
    events: Mutex<Sender<QueueEvent>>,
    controls: Mutex<Receiver<QueueControl>>,
    abort: AtomicBool,
    skip_current: AtomicBool,
    skipped: Mutex<HashSet<String>>,
    consents: Mutex<HashSet<String>>,
    retry_requests: Mutex<Vec<String>>,
    manual_retries: Mutex<HashMap<String, u32>>,
    retry_queued: Mutex<HashSet<usize>>,
    active_work: AtomicUsize,
    running_apps: Mutex<HashSet<String>>,
    retrying_apps: Mutex<HashSet<String>>,
    hook_ran: Mutex<HashSet<String>>,
    terminate_requests: Mutex<HashSet<String>>,
    active_processes: Mutex<HashSet<String>>,
    results: Mutex<Vec<Option<QueueResult>>>,
    options: UninstallOptions,
    deps: RunnerDeps,
}

impl Shared {
    fn emit(&self, event: QueueEvent) {
        let sender = lock(&self.events);
        let _ = sender.send(event);
    }

    fn aborted(&self) -> bool {
        self.abort.load(Ordering::SeqCst)
    }

    fn take_skip_current(&self) -> bool {
        self.skip_current.swap(false, Ordering::SeqCst)
    }

    fn is_skipped(&self, app_id: &str) -> bool {
        lock(&self.skipped).contains(app_id)
    }

    fn poll_controls(&self) {
        let controls = lock(&self.controls);
        loop {
            match controls.try_recv() {
                Ok(QueueControl::Abort) => {
                    self.abort.store(true, Ordering::SeqCst);
                }
                Ok(QueueControl::SkipCurrent) => {
                    self.skip_current.store(true, Ordering::SeqCst);
                }
                Ok(QueueControl::SkipApp { app_id }) => {
                    lock(&self.skipped).insert(app_id);
                }
                Ok(QueueControl::AllowKill { app_id }) => {
                    lock(&self.consents).insert(app_id);
                }
                Ok(QueueControl::Retry { app_id }) => {
                    lock(&self.retry_requests).push(app_id);
                }
                Ok(QueueControl::TerminateHung { app_id }) => {
                    lock(&self.terminate_requests).insert(app_id);
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
    }

    fn take_retry_request(&self, app_id: &str) -> bool {
        let mut requests = lock(&self.retry_requests);
        let Some(position) = requests.iter().position(|id| id == app_id) else {
            return false;
        };
        requests.remove(position);
        true
    }

    fn retry_requests_empty(&self) -> bool {
        lock(&self.retry_requests).is_empty()
    }

    fn take_retry_for_lane(&self, apps: &[AppEntry], lane_msi: Option<bool>) -> Option<usize> {
        let mut requests = lock(&self.retry_requests);
        if requests.is_empty() {
            return None;
        }
        let running = lock(&self.running_apps).clone();
        let retrying = lock(&self.retrying_apps).clone();
        let mut index = 0;
        while index < requests.len() {
            let app_id = requests[index].clone();
            let Some(app_index) = apps.iter().position(|app| app.id == app_id) else {
                requests.remove(index);
                continue;
            };
            let app = &apps[app_index];
            let is_msi = app.installer_type == InstallerType::Msi;
            if lane_msi.is_some_and(|want_msi| want_msi != is_msi) {
                index += 1;
                continue;
            }
            if running.contains(&app_id) || retrying.contains(&app_id) {
                index += 1;
                continue;
            }
            requests.remove(index);
            let failed = lock(&self.results)
                .get(app_index)
                .and_then(Option::as_ref)
                .is_some_and(|result| {
                    matches!(
                        result.status,
                        QueueItemStatus::Failed | QueueItemStatus::TimedOut
                    )
                });
            if !failed {
                continue;
            }
            let mut queued = lock(&self.retry_queued);
            if queued.contains(&app_index) {
                continue;
            }
            let mut retries = lock(&self.manual_retries);
            let count = retries.entry(app_id).or_insert(0);
            if *count >= MAX_MANUAL_RETRIES {
                continue;
            }
            *count += 1;
            queued.insert(app_index);
            return Some(app_index);
        }
        None
    }

    fn begin_work(&self) {
        self.active_work.fetch_add(1, Ordering::SeqCst);
    }

    fn end_work(&self) {
        self.active_work.fetch_sub(1, Ordering::SeqCst);
    }

    fn active_work(&self) -> usize {
        self.active_work.load(Ordering::SeqCst)
    }

    fn mark_running(&self, app_id: &str) {
        lock(&self.running_apps).insert(app_id.to_owned());
    }

    fn unmark_running(&self, app_id: &str) {
        lock(&self.running_apps).remove(app_id);
    }

    fn set_retrying(&self, app_id: &str, retrying: bool) {
        if retrying {
            lock(&self.retrying_apps).insert(app_id.to_owned());
        } else {
            lock(&self.retrying_apps).remove(app_id);
        }
    }

    fn mark_hook_ran(&self, app_id: &str) {
        lock(&self.hook_ran).insert(app_id.to_owned());
    }

    fn take_hook_ran(&self, app_id: &str) -> bool {
        lock(&self.hook_ran).remove(app_id)
    }

    fn take_terminate_request(&self, app_id: &str) -> bool {
        lock(&self.terminate_requests).remove(app_id)
    }

    fn clear_terminate_request(&self, app_id: &str) {
        lock(&self.terminate_requests).remove(app_id);
    }

    fn set_active_process(&self, app_id: &str) {
        lock(&self.active_processes).insert(app_id.to_owned());
    }

    fn clear_active_process(&self, app_id: &str) {
        lock(&self.active_processes).remove(app_id);
        lock(&self.terminate_requests).remove(app_id);
    }

    /// Take the locks the uninstall needs. On failure the reason is returned
    /// instead of being emitted as an extra event: `run_one` is the single owner
    /// of the terminal `AppFinished` event, so the wizard never counts one app
    /// twice.
    fn acquire_locks(&self, app: &AppEntry) -> Result<(), String> {
        let Some(location) = app.install_location.as_ref() else {
            return Ok(());
        };
        let processes = self
            .deps
            .process_control
            .find_locking(location)
            .map_err(|error| format!("could not inspect locking processes: {error}"))?;
        if processes.is_empty() {
            return Ok(());
        }

        let kill = if self.options.auto_kill_locking_processes {
            true
        } else {
            self.emit(QueueEvent::AppAwaitingKillConsent {
                app_id: app.id.clone(),
                display_name: app.display_name.clone(),
                processes: processes.clone(),
                timeout_ms: self
                    .options
                    .consent_timeout
                    .as_millis()
                    .min(u128::from(u64::MAX)) as u64,
            });
            match self.wait_for_consent(app, &processes) {
                Consent::Allowed => true,
                Consent::Skipped | Consent::TimedOut | Consent::Aborted => {
                    return Err("locking processes were not released".into());
                }
            }
        };

        if kill {
            self.emit(QueueEvent::AppKillingProcesses {
                app_id: app.id.clone(),
                processes: processes.clone(),
            });
            for process in processes {
                if let Err(error) = self.deps.process_control.terminate(process.pid) {
                    return Err(format!(
                        "could not terminate {} ({}): {error}",
                        process.name, process.pid
                    ));
                }
            }
        }
        Ok(())
    }

    fn wait_for_consent(&self, app: &AppEntry, _processes: &[LockingProcess]) -> Consent {
        let started = Instant::now();
        loop {
            self.poll_controls();
            if self.aborted() {
                return Consent::Aborted;
            }
            let skip_current = self.take_skip_current();
            if skip_current || self.is_skipped(&app.id) {
                return Consent::Skipped;
            }
            if lock(&self.consents).remove(&app.id) {
                return Consent::Allowed;
            }
            if started.elapsed() >= self.options.consent_timeout {
                return Consent::TimedOut;
            }
            self.deps.sleeper.sleep(CONSENT_POLL);
        }
    }

    fn store_result(&self, index: usize, result: QueueResult) {
        if let Some(slot) = lock(&self.results).get_mut(index) {
            *slot = Some(result);
        }
    }

    fn finish(&self, apps: &[AppEntry], aborted: bool) -> QueueSummary {
        let mut stored = lock(&self.results);
        for (index, slot) in stored.iter_mut().enumerate() {
            if slot.is_none() {
                let app = &apps[index];
                *slot = Some(QueueResult {
                    app_id: app.id.clone(),
                    display_name: app.display_name.clone(),
                    installer_type: app.installer_type,
                    status: if aborted {
                        QueueItemStatus::Cancelled
                    } else {
                        QueueItemStatus::Skipped
                    },
                    exit_code: None,
                    attempts: 0,
                    message: Some(if aborted {
                        "queue aborted".into()
                    } else {
                        "not run".into()
                    }),
                });
            }
        }
        let results: Vec<QueueResult> = stored.drain(..).flatten().collect();
        drop(stored);
        let summary = QueueSummary { results, aborted };
        self.emit(QueueEvent::Finished {
            summary: summary.clone(),
        });
        summary
    }
}

enum Consent {
    Allowed,
    Skipped,
    TimedOut,
    Aborted,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::{is_silent_argument, owner_roots, removal_verified, SILENT_FLAGS};
    use crate::model::{AppEntry, AppSource};
    use crate::paths::SystemPaths;
    use crate::ports::{FileSystem, RegistryReader};
    use crate::test_support::{InMemoryFileSystem, MockRegistry};
    use std::path::{Path, PathBuf};

    #[test]
    fn owner_roots_follow_the_entry_source_not_the_program_name() {
        let paths = SystemPaths::for_test(Path::new(r"C:\RBU"));
        let mut app = AppEntry::new("demo", "Demo", AppSource::Registry);
        app.install_location = Some(PathBuf::from(r"C:\Program Files\Demo"));
        assert_eq!(
            owner_roots(&app, &paths),
            [PathBuf::from(r"C:\Program Files\Demo")],
            "a registry entry trusts its own folder only"
        );

        app.source = AppSource::Winget;
        assert_eq!(
            owner_roots(&app, &paths),
            [
                PathBuf::from(r"C:\Program Files\Demo"),
                PathBuf::from(r"C:\RBU\LocalAppData\Microsoft\WindowsApps"),
            ]
        );
        app.source = AppSource::Scoop;
        assert_eq!(
            owner_roots(&app, &paths),
            [
                PathBuf::from(r"C:\Program Files\Demo"),
                PathBuf::from(r"C:\RBU\scoop\shims"),
                PathBuf::from(r"C:\RBU\scoop\apps\scoop\current"),
            ]
        );
        app.source = AppSource::Chocolatey;
        assert_eq!(
            owner_roots(&app, &paths),
            [
                PathBuf::from(r"C:\Program Files\Demo"),
                PathBuf::from(r"C:\RBU\ProgramData\chocolatey\bin"),
            ]
        );

        // Nothing known about where the app lives: no folder is trusted.
        app.source = AppSource::Winget;
        app.install_location = None;
        assert_eq!(
            owner_roots(&app, &SystemPaths::default()),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn removal_verification_rejects_missing_evidence() {
        let app = AppEntry::new("unknown", "Unknown", AppSource::Registry);
        let registry = MockRegistry::new();
        let fs = InMemoryFileSystem::new();
        assert!(
            !removal_verified(
                &app,
                &registry as &dyn RegistryReader,
                &fs as &dyn FileSystem,
                None
            ),
            "neither registry key nor uninstaller path must never count as removed"
        );
    }

    #[test]
    fn silent_flags_are_unique_and_accept_slash_or_dash_prefixes() {
        let mut unique = SILENT_FLAGS.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            SILENT_FLAGS.len(),
            "SILENT_FLAGS must not contain duplicates"
        );
        assert!(
            SILENT_FLAGS
                .iter()
                .all(|flag| !flag.starts_with(['/', '-'])),
            "prefixes are stripped before matching, so stored flags must not carry them"
        );
        for argument in ["/S", "-quiet", "/qn", "--verysilent", "/norestart=1"] {
            assert!(
                is_silent_argument(argument),
                "{argument} must be recognized as a silent flag"
            );
        }
        assert!(!is_silent_argument("/repair"));
    }
}
