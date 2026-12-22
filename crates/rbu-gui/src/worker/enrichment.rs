//! Bounded background enrichment pool: certificate verification and folder-size
//! estimation for scanned apps. Jobs run on dedicated OS threads so the engine
//! worker loop never blocks on `WinVerifyTrust` or directory walks.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use egui::Context;
use rbu_core::{
    estimate_directory_size, uninstaller_executable, AppEntry, CertificateStatus, FileSystem,
    SignatureVerifier, SizeLimits,
};

use super::GuiEvent;

pub const ENRICHMENT_WORKERS: usize = 2;
/// Shared join budget when the handle is dropped; an in-flight OS call gets
/// detached rather than blocking worker shutdown indefinitely.
const SHUTDOWN_JOIN_BUDGET: Duration = Duration::from_millis(250);

struct EnrichJob {
    generation: u64,
    /// `None` is a wake-up ping used by cancel/shutdown.
    app: Option<Arc<AppEntry>>,
}

impl EnrichJob {
    fn wake() -> Self {
        Self {
            generation: 0,
            app: None,
        }
    }
}

#[derive(Default)]
struct Pending {
    generation: u64,
    remaining: usize,
}

/// Owns the enrichment worker threads for one engine worker.
pub struct EnrichmentHandle {
    job_tx: Sender<EnrichJob>,
    current_generation: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    pending: Arc<Mutex<Pending>>,
    event_tx: Sender<GuiEvent>,
    ctx: Context,
    handles: Vec<JoinHandle<()>>,
}

impl EnrichmentHandle {
    pub fn spawn(
        event_tx: Sender<GuiEvent>,
        ctx: Context,
        verifier: Arc<dyn SignatureVerifier>,
        fs: Arc<dyn FileSystem>,
    ) -> Self {
        let (job_tx, job_rx) = mpsc::channel::<EnrichJob>();
        let job_rx = Arc::new(Mutex::new(job_rx));
        let current_generation = Arc::new(AtomicU64::new(0));
        let shutdown = Arc::new(AtomicBool::new(false));
        let pending = Arc::new(Mutex::new(Pending::default()));
        let mut handles = Vec::with_capacity(ENRICHMENT_WORKERS);
        for index in 0..ENRICHMENT_WORKERS {
            let rx = job_rx.clone();
            let generation = current_generation.clone();
            let shutdown = shutdown.clone();
            let pending = pending.clone();
            let event_tx = event_tx.clone();
            let ctx = ctx.clone();
            let verifier = verifier.clone();
            let fs = fs.clone();
            let handle = thread::Builder::new()
                .name(format!("rbu-enrich-{index}"))
                .spawn(move || {
                    worker_loop(
                        rx, generation, shutdown, pending, event_tx, ctx, verifier, fs,
                    );
                })
                .expect("enrichment worker thread starts");
            handles.push(handle);
        }
        Self {
            job_tx,
            current_generation,
            shutdown,
            pending,
            event_tx,
            ctx,
            handles,
        }
    }

    /// Queue work for the apps that still need a signature check or folder size.
    ///
    /// Never blocks on verification or filesystem walks: it only snapshots the
    /// app list and pushes jobs onto the worker channel.
    pub fn schedule_scan(&self, generation: u64, apps: &[AppEntry]) {
        if generation == 0 || self.shutdown.load(Ordering::Acquire) {
            return;
        }
        self.current_generation.store(generation, Ordering::Release);
        let snapshot: Arc<Vec<AppEntry>> = Arc::new(apps.to_vec());
        let mut jobs = Vec::new();
        for app in snapshot.iter() {
            let needs_signature = app.certificate_status == CertificateStatus::Unchecked;
            let needs_size = app.estimated_size_bytes.is_none()
                && app.install_location.is_some()
                && !app.is_system_component;
            if needs_signature || needs_size {
                jobs.push(EnrichJob {
                    generation,
                    app: Some(Arc::new(app.clone())),
                });
            }
        }
        let queued = jobs.len();
        {
            let mut state = lock(&self.pending);
            *state = Pending {
                generation,
                remaining: queued,
            };
        }
        if queued == 0 {
            emit(
                &self.event_tx,
                &self.ctx,
                GuiEvent::EnrichmentFinished { generation },
            );
            return;
        }
        let mut sent = 0;
        for job in jobs {
            if self.job_tx.send(job).is_err() {
                break;
            }
            sent += 1;
        }
        // If the worker threads are gone, account for the unsent jobs so a
        // Future generation is not stuck waiting for a completion event.
        for _ in sent..queued {
            finish_job(
                &self.pending,
                &self.current_generation,
                &self.shutdown,
                &self.event_tx,
                &self.ctx,
                generation,
            );
        }
    }

    /// Invalidate the current generation and wake a waiting worker so it drops
    /// any stale queued jobs without verifying or walking them.
    pub fn cancel(&self) {
        self.current_generation.fetch_add(1, Ordering::AcqRel);
        let _ = self.job_tx.send(EnrichJob::wake());
    }

    #[cfg(test)]
    pub(crate) fn pending_jobs(&self) -> usize {
        lock(&self.pending).remaining
    }
}

impl Drop for EnrichmentHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.current_generation.fetch_add(1, Ordering::AcqRel);
        for _ in 0..ENRICHMENT_WORKERS {
            let _ = self.job_tx.send(EnrichJob::wake());
        }
        let deadline = Instant::now() + SHUTDOWN_JOIN_BUDGET;
        for handle in self.handles.drain(..) {
            while !handle.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn stale(generation: &AtomicU64, shutdown: &AtomicBool, expected: u64) -> bool {
    shutdown.load(Ordering::Acquire) || generation.load(Ordering::Acquire) != expected
}

fn emit(event_tx: &Sender<GuiEvent>, ctx: &Context, event: GuiEvent) {
    let _ = event_tx.send(event);
    ctx.request_repaint();
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    job_rx: Arc<Mutex<Receiver<EnrichJob>>>,
    current_generation: Arc<AtomicU64>,
    shutdown: Arc<AtomicBool>,
    pending: Arc<Mutex<Pending>>,
    event_tx: Sender<GuiEvent>,
    ctx: Context,
    verifier: Arc<dyn SignatureVerifier>,
    fs: Arc<dyn FileSystem>,
) {
    loop {
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let job = {
            let receiver = lock(&job_rx);
            receiver.recv()
        };
        let Ok(job) = job else {
            break;
        };
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        let Some(app) = job.app else {
            continue;
        };
        if stale(&current_generation, &shutdown, job.generation) {
            continue;
        }
        let generation = job.generation;

        if app.certificate_status == CertificateStatus::Unchecked
            && !stale(&current_generation, &shutdown, generation)
        {
            {
                let event = match uninstaller_executable(&app, fs.as_ref()) {
                    Some(path) => {
                        let status = verifier.verify(&path);
                        (!stale(&current_generation, &shutdown, generation)).then(|| {
                            GuiEvent::EnrichmentSignature {
                                app_id: app.id.clone(),
                                generation,
                                status,
                            }
                        })
                    }
                    None => (!stale(&current_generation, &shutdown, generation)).then(|| {
                        GuiEvent::EnrichmentSignatureFailed {
                            app_id: app.id.clone(),
                            generation,
                            message: "No local uninstaller executable".to_owned(),
                        }
                    }),
                };
                if let Some(event) = event {
                    emit(&event_tx, &ctx, event);
                }
            }
        }

        if app.estimated_size_bytes.is_none()
            && !app.is_system_component
            && !stale(&current_generation, &shutdown, generation)
        {
            if let Some(location) = app.install_location.as_deref() {
                let estimated =
                    estimate_directory_size(fs.as_ref(), location, SizeLimits::default());
                if let Some(bytes) = estimated {
                    if !stale(&current_generation, &shutdown, generation) {
                        emit(
                            &event_tx,
                            &ctx,
                            GuiEvent::EnrichmentSize {
                                app_id: app.id.clone(),
                                generation,
                                bytes,
                            },
                        );
                    }
                }
            }
        }

        finish_job(
            &pending,
            &current_generation,
            &shutdown,
            &event_tx,
            &ctx,
            generation,
        );
    }
}

fn finish_job(
    pending: &Mutex<Pending>,
    current_generation: &AtomicU64,
    shutdown: &AtomicBool,
    event_tx: &Sender<GuiEvent>,
    ctx: &Context,
    generation: u64,
) {
    if shutdown.load(Ordering::Acquire) {
        return;
    }
    let finished = {
        let mut state = lock(pending);
        if state.generation == generation && state.remaining > 0 {
            state.remaining -= 1;
            state.remaining == 0
        } else {
            false
        }
    };
    if finished && current_generation.load(Ordering::Acquire) == generation {
        emit(event_tx, ctx, GuiEvent::EnrichmentFinished { generation });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{begin_enrichment, GuiCommand};
    use rbu_core::ports::{DirEntryInfo, DirEntryMeta};
    use rbu_core::AppSource;
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::Condvar;

    #[derive(Default)]
    struct MockFs {
        files: HashSet<PathBuf>,
        dirs: HashSet<PathBuf>,
        entries: HashMap<PathBuf, Vec<DirEntryMeta>>,
        read_delay: Duration,
    }

    impl MockFs {
        fn base(uninstaller: &str, dir: &str, payload_bytes: u64, read_delay: Duration) -> Self {
            let mut fs = Self {
                read_delay,
                ..Self::default()
            };
            fs.files.insert(PathBuf::from(uninstaller));
            fs.dirs.insert(PathBuf::from(dir));
            fs.entries.insert(
                PathBuf::from(dir),
                vec![DirEntryMeta {
                    path: PathBuf::from(dir).join("payload.bin"),
                    is_dir: false,
                    is_file: true,
                    is_reparse_point: false,
                    file_size: payload_bytes,
                }],
            );
            fs
        }
    }

    impl FileSystem for MockFs {
        fn read_dir(&self, path: &Path) -> std::io::Result<Vec<DirEntryInfo>> {
            Ok(self
                .read_dir_meta(path)?
                .into_iter()
                .map(|entry| DirEntryInfo {
                    path: entry.path,
                    is_dir: entry.is_dir,
                    is_file: entry.is_file,
                })
                .collect())
        }

        fn read_to_string(&self, _path: &Path) -> std::io::Result<String> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "mock"))
        }

        fn read_prefix(&self, _path: &Path, _limit: usize) -> std::io::Result<Vec<u8>> {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "mock"))
        }

        fn exists(&self, path: &Path) -> bool {
            self.files.contains(path) || self.dirs.contains(path)
        }

        fn is_dir(&self, path: &Path) -> bool {
            self.dirs.contains(path)
        }

        fn file_size(&self, _path: &Path) -> Option<u64> {
            None
        }

        fn is_reparse_point(&self, _path: &Path) -> bool {
            false
        }

        fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
            Ok(path.to_path_buf())
        }

        fn read_dir_meta(&self, path: &Path) -> std::io::Result<Vec<DirEntryMeta>> {
            if !self.read_delay.is_zero() {
                thread::sleep(self.read_delay);
            }
            Ok(self.entries.get(path).cloned().unwrap_or_default())
        }
    }

    struct StaticVerifier(CertificateStatus);

    impl SignatureVerifier for StaticVerifier {
        fn verify(&self, _path: &Path) -> CertificateStatus {
            self.0
        }
    }

    #[derive(Clone)]
    struct Gate {
        state: Arc<(Mutex<(bool, bool)>, Condvar)>,
    }

    impl Gate {
        fn new() -> Self {
            Self {
                state: Arc::new((Mutex::new((false, false)), Condvar::new())),
            }
        }

        /// Wait until `verify()` has been entered, or time out.
        fn wait_started(&self) -> bool {
            let (lock, condvar) = &*self.state;
            let guard = lock.lock().unwrap();
            let (guard, _) = condvar
                .wait_timeout_while(guard, Duration::from_secs(2), |(started, _)| !*started)
                .unwrap();
            guard.0
        }

        fn release(&self) {
            let (lock, condvar) = &*self.state;
            let mut guard = lock.lock().unwrap();
            guard.1 = true;
            condvar.notify_all();
        }
    }

    struct SlowVerifier {
        gate: Gate,
        status: CertificateStatus,
    }

    impl SignatureVerifier for SlowVerifier {
        fn verify(&self, _path: &Path) -> CertificateStatus {
            let (lock, condvar) = &*self.gate.state;
            let mut guard = lock.lock().unwrap();
            guard.0 = true;
            condvar.notify_all();
            while !guard.1 {
                guard = condvar.wait(guard).unwrap();
            }
            self.status
        }
    }

    fn pending_app(id: &str, uninstaller: &str, dir: &str) -> AppEntry {
        let mut app = AppEntry::new(id, "Pending App", AppSource::Registry);
        app.certificate_status = CertificateStatus::Unchecked;
        app.uninstall_string = Some(format!("\"{uninstaller}\" /S"));
        app.install_location = Some(PathBuf::from(dir));
        app.estimated_size_bytes = None;
        app
    }

    fn receive_until(
        event_rx: &Receiver<GuiEvent>,
        timeout: Duration,
        mut matches: impl FnMut(&GuiEvent) -> bool,
    ) -> Vec<GuiEvent> {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match event_rx.recv_timeout(remaining) {
                Ok(event) => {
                    let done = matches(&event);
                    seen.push(event);
                    if done {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        seen
    }

    #[test]
    fn slow_enrichment_never_blocks_the_engine_command_loop() {
        let (command_tx, command_rx) = mpsc::channel::<GuiCommand>();
        let (event_tx, event_rx) = mpsc::channel::<GuiEvent>();
        let ctx = Context::default();
        let gate = Gate::new();
        let verifier = Arc::new(SlowVerifier {
            gate: gate.clone(),
            status: CertificateStatus::Valid,
        });
        let fs = Arc::new(MockFs::base(
            r"C:\Apps\Pending\uninstall.exe",
            r"C:\Apps\Pending",
            4096,
            Duration::from_millis(60),
        ));
        let handle = EnrichmentHandle::spawn(event_tx.clone(), ctx.clone(), verifier, fs);
        let mut generation = 0;
        let app = pending_app(
            "pending",
            r"C:\Apps\Pending\uninstall.exe",
            r"C:\Apps\Pending",
        );

        let started_at = Instant::now();
        begin_enrichment(&ctx, &event_tx, &handle, &mut generation, &[app]);
        assert!(
            started_at.elapsed() < Duration::from_millis(150),
            "begin_enrichment must only queue jobs; took {:?}",
            started_at.elapsed()
        );
        assert!(gate.wait_started(), "slow verifier was never entered");

        // run_worker's loop is now free to receive and dispatch commands on its
        // own thread while the enrichment worker sits inside verify().
        let worker = thread::spawn(move || {
            matches!(
                command_rx.recv_timeout(Duration::from_millis(250)),
                Ok(GuiCommand::LoadHistory)
            )
        });
        command_tx.send(GuiCommand::LoadHistory).unwrap();
        assert!(
            worker.join().unwrap(),
            "a command must still be received while enrichment is blocked"
        );
        assert_eq!(
            handle.pending_jobs(),
            1,
            "only the slow job remains pending"
        );

        gate.release();
        let events = receive_until(&event_rx, Duration::from_secs(2), |event| {
            matches!(event, GuiEvent::EnrichmentFinished { generation: 1 })
        });
        let mut saw_signature = false;
        let mut saw_size = false;
        let mut saw_finished = false;
        for event in &events {
            match event {
                GuiEvent::EnrichmentStarted { generation } => assert_eq!(*generation, 1),
                GuiEvent::EnrichmentSignature {
                    app_id,
                    generation,
                    status,
                } => {
                    assert_eq!(app_id, "pending");
                    assert_eq!(*generation, 1);
                    assert_eq!(*status, CertificateStatus::Valid);
                    saw_signature = true;
                }
                GuiEvent::EnrichmentSize {
                    app_id,
                    generation,
                    bytes,
                } => {
                    assert_eq!(app_id, "pending");
                    assert_eq!(*generation, 1);
                    assert_eq!(*bytes, 4096);
                    saw_size = true;
                }
                GuiEvent::EnrichmentFinished { generation } => {
                    assert_eq!(*generation, 1);
                    saw_finished = true;
                }
                _ => panic!("unexpected event during enrichment"),
            }
        }
        assert!(saw_signature, "signature event was not emitted");
        assert!(saw_size, "size event was not emitted");
        assert!(saw_finished, "finished event was not emitted");
        assert!(event_rx.try_recv().is_err(), "no duplicate events expected");
    }

    #[test]
    fn cancel_drops_stale_generation_results() {
        let (event_tx, event_rx) = mpsc::channel::<GuiEvent>();
        let ctx = Context::default();
        let gate = Gate::new();
        let handle = EnrichmentHandle::spawn(
            event_tx,
            ctx,
            Arc::new(SlowVerifier {
                gate: gate.clone(),
                status: CertificateStatus::Valid,
            }),
            Arc::new(MockFs::base(
                r"C:\Apps\Old\uninstall.exe",
                r"C:\Apps\Old",
                10,
                Duration::ZERO,
            )),
        );
        handle.schedule_scan(
            1,
            &[pending_app(
                "old",
                r"C:\Apps\Old\uninstall.exe",
                r"C:\Apps\Old",
            )],
        );
        assert!(gate.wait_started());
        handle.cancel();
        // The next scan generation has nothing to do, so it finishes immediately.
        handle.schedule_scan(2, &[]);
        gate.release();
        let events = receive_until(&event_rx, Duration::from_millis(300), |event| {
            matches!(event, GuiEvent::EnrichmentFinished { generation: 2 })
        });
        // Keep draining briefly so a late stale result cannot slip through.
        let mut all = events;
        all.extend(receive_until(&event_rx, Duration::from_millis(150), |_| {
            false
        }));
        let events = all;
        assert!(
            events.iter().all(|event| !matches!(
                event,
                GuiEvent::EnrichmentSignature { generation: 1, .. }
                    | GuiEvent::EnrichmentSize { generation: 1, .. }
                    | GuiEvent::EnrichmentSignatureFailed { generation: 1, .. }
            )),
            "stale generation results must be dropped"
        );
        assert!(events
            .iter()
            .any(|event| matches!(event, GuiEvent::EnrichmentFinished { generation: 2 })));
    }

    #[test]
    fn missing_uninstaller_reports_failure_and_unusable_root_emits_no_size() {
        let (event_tx, event_rx) = mpsc::channel::<GuiEvent>();
        let ctx = Context::default();
        let handle = EnrichmentHandle::spawn(
            event_tx.clone(),
            ctx.clone(),
            Arc::new(StaticVerifier(CertificateStatus::Unsigned)),
            Arc::new(MockFs::default()),
        );
        let mut app = AppEntry::new("orphan", "Orphan", AppSource::Registry);
        app.install_location = Some(PathBuf::from(r"C:\Does\Not\Exist"));
        let mut generation = 0;
        begin_enrichment(&ctx, &event_tx, &handle, &mut generation, &[app]);
        let events = receive_until(&event_rx, Duration::from_secs(2), |event| {
            matches!(event, GuiEvent::EnrichmentFinished { .. })
        });
        assert!(events.iter().any(|event| matches!(
            event,
            GuiEvent::EnrichmentSignatureFailed {
                app_id,
                generation: 1,
                message
            } if app_id == "orphan" && message.contains("No local uninstaller executable")
        )));
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, GuiEvent::EnrichmentSize { .. })),
            "an unavailable size root must not emit a zero estimate"
        );
    }

    #[test]
    fn schedule_scan_only_queues_apps_that_need_work() {
        let (event_tx, _event_rx) = mpsc::channel();
        let ctx = Context::default();
        let handle = EnrichmentHandle::spawn(
            event_tx,
            ctx,
            Arc::new(StaticVerifier(CertificateStatus::Valid)),
            Arc::new(MockFs::default()),
        );
        let mut done = AppEntry::new("done", "Done", AppSource::Registry);
        done.certificate_status = CertificateStatus::Valid;
        done.estimated_size_bytes = Some(42);
        let mut system = AppEntry::new("system", "System", AppSource::Registry);
        system.certificate_status = CertificateStatus::Valid;
        system.estimated_size_bytes = None;
        system.install_location = Some(PathBuf::from(r"C:\Windows"));
        system.is_system_component = true;
        let mut already_sized = AppEntry::new("sized", "Sized", AppSource::Registry);
        already_sized.certificate_status = CertificateStatus::Valid;
        already_sized.estimated_size_bytes = Some(10);
        handle.schedule_scan(1, &[done, system, already_sized]);
        assert_eq!(handle.pending_jobs(), 0);
    }

    #[test]
    fn dropping_an_idle_pool_joins_threads_within_the_budget() {
        let (event_tx, _event_rx) = mpsc::channel();
        let handle = EnrichmentHandle::spawn(
            event_tx,
            Context::default(),
            Arc::new(StaticVerifier(CertificateStatus::Valid)),
            Arc::new(MockFs::default()),
        );
        let started = Instant::now();
        drop(handle);
        assert!(
            started.elapsed() < SHUTDOWN_JOIN_BUDGET + Duration::from_millis(200),
            "idle enrichment workers must be joined promptly, took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn dropping_a_pool_stuck_in_verification_detaches_within_the_budget() {
        let (event_tx, _event_rx) = mpsc::channel::<GuiEvent>();
        let gate = Gate::new();
        let handle = EnrichmentHandle::spawn(
            event_tx,
            Context::default(),
            Arc::new(SlowVerifier {
                gate: gate.clone(),
                status: CertificateStatus::Valid,
            }),
            Arc::new(MockFs::base(
                r"C:\Apps\Stuck\uninstall.exe",
                r"C:\Apps\Stuck",
                10,
                Duration::ZERO,
            )),
        );
        handle.schedule_scan(
            1,
            &[pending_app(
                "stuck",
                r"C:\Apps\Stuck\uninstall.exe",
                r"C:\Apps\Stuck",
            )],
        );
        assert!(gate.wait_started(), "the verifier must be parked in-flight");
        let started = Instant::now();
        drop(handle);
        let elapsed = started.elapsed();
        // Release the detached thread so it can observe shutdown and exit.
        gate.release();
        assert!(
            elapsed < SHUTDOWN_JOIN_BUDGET + Duration::from_millis(250),
            "a stuck in-flight OS call must detach instead of blocking exit, took {elapsed:?}"
        );
    }
}
