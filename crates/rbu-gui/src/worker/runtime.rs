//! GUI composition root. Mirrors the CLI context so both frontends build the
//! same engine graph from the real Win32 adapters.

use std::path::PathBuf;
use std::sync::Arc;

use rbu_core::junk::JunkScanner;
use rbu_core::ports::{
    ElevationService, FileRemover, FileSystem, FileWriter, KnownFolder, KnownFolderError,
    RealFileSystem, RealFileWriter, RebootDeleter, RegistryReader, RegistryWriter,
    RestorePointService, ShortcutResolver, SignatureVerifier,
};
use rbu_core::providers::{
    AppxAppProvider, ChocolateyAppProvider, EaAppProvider, EpicAppProvider, GogAppProvider,
    MsiAppProvider, OrphanScanner, RegistryAppProvider, ScoopAppProvider, SteamAppProvider,
    UbisoftAppProvider, WingetAppProvider,
};
use rbu_core::runner::{ProcessControl, ProcessLauncher, Sleeper, SystemSleeper};
use rbu_core::signature::SignatureVerification;
use rbu_core::{
    AppProvider, CleanupEngine, CleanupOptions, DiscoveryEngine, DiscoveryOptions,
    InstallerHeuristics, StartupManager, StartupStore, SystemPaths,
};
use rbu_win32::{
    Win32AppxPackages, Win32AppxRemover, Win32Elevation, Win32KnownFolders, Win32MsiProducts,
    Win32ProcessControl, Win32ProcessLauncher, Win32Registry, Win32RegistryWriter,
    Win32RestorePoint, Win32ShortcutResolver, Win32SignatureVerifier, Win32StartupStore,
};

pub struct GuiRuntime {
    pub paths: SystemPaths,
    pub fs: Arc<dyn FileSystem>,
    pub registry: Arc<dyn RegistryReader>,
    pub shortcuts: Arc<dyn ShortcutResolver>,
    pub registry_writer: Arc<dyn RegistryWriter>,
    pub remover: Arc<dyn FileRemover>,
    pub writer: Arc<dyn FileWriter>,
    pub discovery: DiscoveryEngine,
    pub startup: StartupManager,
    pub known_folder_failures: Vec<(KnownFolder, KnownFolderError)>,
    pub launcher: Arc<dyn ProcessLauncher>,
    pub restore_points: Arc<dyn RestorePointService>,
    pub process_control: Arc<dyn ProcessControl>,
    pub appx_remover: Arc<dyn rbu_core::AppxRemover>,
    pub sleeper: Arc<dyn Sleeper>,
    pub elevation: Arc<dyn ElevationService>,
    /// Kept alongside [`DiscoveryEngine`] so a single row can be verified
    /// on demand without re-running discovery.
    pub signature_verifier: Arc<dyn SignatureVerifier>,
    pub elevated: bool,
}

impl GuiRuntime {
    pub fn new() -> Self {
        let registry = Arc::new(Win32Registry::new());
        let mut paths = SystemPaths::detect_with_registry(registry.as_ref());
        let known_folder_failures = paths.apply_known_folders(&Win32KnownFolders::new());

        let fs: Arc<dyn FileSystem> = Arc::new(RealFileSystem);
        let registry: Arc<dyn RegistryReader> = registry;
        let shortcuts: Arc<dyn ShortcutResolver> = Arc::new(Win32ShortcutResolver::new());
        let registry_writer: Arc<dyn RegistryWriter> = Arc::new(Win32RegistryWriter::new());
        let remover: Arc<dyn FileRemover> = Arc::new(rbu_win32::Win32FileRemover::new());
        let writer: Arc<dyn FileWriter> = Arc::new(RealFileWriter);

        let verifier: Arc<dyn SignatureVerifier> = Arc::new(Win32SignatureVerifier::new());
        let discovery = build_discovery_engine(&fs, &registry, &verifier, &paths, &[]);

        let store: Arc<dyn StartupStore> = Arc::new(Win32StartupStore::new(&paths));
        let startup = StartupManager::new(store);

        let elevation: Arc<dyn ElevationService> = Arc::new(Win32Elevation::new());
        let elevated = elevation.is_elevated();

        Self {
            paths,
            fs,
            registry,
            shortcuts,
            registry_writer,
            remover,
            writer,
            discovery,
            startup,
            known_folder_failures,
            launcher: Arc::new(Win32ProcessLauncher),
            restore_points: Arc::new(Win32RestorePoint::new()),
            process_control: Arc::new(Win32ProcessControl::new()),
            appx_remover: Arc::new(Win32AppxRemover::new()),
            sleeper: Arc::new(SystemSleeper),
            elevation,
            signature_verifier: verifier,
            elevated,
        }
    }

    pub fn runner_deps(&self) -> rbu_core::RunnerDeps {
        rbu_core::RunnerDeps {
            launcher: self.launcher.clone(),
            restore_points: self.restore_points.clone(),
            process_control: self.process_control.clone(),
            appx_remover: self.appx_remover.clone(),
            registry: self.registry.clone(),
            fs: self.fs.clone(),
            sleeper: self.sleeper.clone(),
            elevated: self.elevated,
            paths: self.paths.clone(),
        }
    }

    /// Rebuild discovery with a new set of custom portable folders. The next
    /// scan (driven by the worker) then includes them in the orphan pass.
    pub fn set_portable_folders(&mut self, folders: &[PathBuf]) {
        self.discovery = build_discovery_engine(
            &self.fs,
            &self.registry,
            &self.signature_verifier,
            &self.paths,
            folders,
        );
    }

    pub fn junk_scanner(&self) -> JunkScanner {
        JunkScanner::new(
            self.fs.clone(),
            self.registry.clone(),
            self.shortcuts.clone(),
            self.paths.clone(),
        )
    }

    pub fn cleanup_engine(&self, options: CleanupOptions) -> CleanupEngine {
        let deleter: Arc<dyn RebootDeleter> = Arc::new(rbu_win32::Win32RebootDeleter::new());
        CleanupEngine::new(
            self.fs.clone(),
            self.registry.clone(),
            self.registry_writer.clone(),
            self.remover.clone(),
            self.writer.clone(),
            self.paths.clone(),
            options,
        )
        // The engine only consults it when the caller opted in, so a default
        // run still never touches the reboot path.
        .with_reboot_deleter(deleter)
    }

    pub fn backup_root(&self) -> Option<PathBuf> {
        self.paths
            .local_appdata
            .as_deref()
            .map(|root| rbu_core::staging::backup_run_directory(root, "gui-uninstall"))
    }

    pub fn dead_registry_backup_root(&self) -> Option<PathBuf> {
        self.paths
            .local_appdata
            .as_ref()
            .map(|root| rbu_core::dead_registry_backup_directory(root, now_seconds()))
    }

    pub fn warnings(&self) -> Vec<String> {
        self.known_folder_failures
            .iter()
            .map(|(folder, error)| format!("Known folder {folder:?}: {error}"))
            .collect()
    }
}

impl Default for GuiRuntime {
    fn default() -> Self {
        Self::new()
    }
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn build_discovery_engine(
    fs: &Arc<dyn FileSystem>,
    registry: &Arc<dyn RegistryReader>,
    signature_verifier: &Arc<dyn SignatureVerifier>,
    paths: &SystemPaths,
    custom_folders: &[PathBuf],
) -> DiscoveryEngine {
    let providers: Vec<Box<dyn AppProvider>> = vec![
        Box::new(RegistryAppProvider::new(registry.clone())),
        Box::new(MsiAppProvider::new(Arc::new(Win32MsiProducts::new()))),
        Box::new(AppxAppProvider::new(Arc::new(Win32AppxPackages::new()))),
        Box::new(WingetAppProvider::new(
            fs.clone(),
            paths.winget_packages.clone(),
        )),
        Box::new(ScoopAppProvider::new(fs.clone(), paths.scoop_root.clone())),
        Box::new(ChocolateyAppProvider::new(
            fs.clone(),
            paths.chocolatey_lib.clone(),
        )),
        Box::new(SteamAppProvider::new(fs.clone(), paths.steam_root.clone())),
        Box::new(EpicAppProvider::new(
            fs.clone(),
            paths.epic_manifests.clone(),
        )),
        Box::new(GogAppProvider::new(registry.clone())),
        Box::new(EaAppProvider::new(registry.clone())),
        Box::new(UbisoftAppProvider::new(registry.clone())),
    ];
    let orphan = OrphanScanner::new_with_custom_dirs(fs.clone(), paths, custom_folders.to_vec());
    let signatures = SignatureVerification::new(fs.clone(), signature_verifier.clone());
    let heuristics = InstallerHeuristics::new(fs.clone());
    DiscoveryEngine::new(
        providers,
        Some(orphan),
        Some(signatures),
        DiscoveryOptions::default(),
    )
    .with_heuristics(heuristics)
}
