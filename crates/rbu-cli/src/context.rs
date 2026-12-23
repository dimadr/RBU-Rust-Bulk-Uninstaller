//! Composition root for the CLI.

use std::sync::{Arc, OnceLock};

use rbu_core::junk::JunkScanner;
use rbu_core::ports::{
    FileRemover, FileSystem, FileWriter, KnownFolder, KnownFolderError, RealFileSystem,
    RealFileWriter, RebootDeleter, RegistryReader, RegistryWriter, RestorePointService,
    ShortcutResolver, SignatureVerifier,
};
use rbu_core::runner::{ProcessControl, ProcessLauncher, Sleeper, SystemSleeper};
use rbu_core::{
    DiscoveryEngine, DiscoveryOptions, DiscoverySources, ElevationService, StartupManager,
    StartupStore, SystemPaths,
};
use rbu_win32::{
    Win32AppxPackages, Win32AppxRemover, Win32Elevation, Win32KnownFolders, Win32MsiProducts,
    Win32ProcessControl, Win32ProcessLauncher, Win32Registry, Win32RegistryWriter,
    Win32RestorePoint, Win32ShortcutResolver, Win32SignatureVerifier, Win32StartupStore,
};

pub struct Context {
    pub paths: SystemPaths,
    pub fs: Arc<dyn FileSystem>,
    pub registry: Arc<dyn RegistryReader>,
    pub shortcuts: Arc<dyn ShortcutResolver>,
    pub registry_writer: Arc<dyn RegistryWriter>,
    pub remover: Arc<dyn FileRemover>,
    pub writer: Arc<dyn FileWriter>,
    discovery: OnceLock<DiscoveryEngine>,
    verify_signatures: bool,
    pub startup: StartupManager,
    pub known_folder_failures: Vec<(KnownFolder, KnownFolderError)>,
    pub launcher: Arc<dyn ProcessLauncher>,
    pub restore_points: Arc<dyn RestorePointService>,
    pub process_control: Arc<dyn ProcessControl>,
    pub appx_remover: Arc<dyn rbu_core::AppxRemover>,
    pub sleeper: Arc<dyn Sleeper>,
}

impl Context {
    pub fn new(verify_signatures: bool) -> Self {
        let registry = Arc::new(Win32Registry::new());
        let mut paths = SystemPaths::detect_with_registry(registry.as_ref());
        let known_folder_failures = paths.apply_known_folders(&Win32KnownFolders::new());

        let fs: Arc<dyn FileSystem> = Arc::new(RealFileSystem);
        let registry: Arc<dyn RegistryReader> = registry;
        let shortcuts: Arc<dyn ShortcutResolver> = Arc::new(Win32ShortcutResolver::new());
        let registry_writer: Arc<dyn RegistryWriter> = Arc::new(Win32RegistryWriter::new());
        let remover: Arc<dyn FileRemover> = Arc::new(rbu_win32::Win32FileRemover::new());
        let writer: Arc<dyn FileWriter> = Arc::new(RealFileWriter);

        let store: Arc<dyn StartupStore> = Arc::new(Win32StartupStore::new(&paths));
        let startup = StartupManager::new(store);

        Self {
            paths,
            fs,
            registry,
            shortcuts,
            registry_writer,
            remover,
            writer,
            discovery: OnceLock::new(),
            verify_signatures,
            startup,
            known_folder_failures,
            launcher: Arc::new(Win32ProcessLauncher),
            restore_points: Arc::new(Win32RestorePoint::new()),
            process_control: Arc::new(Win32ProcessControl::new()),
            appx_remover: Arc::new(Win32AppxRemover::new()),
            sleeper: Arc::new(SystemSleeper),
        }
    }

    /// Opt-in reboot fallback for locked leftovers.
    ///
    /// Built on demand: only a run that passes `--schedule-reboot-delete` and
    /// hits a locked path ever needs it.
    pub fn reboot_deleter(&self) -> Arc<dyn RebootDeleter> {
        Arc::new(rbu_win32::Win32RebootDeleter::new())
    }

    /// Build the discovery engine on first use.
    ///
    /// Commands that never discover (for example `startup`) now avoid the
    /// provider setup and the signature-cache read entirely.
    pub fn discovery(&self) -> &DiscoveryEngine {
        self.discovery.get_or_init(|| {
            let verifier: Arc<dyn SignatureVerifier> = Arc::new(Win32SignatureVerifier::new());
            let options = DiscoveryOptions {
                verify_signatures: self.verify_signatures,
                ..DiscoveryOptions::default()
            };
            DiscoveryEngine::default_windows(
                DiscoverySources {
                    fs: self.fs.clone(),
                    registry: self.registry.clone(),
                    msi_products: Arc::new(Win32MsiProducts::new()),
                    appx_packages: Arc::new(Win32AppxPackages::new()),
                    signature_verifier: verifier,
                },
                &self.paths,
                options,
            )
        })
    }

    /// Whether the lazily built engine has been created.
    #[cfg(test)]
    pub(crate) fn discovery_initialized(&self) -> bool {
        self.discovery.get().is_some()
    }

    /// Whether discovery verifies uninstaller signatures.
    ///
    /// `--unsigned-only` needs this to refuse a filter it could not answer.
    pub fn verifies_signatures(&self) -> bool {
        self.verify_signatures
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
            elevated: Win32Elevation::new().is_elevated(),
            paths: self.paths.clone(),
        }
    }

    pub fn junk_scanner(&self) -> JunkScanner {
        JunkScanner::new(
            self.fs.clone(),
            self.registry.clone(),
            self.shortcuts.clone(),
            self.paths.clone(),
        )
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_engine_is_lazy_until_requested() {
        let context = Context::new(false);
        assert!(
            !context.discovery_initialized(),
            "constructing the CLI context must not build the discovery engine"
        );
        let _ = context.discovery();
        assert!(context.discovery_initialized());
        // The second call reuses the same engine.
        assert!(std::ptr::eq(context.discovery(), context.discovery()));
    }
}
