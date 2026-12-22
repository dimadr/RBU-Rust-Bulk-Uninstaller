use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rbu_core::engine::{DiscoveryEngine, DiscoveryOptions};
use rbu_core::model::{AppEntry, AppSource, CertificateStatus};
use rbu_core::ports::{AppProvider, DirEntryInfo, FileSystem, SignatureVerifier};
use rbu_core::signature::SignatureVerification;
use rbu_core::ProviderError;
use tempfile::TempDir;

struct FixedProvider {
    name: &'static str,
    result: Result<Vec<AppEntry>, ProviderError>,
}

impl AppProvider for FixedProvider {
    fn name(&self) -> &'static str {
        self.name
    }

    fn discover(&self) -> Result<Vec<AppEntry>, ProviderError> {
        self.result.clone()
    }
}

#[test]
fn reports_provider_failure_without_losing_other_results() {
    let good = FixedProvider {
        name: "good",
        result: Ok(vec![AppEntry::new("reg:1", "Good", AppSource::Registry)]),
    };
    let bad = FixedProvider {
        name: "bad",
        result: Err(ProviderError::new("bad", "boom")),
    };
    let engine = DiscoveryEngine::new(
        vec![Box::new(good), Box::new(bad)],
        None,
        None,
        DiscoveryOptions {
            verify_signatures: false,
            scan_orphans: false,
        },
    );

    let report = engine.discover();
    assert_eq!(report.apps.len(), 1);
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].provider, "bad");
    assert_eq!(report.failures[0].message, "boom");
}

#[test]
fn sorts_by_display_name_then_id() {
    let provider = FixedProvider {
        name: "apps",
        result: Ok(vec![
            AppEntry::new("b", "Beta", AppSource::Registry),
            AppEntry::new("a", "Alpha", AppSource::Registry),
            AppEntry::new("a2", "Alpha", AppSource::Registry),
        ]),
    };
    let engine = DiscoveryEngine::new(
        vec![Box::new(provider)],
        None,
        None,
        DiscoveryOptions {
            verify_signatures: false,
            scan_orphans: false,
        },
    );
    let ids: Vec<_> = engine
        .discover()
        .apps
        .into_iter()
        .map(|app| app.id)
        .collect();
    assert_eq!(ids, ["a", "a2", "b"]);
}

#[test]
fn merges_duplicate_provider_results() {
    let mut first = AppEntry::new("reg:1", "Demo", AppSource::Registry);
    first.install_location = Some(PathBuf::from(r"C:\Program Files\Demo"));
    first.publisher = Some("Demo Corp".into());
    let mut second = AppEntry::new("steam:10", "Demo", AppSource::Steam);
    second.install_location = Some(PathBuf::from(r"c:\program files\demo\"));
    second.version = Some("1.0".into());

    let provider = FixedProvider {
        name: "apps",
        result: Ok(vec![first, second]),
    };
    let engine = DiscoveryEngine::new(
        vec![Box::new(provider)],
        None,
        None,
        DiscoveryOptions {
            verify_signatures: false,
            scan_orphans: false,
        },
    );
    let apps = engine.discover().apps;
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].version.as_deref(), Some("1.0"));
}

struct AlwaysExists;

impl FileSystem for AlwaysExists {
    fn read_dir(&self, _path: &std::path::Path) -> std::io::Result<Vec<DirEntryInfo>> {
        Ok(Vec::new())
    }

    fn read_to_string(&self, _path: &std::path::Path) -> std::io::Result<String> {
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "missing"))
    }

    fn exists(&self, _path: &std::path::Path) -> bool {
        true
    }

    fn is_dir(&self, _path: &std::path::Path) -> bool {
        false
    }

    fn file_size(&self, _path: &std::path::Path) -> Option<u64> {
        None
    }

    fn read_prefix(&self, _path: &std::path::Path, _limit: usize) -> std::io::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    fn is_reparse_point(&self, _path: &std::path::Path) -> bool {
        false
    }

    fn canonicalize(&self, path: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
        Ok(path.to_path_buf())
    }
}

struct CountingVerifier {
    calls: Arc<AtomicUsize>,
}

impl SignatureVerifier for CountingVerifier {
    fn verify(&self, _path: &std::path::Path) -> CertificateStatus {
        self.calls.fetch_add(1, Ordering::SeqCst);
        CertificateStatus::Valid
    }
}

#[test]
fn verifies_uninstaller_signatures_after_dedupe() {
    let calls = Arc::new(AtomicUsize::new(0));
    let verifier = CountingVerifier {
        calls: Arc::clone(&calls),
    };

    let mut app = AppEntry::new("reg:1", "Demo", AppSource::Registry);
    app.install_location = Some(PathBuf::from(r"C:\Program Files\Demo"));
    app.uninstall_string = Some(r#""C:\Program Files\Demo\uninstall.exe" /S"#.into());
    let mut duplicate = AppEntry::new("steam:10", "Demo", AppSource::Steam);
    duplicate.install_location = Some(PathBuf::from(r"C:\Program Files\Demo"));
    duplicate.uninstall_string = app.uninstall_string.clone();

    let provider = FixedProvider {
        name: "apps",
        result: Ok(vec![app, duplicate]),
    };
    let engine = DiscoveryEngine::new(
        vec![Box::new(provider)],
        None,
        Some(SignatureVerification::new(
            Arc::new(AlwaysExists),
            Arc::new(verifier),
        )),
        DiscoveryOptions::default(),
    );

    let apps = engine.discover().apps;
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].certificate_status, CertificateStatus::Valid);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn orphan_pass_excludes_claimed_locations() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let claimed = root.join(r"Program Files\Claimed");
    std::fs::create_dir_all(&claimed).unwrap();
    std::fs::write(claimed.join("app.exe"), b"fake").unwrap();
    let unclaimed = root.join(r"Program Files\Unclaimed");
    std::fs::create_dir_all(&unclaimed).unwrap();
    std::fs::write(unclaimed.join("tool.exe"), b"fake").unwrap();

    let mut known = AppEntry::new("reg:1", "Claimed", AppSource::Registry);
    known.install_location = Some(claimed);
    let provider = FixedProvider {
        name: "apps",
        result: Ok(vec![known]),
    };

    let paths = rbu_core::SystemPaths::for_test(root);
    let scanner =
        rbu_core::providers::OrphanScanner::new(Arc::new(rbu_core::RealFileSystem), &paths);
    let engine = DiscoveryEngine::new(
        vec![Box::new(provider)],
        Some(scanner),
        None,
        DiscoveryOptions {
            verify_signatures: false,
            scan_orphans: true,
        },
    );

    let apps = engine.discover().apps;
    assert_eq!(apps.len(), 2);
    assert!(apps.iter().any(|app| app.display_name == "Claimed"));
    assert!(apps
        .iter()
        .any(|app| app.display_name == "Unclaimed" && app.is_orphaned));
}
