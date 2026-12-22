//! Path denylist and junction guards.

use std::path::{Path, PathBuf};

use crate::paths::SystemPaths;
use crate::safety::PathRole;
use crate::util::{is_path_child, normalize_path_key, path_is_within};

const SHARED_RUNTIME_SEGMENTS: &[&str] = &[
    ".net",
    "dotnet",
    "microsoft.net",
    "reference assemblies",
    "webview2",
    "edgewebview",
    "visual c++ redistributable",
    "vc_redist",
    "vcredist",
    "microsoft visual c++",
];

const USER_DATA_FOLDERS: &[&str] = &[
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "videos",
    "music",
];

const PROTECTED_PROGRAM_CHILDREN: &[&str] = &[
    "common files",
    "internet explorer",
    "microsoft",
    "microsoft office",
    "microsoft shared",
    "modifiablewindowsapps",
    "msbuild",
    "reference assemblies",
    "uninstall information",
    "windows defender",
    "windows mail",
    "windows media player",
    "windows multimedia platform",
    "windows nt",
    "windows photo viewer",
    "windows portable devices",
    "windows powershell",
    "windows security",
    "windowsapps",
];

/// Pre-normalized deny list. Built once per `SafetyEngine`.
pub struct PathProtection {
    critical: Vec<(PathBuf, String)>,
    program_roots: Vec<String>,
    /// `<program root>\<protected child>` for every pair, built once so a scan
    /// does not allocate a temporary string per candidate.
    program_children: Vec<String>,
    windows: Option<String>,
    common_files: Vec<String>,
    user_data: Vec<(&'static str, String)>,
    shortcut_roots: Vec<String>,
}

impl PathProtection {
    pub fn new(paths: &SystemPaths) -> Self {
        let mut critical_paths: Vec<PathBuf> = [
            paths.program_files.clone(),
            paths.program_files_x86.clone(),
            paths.common_program_files.clone(),
            paths.common_program_files_x86.clone(),
            paths.program_data.clone(),
            paths.local_appdata.clone(),
            paths.appdata.clone(),
            paths.user_profile.clone(),
            paths.public_root.clone(),
            paths.start_menu_user.clone(),
            paths.start_menu_common.clone(),
            paths.startup_user.clone(),
            paths.startup_common.clone(),
            paths.desktop_user.clone(),
            paths.desktop_public.clone(),
            paths.documents.clone(),
            paths.windows_dir.clone(),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(windows) = &paths.windows_dir {
            for relative in [
                "System32",
                "SysWOW64",
                "WinSxS",
                "Boot",
                "Recovery",
                "System32\\config",
            ] {
                critical_paths.push(windows.join(relative));
            }
        }
        if let Some(profile) = &paths.user_profile {
            for folder in USER_DATA_FOLDERS {
                critical_paths.push(profile.join(folder));
            }
        }
        // The resolved location wins over the `<profile>\<name>` guess: a user
        // data folder moved to another drive or under OneDrive is still user
        // data, and must still be protected where it actually lives.
        critical_paths.extend(
            [
                &paths.downloads,
                &paths.pictures,
                &paths.videos,
                &paths.music,
            ]
            .into_iter()
            .flatten()
            .cloned(),
        );
        if let Some(users) = paths.public_root.as_ref().and_then(|root| root.parent()) {
            critical_paths.push(users.to_path_buf());
        }
        let critical = critical_paths
            .into_iter()
            .map(|root| {
                let key = normalize_path_key(&root);
                (root, key)
            })
            .collect();

        let windows = paths
            .windows_dir
            .as_ref()
            .map(|path| normalize_path_key(path));
        let mut program_roots: Vec<String> = [
            paths.program_files.as_ref(),
            paths.program_files_x86.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|path| normalize_path_key(path))
        .collect();
        program_roots.sort();
        program_roots.dedup();
        let program_children: Vec<String> = program_roots
            .iter()
            .flat_map(|root| {
                PROTECTED_PROGRAM_CHILDREN
                    .iter()
                    .map(move |child| format!("{root}\\{child}"))
            })
            .collect();
        let common_files = [
            paths.common_program_files.as_ref(),
            paths.common_program_files_x86.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|path| normalize_path_key(path))
        .collect();

        let mut user_data: Vec<(&'static str, String)> = Vec::new();
        if let Some(root) = &paths.desktop_user {
            user_data.push(("desktop", normalize_path_key(root)));
        }
        if let Some(root) = &paths.documents {
            user_data.push(("documents", normalize_path_key(root)));
        }
        if let Some(profile) = &paths.user_profile {
            let profile = normalize_path_key(profile);
            for folder in USER_DATA_FOLDERS {
                user_data.push((folder, format!("{profile}\\{folder}")));
            }
        }
        for (label, path) in [
            ("downloads", &paths.downloads),
            ("pictures", &paths.pictures),
            ("videos", &paths.videos),
            ("music", &paths.music),
        ] {
            if let Some(root) = path {
                user_data.push((label, normalize_path_key(root)));
            }
        }

        let shortcut_roots = [
            paths.start_menu_user.as_ref(),
            paths.start_menu_common.as_ref(),
            paths.desktop_user.as_ref(),
            paths.desktop_public.as_ref(),
        ]
        .into_iter()
        .flatten()
        .map(|root| normalize_path_key(root))
        .collect();

        Self {
            critical,
            program_roots,
            program_children,
            windows,
            common_files,
            user_data,
            shortcut_roots,
        }
    }

    /// True when `key` is a drive or share root, or is equal to or above any
    /// protected Windows or user root.
    ///
    /// The one definition of "too broad to be an application location" shared
    /// by the cleanup engine, Force eligibility and the drag-and-drop matcher,
    /// so the pre-checks can never admit what cleanup later refuses — or the
    /// reverse — on a machine whose system folders are not in their default
    /// places. `key` is the caller's [`normalize_path_key`] of the candidate.
    pub fn is_protected_root(&self, key: &str) -> bool {
        is_drive_root(key)
            || self.critical.iter().any(|(_, root_key)| {
                key == root_key.as_str() || (!key.is_empty() && is_path_child(root_key, key))
            })
    }

    /// Why a path is protected, or `None` when it is a legitimate candidate.
    ///
    /// `key` must be the caller's [`normalize_path_key`] of `candidate`; the
    /// safety engine already normalizes every candidate, so passing the key in
    /// avoids normalizing the same path twice per assessment.
    pub fn reason_with_key(&self, key: &str, candidate: &Path, role: &PathRole) -> Option<String> {
        if matches!(role, PathRole::Shortcut { .. }) {
            return self.shortcut_reason(candidate);
        }

        if key.starts_with(r"\\?\") || key.starts_with(r"\\.\") {
            return Some(
                "candidate is a device-namespace path without a normal-path equivalent".into(),
            );
        }
        if is_drive_root(key) {
            return Some("candidate is a drive, volume, or share root".into());
        }

        for (root, root_key) in &self.critical {
            if key == root_key.as_str() || (!key.is_empty() && is_path_child(root_key, key)) {
                return Some(format!(
                    "candidate is a protected Windows or user root: {}",
                    root.display()
                ));
            }
        }

        if let Some((parent, child)) = key.rsplit_once('\\') {
            if self.program_roots.iter().any(|root| root == parent)
                && PROTECTED_PROGRAM_CHILDREN.contains(&child)
            {
                return Some("candidate is a protected Program Files system folder".into());
            }
        }
        for protected in &self.program_children {
            if path_is_within(key, protected) {
                return Some("candidate is inside a protected Program Files system folder".into());
            }
        }

        if let Some(windows) = &self.windows {
            if path_is_within(key, windows) {
                return Some("candidate is inside the Windows directory".into());
            }
        }
        for shared in &self.common_files {
            if path_is_within(key, shared) {
                return Some("candidate is inside shared Common Files".into());
            }
        }
        for (label, root) in &self.user_data {
            if path_is_within(key, root) {
                return Some(format!("candidate is inside protected user data: {label}"));
            }
        }
        if let Some(segment) = shared_runtime_segment(key) {
            return Some(format!(
                "candidate is a shared runtime directory: {segment}"
            ));
        }
        None
    }

    fn shortcut_reason(&self, candidate: &Path) -> Option<String> {
        let is_lnk = candidate
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"));
        if !is_lnk {
            return Some("shortcut candidate is not a .lnk file".into());
        }
        let key = normalize_path_key(candidate);
        let parent = candidate.parent().map(normalize_path_key);
        for root in &self.shortcut_roots {
            if parent.as_deref() == Some(root.as_str()) {
                return None;
            }
            if is_path_child(&key, root) {
                return None;
            }
        }
        Some("shortcut is outside the known Start Menu and Desktop roots".into())
    }
}

fn shared_runtime_segment(key: &str) -> Option<String> {
    let is_shared = key
        .split('\\')
        .any(|segment| SHARED_RUNTIME_SEGMENTS.contains(&segment));
    if is_shared {
        return key
            .split('\\')
            .find(|segment| SHARED_RUNTIME_SEGMENTS.contains(segment))
            .map(str::to_string);
    }
    None
}

fn is_drive_root(key: &str) -> bool {
    let bytes = key.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\')
        || key == "\\"
        || is_share_root(key)
}

/// Whether `key` is a UNC root: `\\server` or `\\server\share`.
fn is_share_root(key: &str) -> bool {
    let Some(rest) = key.strip_prefix(r"\\") else {
        return false;
    };
    let mut parts = rest.split('\\').filter(|part| !part.is_empty());
    let _server = parts.next();
    let _share = parts.next();
    parts.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppEntry, AppSource};
    use crate::safety::SafetyEngine;
    use crate::test_support::InMemoryFileSystem;

    #[test]
    fn blocks_system_roots_and_allows_app_subfolder() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let app = AppEntry::new("a", "Demo", AppSource::Registry);

        let root = paths.program_files.clone().unwrap();
        assert!(
            safety
                .assess_path(&app, &root, &PathRole::Other)
                .hard_blocked
        );
        assert!(
            safety
                .assess_path(&app, Path::new(r"C:\"), &PathRole::Other)
                .hard_blocked
        );
        let app_path = root.join("Demo");
        assert!(
            !safety
                .assess_path(&app, &app_path, &PathRole::InstallDirectory)
                .hard_blocked
        );
    }

    #[test]
    fn protects_redirected_documents_and_desktop() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut paths = SystemPaths::for_test(temp.path());
        paths.desktop_user = Some(temp.path().join(r"OneDrive\Desktop"));
        paths.documents = Some(temp.path().join(r"OneDrive\Documents"));
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let app = AppEntry::new("a", "Demo", AppSource::Registry);

        for path in [
            paths.documents.as_ref().unwrap().join("AppData"),
            paths.desktop_user.as_ref().unwrap().join("AppData"),
        ] {
            assert!(
                safety
                    .assess_path(&app, &path, &PathRole::AppDataDirectory)
                    .hard_blocked,
                "{} should be blocked",
                path.display()
            );
        }

        let shortcut = paths.desktop_user.as_ref().unwrap().join("Demo.lnk");
        assert!(
            !safety
                .assess_path(
                    &app,
                    &shortcut,
                    &PathRole::Shortcut {
                        target: Some(paths.program_files.as_ref().unwrap().join("Demo")),
                    },
                )
                .hard_blocked
        );
    }

    #[test]
    fn protects_shared_runtimes_up_through_the_leaf() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let app = AppEntry::new("a", "Demo", AppSource::Registry);
        let program_files = paths.program_files.clone().unwrap();

        for relative in [
            r"dotnet\shared",
            r"Microsoft.NET\Framework64",
            r"Visual C++ Redistributable\14.0",
            r"Microsoft\EdgeWebView\Application",
            r"Shared\WebView2",
        ] {
            let path = program_files.join(relative);
            assert!(
                safety
                    .assess_path(&app, &path, &PathRole::Other)
                    .hard_blocked,
                "{} should be blocked",
                path.display()
            );
        }
    }

    #[test]
    fn blocks_descendants_of_protected_program_files_children() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let app = AppEntry::new("a", "Demo", AppSource::Registry);
        let program_files = paths.program_files.clone().unwrap();

        for relative in [
            r"WindowsApps\Microsoft.WindowsCalculator_11.0_x64__8wekyb3d8bbwe",
            r"Microsoft\Edge\Application",
            r"Windows Defender\Platform",
            r"Windows NT\Accessories",
        ] {
            let path = program_files.join(relative);
            assert!(
                safety
                    .assess_path(&app, &path, &PathRole::InstallDirectory)
                    .hard_blocked,
                "{} should be blocked",
                path.display()
            );
        }

        assert!(
            !safety
                .assess_path(
                    &app,
                    &program_files.join("Demo"),
                    &PathRole::InstallDirectory
                )
                .hard_blocked
        );
    }

    #[test]
    fn blocks_share_roots_and_device_namespace_paths() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let app = AppEntry::new("a", "Demo", AppSource::Registry);

        // A network share root is as destructive to remove as a drive root.
        for path in [
            Path::new(r"\\server\share"),
            Path::new(r"\\server\share\"),
            Path::new(r"\\server"),
        ] {
            assert!(
                safety
                    .assess_path(&app, path, &PathRole::Other)
                    .hard_blocked,
                "{} should be blocked",
                path.display()
            );
        }

        // Device-namespace spellings of protected trees must not slip through.
        let system32 = paths.windows_dir.as_ref().unwrap().join("System32");
        let verbatim = PathBuf::from(format!(r"\\?\{}", system32.display()));
        let device = PathBuf::from(format!(r"\\.\{}", system32.display()));
        for path in [
            verbatim,
            device,
            PathBuf::from(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\"),
        ] {
            assert!(
                safety
                    .assess_path(&app, &path, &PathRole::Other)
                    .hard_blocked,
                "{} should be blocked",
                path.display()
            );
        }

        // A normal folder on a share stays eligible, so network installs work.
        assert!(
            !safety
                .assess_path(
                    &app,
                    Path::new(r"\\server\share\Demo"),
                    &PathRole::InstallDirectory
                )
                .hard_blocked
        );
    }

    #[test]
    fn protects_redirected_downloads_pictures_videos_and_music() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut paths = SystemPaths::for_test(temp.path());
        paths.downloads = Some(PathBuf::from(r"D:\Media\Downloads"));
        paths.music = Some(temp.path().join(r"OneDrive\Music"));
        let fs = InMemoryFileSystem::new();
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let app = AppEntry::new("a", "Demo", AppSource::Registry);

        // A bogus install location that is really a user data folder.
        for path in [
            PathBuf::from(r"D:\Media\Downloads"),
            PathBuf::from(r"D:\Media\Downloads\App"),
            paths.music.clone().unwrap(),
        ] {
            let report = safety.assess_path(&app, &path, &PathRole::InstallDirectory);
            assert!(report.hard_blocked, "{} should be blocked", path.display());
        }
    }

    #[test]
    fn is_protected_root_covers_relocated_system_roots_and_user_roots() {
        let temp = tempfile::TempDir::new().unwrap();
        let mut paths = SystemPaths::for_test(temp.path());
        paths.program_files = Some(PathBuf::from(r"D:\Program Files"));
        paths.program_files_x86 = None;
        let protection = PathProtection::new(&paths);

        let key = |path: &str| normalize_path_key(Path::new(path));
        for path in [
            r"D:\Program Files",
            r"d:\program files\",
            r"C:\",
            r"D:\",
            r"\\server\share",
        ] {
            assert!(protection.is_protected_root(&key(path)), "{path}");
        }
        // A relocated root is no longer protected by its default location…
        assert!(!protection.is_protected_root(&key(r"C:\Program Files")));
        // …and an application folder below a root stays eligible.
        assert!(!protection.is_protected_root(&key(r"D:\Program Files\Demo")));
    }

    #[test]
    fn rejects_reparse_trees() {
        let temp = tempfile::TempDir::new().unwrap();
        let paths = SystemPaths::for_test(temp.path());
        let install = paths.program_files.as_ref().unwrap().join("Demo");
        let fs = InMemoryFileSystem::new()
            .with_file(install.join("app.exe"), b"exe")
            .with_reparse_point(install.join("link"));
        let mut app = AppEntry::new("a", "Demo", AppSource::Registry);
        app.install_location = Some(install.clone());
        let remaining = [];
        let safety = SafetyEngine::new(&fs, &paths, &remaining);
        let report = safety.assess_path(&app, &install, &PathRole::InstallDirectory);
        assert!(report.hard_blocked);
    }
}
