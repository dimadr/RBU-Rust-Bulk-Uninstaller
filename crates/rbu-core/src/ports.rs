use std::io;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::ProviderError;
use crate::model::{AppEntry, Architecture, CertificateStatus};

/// Registry hive containing an application entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryHive {
    Hklm,
    Hkcu,
}

/// Registry view requested explicitly so 32- and 64-bit entries are both seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryView {
    Native64,
    Native32,
}

/// A registry key addressed by hive, view and path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RegistryKey {
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub path: String,
}

impl RegistryKey {
    pub fn new(hive: RegistryHive, view: RegistryView, path: impl Into<String>) -> Self {
        Self {
            hive,
            view,
            path: path.into(),
        }
    }

    pub fn child(&self, name: &str) -> Self {
        Self {
            path: format!("{}\\{}", self.path, name),
            ..self.clone()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegistryValueKind {
    String,
    ExpandString,
    Dword,
    Qword,
    MultiString,
    Binary,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryData {
    String(String),
    Dword(u32),
    Qword(u64),
    MultiString(Vec<String>),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryValue {
    pub name: String,
    pub kind: RegistryValueKind,
    pub data: RegistryData,
}

impl RegistryValue {
    pub fn as_str(&self) -> Option<&str> {
        match &self.data {
            RegistryData::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self.data {
            RegistryData::Dword(value) => Some(u64::from(value)),
            RegistryData::Qword(value) => Some(value),
            _ => None,
        }
    }
}

/// Windows registry value type codes, as stored in `REG_VALUE_TYPE`.
pub mod reg_type {
    pub const REG_SZ: u32 = 1;
    pub const REG_EXPAND_SZ: u32 = 2;
    pub const REG_BINARY: u32 = 3;
    pub const REG_DWORD: u32 = 4;
    pub const REG_MULTI_SZ: u32 = 7;
    pub const REG_QWORD: u32 = 11;
}

/// A registry value exactly as the registry stores it.
///
/// Backups are built from these: the type code and the bytes survive a
/// round trip, unlike the decoded [`RegistryValue`] that the interface reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRawValue {
    pub name: String,
    /// The Windows `REG_*` type code of the value.
    pub kind: u32,
    /// The value data, verbatim, including terminators and unexpanded `%VAR%`.
    pub bytes: Vec<u8>,
}

/// Read-only registry access.
///
/// `values` returns a decoded view for the interface: it expands
/// `REG_EXPAND_SZ` and strips trailing NUL characters. Anything that must
/// reproduce the data later — a backup, an export — reads `raw_values` instead;
/// there is deliberately no default implementation that would quietly fall
/// back to the lossy view.
pub trait RegistryReader: Send + Sync {
    fn subkeys(&self, key: &RegistryKey) -> Result<Vec<String>, RegistryError>;
    fn values(&self, key: &RegistryKey) -> Result<Vec<RegistryValue>, RegistryError>;
    /// Every value of `key` with its stored type code and unmodified bytes.
    fn raw_values(&self, key: &RegistryKey) -> Result<Vec<RegistryRawValue>, RegistryError>;

    /// Whether a key exists. Implementations should distinguish "not found"
    /// from access denied instead of treating both as missing.
    fn key_exists(&self, key: &RegistryKey) -> Result<bool, RegistryError> {
        match self.subkeys(key) {
            Ok(_) => Ok(true),
            Err(error) if error.code == 2 || error.code == 3 => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Destructive registry access. Only the cleanup engine may call this.
pub trait RegistryWriter: Send + Sync {
    fn delete_tree(&self, key: &RegistryKey) -> Result<(), RegistryError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("registry error {code}: {message}")]
pub struct RegistryError {
    pub code: i32,
    pub message: String,
}

impl RegistryError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn is_access_denied(&self) -> bool {
        self.code == 5
    }

    /// Win32 `ERROR_FILE_NOT_FOUND` and `ERROR_PATH_NOT_FOUND`.
    ///
    /// Optional launcher roots (GOG, EA, Ubisoft) are absent on most machines
    /// and must be treated as empty rather than as provider failures.
    pub fn is_not_found(&self) -> bool {
        matches!(self.code, 2 | 3)
    }
}

/// Minimal filesystem seam used by every provider and the orphan scanner.
pub trait FileSystem: Send + Sync {
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntryInfo>>;
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    /// Read at most `limit` bytes from the start of a file. Used for bounded
    /// PE string scans without loading multi-gigabyte installers.
    fn read_prefix(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>>;
    fn exists(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    fn file_size(&self, path: &Path) -> Option<u64>;

    /// True for symlinks, junctions and other reparse points. Safety checks
    /// must never descend through them.
    ///
    /// Required on purpose: a default of `false` would let an implementation
    /// that forgot to look pass every reparse-point guard.
    fn is_reparse_point(&self, path: &Path) -> bool;

    /// Resolve a path without the `\\?\` prefix.
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;

    /// Read directory entries with inline type, reparse-point, and size metadata.
    /// Avoids extra per-entry stat calls when the OS directory listing provides them.
    fn read_dir_meta(&self, path: &Path) -> io::Result<Vec<DirEntryMeta>> {
        let entries = self.read_dir(path)?;
        Ok(entries
            .into_iter()
            .map(|entry| {
                let is_reparse_point = self.is_reparse_point(&entry.path);
                let file_size = if entry.is_file && !is_reparse_point {
                    self.file_size(&entry.path).unwrap_or(0)
                } else {
                    0
                };
                DirEntryMeta {
                    path: entry.path,
                    is_dir: entry.is_dir,
                    is_file: entry.is_file,
                    is_reparse_point,
                    file_size,
                }
            })
            .collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryMeta {
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_reparse_point: bool,
    pub file_size: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RealFileSystem;

impl FileSystem for RealFileSystem {
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntryInfo>> {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            entries.push(DirEntryInfo {
                path: entry.path(),
                is_dir: file_type.is_dir(),
                is_file: file_type.is_file(),
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        std::fs::read_to_string(path)
    }

    fn read_prefix(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        let file = std::fs::File::open(path)?;
        let mut buffer = Vec::with_capacity(limit.min(64 * 1024));
        file.take(limit as u64).read_to_end(&mut buffer)?;
        Ok(buffer)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn file_size(&self, path: &Path) -> Option<u64> {
        std::fs::metadata(path).ok().map(|metadata| metadata.len())
    }

    fn is_reparse_point(&self, path: &Path) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            std::fs::symlink_metadata(path)
                .map(|metadata| metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            std::fs::symlink_metadata(path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
        }
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        let canonical = std::fs::canonicalize(path)?;
        Ok(strip_verbatim_prefix(canonical))
    }

    fn read_dir_meta(&self, path: &Path) -> io::Result<Vec<DirEntryMeta>> {
        let mut entries = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            #[cfg(windows)]
            let (is_reparse_point, file_size) = {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
                (
                    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                    meta.file_size(),
                )
            };
            #[cfg(not(windows))]
            let (is_reparse_point, file_size) = (meta.file_type().is_symlink(), meta.len());

            entries.push(DirEntryMeta {
                path: entry.path(),
                is_dir: meta.is_dir(),
                is_file: meta.is_file(),
                is_reparse_point,
                file_size,
            });
        }
        Ok(entries)
    }
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path
}

/// How file cleanup is performed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteMode {
    #[default]
    RecycleBin,
    Permanent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoveOutcome {
    Recycled,
    PermanentlyDeleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("remove error {code}: {message}")]
pub struct RemoveError {
    pub code: i32,
    pub message: String,
}

impl RemoveError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// A live process holds the path, so no delete can succeed until it exits.
    ///
    /// `IFileOperation` reports `ERROR_ACCESS_DENIED` for an in-use item that
    /// denies delete sharing, and the Win32 file APIs report the two lock
    /// codes directly. COM and shell callers may instead surface the
    /// `FACILITY_WIN32` HRESULT forms of those codes, or the shell copy
    /// engine's sharing-violation code, so all of those forms count here.
    pub fn is_sharing_violation(&self) -> bool {
        // Compare as `u32` so the negative `i32` bit patterns of FAILED
        // HRESULTs match their unsigned constants.
        [
            ERROR_ACCESS_DENIED_CODE as u32,
            ERROR_SHARING_VIOLATION_CODE,
            ERROR_LOCK_VIOLATION_CODE,
            HRESULT_ERROR_ACCESS_DENIED,
            HRESULT_ERROR_SHARING_VIOLATION,
            HRESULT_ERROR_LOCK_VIOLATION,
            COPYENGINE_E_SHARING_VIOLATION,
        ]
        .contains(&(self.code as u32))
    }
}

const ERROR_ACCESS_DENIED_CODE: i32 = 5;
const ERROR_SHARING_VIOLATION_CODE: u32 = 32;
const ERROR_LOCK_VIOLATION_CODE: u32 = 33;
const HRESULT_ERROR_ACCESS_DENIED: u32 = 0x8007_0005;
const HRESULT_ERROR_SHARING_VIOLATION: u32 = 0x8007_0020;
const HRESULT_ERROR_LOCK_VIOLATION: u32 = 0x8007_0021;
const COPYENGINE_E_SHARING_VIOLATION: u32 = 0x8027_0009;

/// Deletes a file tree or returns it to the Recycle Bin.
pub trait FileRemover: Send + Sync {
    fn remove(&self, path: &Path, mode: DeleteMode) -> Result<RemoveOutcome, RemoveError>;
}

/// Registers one path for deletion at the next reboot.
///
/// This is the last resort for a file a running process keeps open. Windows
/// implements it with `MOVEFILE_DELAY_UNTIL_REBOOT`, which requires an
/// administrator token, so [`RebootDeleteErrorKind::ElevationRequired`] is an
/// expected outcome rather than a fault.
pub trait RebootDeleter: Send + Sync {
    fn schedule(&self, path: &Path) -> Result<(), RebootDeleteError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RebootDeleteErrorKind {
    /// The process lacks the administrator token the API requires.
    ElevationRequired,
    /// A symlink or junction: deleting the link at boot would delete its target.
    ReparsePoint,
    /// A relative or otherwise ineligible path.
    InvalidPath,
    /// The tree is deeper or larger than a boot-time rename list may hold.
    TooLarge,
    /// Deletion on reboot is switched off in this build. `MOVEFILE_DELAY_UNTIL_REBOOT`
    /// replays a path string at boot, so a parent swapped after the check would
    /// redirect it; until a mechanism bound to the file's identity exists, the
    /// platform layer refuses every request.
    Disabled,
    /// Any other Win32 failure.
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("reboot delete error ({code}): {message}")]
pub struct RebootDeleteError {
    pub kind: RebootDeleteErrorKind,
    pub code: i32,
    pub message: String,
}

impl RebootDeleteError {
    pub fn new(kind: RebootDeleteErrorKind, code: i32, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
        }
    }

    pub fn elevation_required() -> Self {
        Self::new(
            RebootDeleteErrorKind::ElevationRequired,
            ERROR_ACCESS_DENIED_CODE,
            "scheduling a delete on reboot needs administrator rights; restart RBU elevated",
        )
    }

    pub fn is_elevation_required(&self) -> bool {
        self.kind == RebootDeleteErrorKind::ElevationRequired
    }

    /// The refusal every platform deleter returns while reboot deletion is
    /// switched off.
    pub fn disabled(path: &Path) -> Self {
        Self::new(
            RebootDeleteErrorKind::Disabled,
            0,
            format!(
                "deleting {} on reboot is disabled: a boot-time delete follows \
                 whatever sits at that path when the machine restarts",
                path.display()
            ),
        )
    }
}

/// Resolves the target of a Windows shortcut.
pub trait ShortcutResolver: Send + Sync {
    fn resolve(&self, shortcut: &Path) -> Result<PathBuf, ShortcutError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("shortcut error {code}: {message}")]
pub struct ShortcutError {
    pub code: i32,
    pub message: String,
}

impl ShortcutError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Writable seam for backup and manifest files.
///
/// Both `create_dir_new` and `write_new` refuse an existing target, so two
/// runs can never share a directory or overwrite each other's backup. They are
/// required: no implementation may silently reuse a path.
pub trait FileWriter: Send + Sync {
    fn create_dir_all(&self, path: &Path) -> io::Result<()>;
    /// Create `path` as a new directory; `AlreadyExists` when it exists.
    fn create_dir_new(&self, path: &Path) -> io::Result<()>;
    /// Overwrite `path` with `bytes`.
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
    /// Create `path` with `bytes`; `AlreadyExists` when it exists.
    fn write_new(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RealFileWriter;

impl FileWriter for RealFileWriter {
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }

    fn create_dir_new(&self, path: &Path) -> io::Result<()> {
        std::fs::create_dir(path)
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        std::fs::write(path, bytes)
    }

    fn write_new(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        let result = file.write_all(bytes);
        if result.is_err() {
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        result
    }
}

/// Verifies the Authenticode signature of an executable.
pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, path: &Path) -> CertificateStatus;
}

/// One product reported by the Windows Installer API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsiProduct {
    pub product_code: String,
    pub name: Option<String>,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub install_location: Option<PathBuf>,
    pub install_date: Option<time::Date>,
    pub is_system_component: bool,
}

pub trait MsiProductSource: Send + Sync {
    fn products(&self) -> Result<Vec<MsiProduct>, ProviderError>;
}

/// Normalized data returned by the WinRT package manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppxPackageInfo {
    pub full_name: String,
    pub family_name: String,
    pub name: String,
    pub display_name: Option<String>,
    pub publisher: Option<String>,
    pub version: String,
    pub architecture: Architecture,
    pub install_location: Option<PathBuf>,
    pub is_framework: bool,
    pub is_resource_package: bool,
    pub is_bundle: bool,
    pub is_system: bool,
}

pub trait AppxPackageSource: Send + Sync {
    fn packages(&self) -> Result<Vec<AppxPackageInfo>, ProviderError>;

    fn packages_filtered(
        &self,
        _include_frameworks: bool,
    ) -> Result<Vec<AppxPackageInfo>, ProviderError> {
        self.packages()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ElevationError {
    #[error("elevation was cancelled or denied")]
    Cancelled,
    #[error("elevation failed: {0}")]
    Failed(String),
    #[error("elevated process exited with code {0}")]
    ExitCode(u32),
}

pub trait ElevationService: Send + Sync {
    fn is_elevated(&self) -> bool;
    fn relaunch_elevated(&self, program: &Path, args: &[String]) -> Result<(), ElevationError>;
    fn spawn_elevated(&self, program: &Path, args: &[String]) -> Result<(), ElevationError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("restore point failed with status {code}")]
pub struct RestorePointError {
    pub code: u32,
}

impl RestorePointError {
    pub fn new(code: u32) -> Self {
        Self { code }
    }
}

pub trait RestorePointService: Send + Sync {
    fn create(&self, description: &str) -> Result<(), RestorePointError>;
}

/// Shell-known folder needed for safety and startup discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KnownFolder {
    Desktop,
    Documents,
    Downloads,
    Pictures,
    Videos,
    Music,
    StartupUser,
    StartupCommon,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("known folder error {code}: {message}")]
pub struct KnownFolderError {
    pub code: i32,
    pub message: String,
}

impl KnownFolderError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Resolves redirected shell folders such as OneDrive Desktop and Documents.
pub trait KnownFolders: Send + Sync {
    fn path(&self, folder: KnownFolder) -> Result<PathBuf, KnownFolderError>;
}

/// A source of installed applications.
pub trait AppProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn discover(&self) -> Result<Vec<AppEntry>, ProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_error_classifies_bare_and_hresult_sharing_violations() {
        let sharing_codes = [
            ERROR_ACCESS_DENIED_CODE,
            ERROR_SHARING_VIOLATION_CODE as i32,
            ERROR_LOCK_VIOLATION_CODE as i32,
            HRESULT_ERROR_ACCESS_DENIED as i32,
            HRESULT_ERROR_SHARING_VIOLATION as i32,
            HRESULT_ERROR_LOCK_VIOLATION as i32,
            COPYENGINE_E_SHARING_VIOLATION as i32,
        ];
        for code in sharing_codes {
            assert!(
                RemoveError::new(code, "locked").is_sharing_violation(),
                "code {code:#010x} must be a sharing violation"
            );
        }

        let non_sharing_codes = [0, 2, -1, 0x8007_0002_u32 as i32, 0x8027_0001_u32 as i32];
        for code in non_sharing_codes {
            assert!(
                !RemoveError::new(code, "other").is_sharing_violation(),
                "code {code:#010x} must not be a sharing violation"
            );
        }
    }
}
