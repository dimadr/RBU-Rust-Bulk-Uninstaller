use std::collections::{BTreeSet, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::ports::reg_type::{
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
};
use crate::ports::{
    DirEntryInfo, FileSystem, KnownFolder, KnownFolderError, KnownFolders, RegistryData,
    RegistryError, RegistryKey, RegistryRawValue, RegistryReader, RegistryValue, RegistryValueKind,
};

/// In-memory registry for deterministic provider tests.
#[derive(Clone, Default)]
pub struct MockRegistry {
    values: Arc<Mutex<HashMap<RegistryKey, Vec<RegistryValue>>>>,
    raw: Arc<Mutex<HashMap<RegistryKey, Vec<RegistryRawValue>>>>,
    keys: Arc<Mutex<HashSet<RegistryKey>>>,
    failures: Arc<Mutex<HashMap<RegistryKey, RegistryError>>>,
}

impl MockRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Key with a decoded view; its raw form is [`raw_from_values`] of it.
    pub fn with_key(self, key: RegistryKey, values: Vec<RegistryValue>) -> Self {
        let raw = raw_from_values(&values);
        self.raw.lock().unwrap().insert(key.clone(), raw);
        self.keys.lock().unwrap().insert(key.clone());
        self.values.lock().unwrap().insert(key, values);
        self
    }

    /// Key whose stored bytes differ from what the decoded view suggests, the
    /// way a real `REG_EXPAND_SZ` or an unknown type does.
    pub fn with_raw_key(self, key: RegistryKey, values: Vec<RegistryRawValue>) -> Self {
        self.keys.lock().unwrap().insert(key.clone());
        self.raw.lock().unwrap().insert(key, values);
        self
    }

    pub fn with_failure(self, key: RegistryKey, error: RegistryError) -> Self {
        self.failures.lock().unwrap().insert(key, error);
        self
    }
}

impl RegistryReader for MockRegistry {
    fn subkeys(&self, key: &RegistryKey) -> Result<Vec<String>, RegistryError> {
        if let Some(error) = self.failures.lock().unwrap().get(key) {
            return Err(error.clone());
        }
        let prefix = format!("{}\\", key.path).to_lowercase();
        let mut names = BTreeSet::new();
        for candidate in self.keys.lock().unwrap().iter() {
            if candidate.hive != key.hive || candidate.view != key.view {
                continue;
            }
            let path = candidate.path.to_lowercase();
            if let Some(rest) = path.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('\\') {
                    if let Some(name) = candidate.path.rsplit('\\').next() {
                        names.insert(name.to_string());
                    }
                }
            }
        }
        Ok(names.into_iter().collect())
    }

    fn values(&self, key: &RegistryKey) -> Result<Vec<RegistryValue>, RegistryError> {
        if let Some(error) = self.failures.lock().unwrap().get(key) {
            return Err(error.clone());
        }
        Ok(self
            .values
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .unwrap_or_default())
    }

    fn raw_values(&self, key: &RegistryKey) -> Result<Vec<RegistryRawValue>, RegistryError> {
        if let Some(error) = self.failures.lock().unwrap().get(key) {
            return Err(error.clone());
        }
        Ok(self
            .raw
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .unwrap_or_default())
    }

    fn key_exists(&self, key: &RegistryKey) -> Result<bool, RegistryError> {
        if let Some(error) = self.failures.lock().unwrap().get(key) {
            return Err(error.clone());
        }
        Ok(self.keys.lock().unwrap().contains(key))
    }
}

/// The stored form of decoded values, for test doubles that only know the
/// decoded view. Never used outside tests: production reads the real bytes.
pub fn raw_from_values(values: &[RegistryValue]) -> Vec<RegistryRawValue> {
    values
        .iter()
        .map(|value| {
            let (kind, bytes) = match &value.data {
                RegistryData::String(text) => (
                    match value.kind {
                        RegistryValueKind::ExpandString => REG_EXPAND_SZ,
                        _ => REG_SZ,
                    },
                    text.encode_utf16()
                        .chain(Some(0))
                        .flat_map(u16::to_le_bytes)
                        .collect(),
                ),
                RegistryData::Dword(number) => (REG_DWORD, number.to_le_bytes().to_vec()),
                RegistryData::Qword(number) => (REG_QWORD, number.to_le_bytes().to_vec()),
                RegistryData::MultiString(parts) => (
                    REG_MULTI_SZ,
                    parts
                        .iter()
                        .flat_map(|part| part.encode_utf16().chain(Some(0)))
                        .chain(Some(0))
                        .flat_map(u16::to_le_bytes)
                        .collect(),
                ),
                RegistryData::Binary(bytes) => (REG_BINARY, bytes.clone()),
            };
            RegistryRawValue {
                name: value.name.clone(),
                kind,
                bytes,
            }
        })
        .collect()
}

pub fn string_value(name: &str, value: &str) -> RegistryValue {
    RegistryValue {
        name: name.to_string(),
        kind: RegistryValueKind::String,
        data: RegistryData::String(value.to_string()),
    }
}

/// In-memory shell-known folder resolver.
#[derive(Clone, Default)]
pub struct MockKnownFolders {
    paths: Arc<Mutex<HashMap<KnownFolder, PathBuf>>>,
    failures: Arc<Mutex<HashMap<KnownFolder, KnownFolderError>>>,
}

impl MockKnownFolders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_path(self, folder: KnownFolder, path: impl Into<PathBuf>) -> Self {
        self.paths.lock().unwrap().insert(folder, path.into());
        self
    }

    pub fn with_failure(self, folder: KnownFolder, error: KnownFolderError) -> Self {
        self.failures.lock().unwrap().insert(folder, error);
        self
    }
}

impl KnownFolders for MockKnownFolders {
    fn path(&self, folder: KnownFolder) -> Result<PathBuf, KnownFolderError> {
        if let Some(error) = self.failures.lock().unwrap().get(&folder) {
            return Err(error.clone());
        }
        self.paths
            .lock()
            .unwrap()
            .get(&folder)
            .cloned()
            .ok_or_else(|| KnownFolderError::new(-1, "folder not configured"))
    }
}

pub fn dword_value(name: &str, value: u32) -> RegistryValue {
    RegistryValue {
        name: name.to_string(),
        kind: RegistryValueKind::Dword,
        data: RegistryData::Dword(value),
    }
}

/// In-memory filesystem for deterministic provider, heuristic, and parser tests.
#[derive(Debug, Clone, Default)]
pub struct InMemoryFileSystem {
    files: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>,
    dirs: Arc<Mutex<HashSet<PathBuf>>>,
    reparse_points: Arc<Mutex<HashSet<PathBuf>>>,
}

impl InMemoryFileSystem {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_file(self, path: impl Into<PathBuf>, bytes: impl Into<Vec<u8>>) -> Self {
        self.insert_file(path.into(), bytes.into());
        self
    }

    pub fn with_text(self, path: impl Into<PathBuf>, text: &str) -> Self {
        self.with_file(path, text.as_bytes())
    }

    pub fn with_dir(self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        self.add_parents(&path);
        self.dirs.lock().unwrap().insert(path);
        self
    }

    pub fn with_reparse_point(self, path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        self.add_parents(&path);
        self.dirs.lock().unwrap().insert(path.clone());
        self.reparse_points.lock().unwrap().insert(path);
        self
    }

    fn insert_file(&self, path: PathBuf, bytes: Vec<u8>) {
        self.add_parents(&path);
        self.files.lock().unwrap().insert(path, bytes);
    }

    fn add_parents(&self, path: &Path) {
        let mut dirs = self.dirs.lock().unwrap();
        for ancestor in path.ancestors().skip(1) {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            dirs.insert(ancestor.to_path_buf());
        }
    }
}

impl FileSystem for InMemoryFileSystem {
    fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntryInfo>> {
        if !self.is_dir(path) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "directory not found",
            ));
        }

        let mut entries = Vec::new();
        for file in self.files.lock().unwrap().keys() {
            if file.parent() == Some(path) {
                entries.push(DirEntryInfo {
                    path: file.clone(),
                    is_dir: false,
                    is_file: true,
                });
            }
        }
        for dir in self.dirs.lock().unwrap().iter() {
            if dir.parent() == Some(path) {
                entries.push(DirEntryInfo {
                    path: dir.clone(),
                    is_dir: true,
                    is_file: false,
                });
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        let files = self.files.lock().unwrap();
        let bytes = files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    fn read_prefix(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        let files = self.files.lock().unwrap();
        let bytes = files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
        let end = bytes.len().min(limit);
        Ok(bytes[..end].to_vec())
    }

    fn exists(&self, path: &Path) -> bool {
        self.files.lock().unwrap().contains_key(path) || self.dirs.lock().unwrap().contains(path)
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.dirs.lock().unwrap().contains(path)
    }

    fn file_size(&self, path: &Path) -> Option<u64> {
        self.files
            .lock()
            .unwrap()
            .get(path)
            .map(|bytes| bytes.len() as u64)
    }

    fn is_reparse_point(&self, path: &Path) -> bool {
        self.reparse_points.lock().unwrap().contains(path)
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        Ok(path.to_path_buf())
    }
}

#[cfg(test)]
mod filesystem_tests {
    use super::InMemoryFileSystem;
    use crate::ports::FileSystem;

    #[test]
    fn in_memory_filesystem_reads_files_and_directories() {
        let fs = InMemoryFileSystem::new()
            .with_file(r"C:\Program Files\Demo\unins000.exe", b"binary")
            .with_text(r"C:\Program Files\Demo\manifest.json", "{}");

        assert!(fs.exists(std::path::Path::new(r"C:\Program Files\Demo")));
        assert!(fs.exists(std::path::Path::new(r"C:\Program Files\Demo\unins000.exe")));
        assert_eq!(
            fs.file_size(std::path::Path::new(r"C:\Program Files\Demo\unins000.exe")),
            Some(6)
        );
        assert_eq!(
            fs.read_prefix(
                std::path::Path::new(r"C:\Program Files\Demo\unins000.exe"),
                3
            )
            .unwrap(),
            b"bin"
        );

        let entries = fs
            .read_dir(std::path::Path::new(r"C:\Program Files\Demo"))
            .unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|entry| entry.is_file));
    }
}
