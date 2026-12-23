//! Safe, bounded directory-size estimation through the [`FileSystem`] port.
//!
//! Reparse points (symlinks, junctions, mount points) are never descended, and
//! the walk stops with `None` once either the entry or depth cap is exceeded so
//! a background enrichment job can never loop forever or follow a link loop.

use std::path::{Path, PathBuf};

use crate::ports::FileSystem;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeLimits {
    pub max_entries: usize,
    pub max_depth: u16,
}

impl Default for SizeLimits {
    fn default() -> Self {
        Self {
            max_entries: 20_000,
            max_depth: 32,
        }
    }
}

/// Estimate the total byte size of regular files under `root`.
///
/// Returns `Some(bytes)` only when the walk completes within `limits`.
/// Returns `None` for a missing, non-directory or reparse-point root, an
/// unreadable root, or when an entry/depth cap is exceeded. Unreadable
/// subdirectories are skipped after their already-counted siblings, keeping
/// the partial total rather than failing the whole estimate.
pub fn estimate_directory_size(
    fs: &dyn FileSystem,
    root: &Path,
    limits: SizeLimits,
) -> Option<u64> {
    if fs.is_reparse_point(root) || !fs.is_dir(root) {
        return None;
    }

    let mut total: u64 = 0;
    let mut entries_seen: usize = 0;
    let mut stack: Vec<(PathBuf, u16, bool)> = vec![(root.to_path_buf(), 0, true)];

    while let Some((dir, depth, is_root)) = stack.pop() {
        let entries = match fs.read_dir_meta(&dir) {
            Ok(entries) => entries,
            Err(_) if is_root => return None,
            Err(_) => continue,
        };
        for entry in entries {
            entries_seen = entries_seen.saturating_add(1);
            if entries_seen > limits.max_entries {
                return None;
            }
            if entry.is_reparse_point {
                continue;
            }
            if entry.is_dir {
                let child_depth = depth.saturating_add(1);
                if child_depth > limits.max_depth {
                    return None;
                }
                stack.push((entry.path, child_depth, false));
            } else if entry.is_file {
                total = total.saturating_add(entry.file_size);
            }
        }
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{DirEntryInfo, DirEntryMeta, RealFileSystem};
    use std::collections::HashMap;
    use std::io;

    #[derive(Default)]
    struct MockFs {
        dirs: HashMap<PathBuf, Vec<DirEntryMeta>>,
        reparse: HashSet<PathBuf>,
        read_errors: HashSet<PathBuf>,
    }

    use std::collections::HashSet;

    impl MockFs {
        fn dir(&mut self, path: &str) -> &mut Self {
            self.dirs.entry(PathBuf::from(path)).or_default();
            self
        }

        fn file(&mut self, dir: &str, name: &str, size: u64) -> &mut Self {
            let path = PathBuf::from(dir).join(name);
            self.dirs
                .entry(PathBuf::from(dir))
                .or_default()
                .push(DirEntryMeta {
                    path,
                    is_dir: false,
                    is_file: true,
                    is_reparse_point: false,
                    file_size: size,
                });
            self
        }

        fn subdir(&mut self, dir: &str, name: &str) -> &mut Self {
            let path = PathBuf::from(dir).join(name);
            self.dirs
                .entry(PathBuf::from(dir))
                .or_default()
                .push(DirEntryMeta {
                    path: path.clone(),
                    is_dir: true,
                    is_file: false,
                    is_reparse_point: false,
                    file_size: 0,
                });
            self.dirs.entry(path).or_default();
            self
        }

        fn reparse(&mut self, dir: &str, name: &str, is_dir: bool) -> &mut Self {
            let path = PathBuf::from(dir).join(name);
            self.reparse.insert(path.clone());
            self.dirs
                .entry(PathBuf::from(dir))
                .or_default()
                .push(DirEntryMeta {
                    path,
                    is_dir,
                    is_file: !is_dir,
                    is_reparse_point: true,
                    file_size: 9_999,
                });
            self
        }

        fn unreadable(&mut self, path: &str) -> &mut Self {
            self.read_errors.insert(PathBuf::from(path));
            self
        }
    }

    impl FileSystem for MockFs {
        fn read_dir(&self, path: &Path) -> io::Result<Vec<DirEntryInfo>> {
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

        fn read_to_string(&self, _path: &Path) -> io::Result<String> {
            Err(io::Error::new(io::ErrorKind::NotFound, "mock"))
        }

        fn read_prefix(&self, _path: &Path, _limit: usize) -> io::Result<Vec<u8>> {
            Err(io::Error::new(io::ErrorKind::NotFound, "mock"))
        }

        fn exists(&self, path: &Path) -> bool {
            self.dirs.contains_key(path) || self.reparse.contains(path)
        }

        fn is_dir(&self, path: &Path) -> bool {
            self.dirs.contains_key(path) && !self.reparse.contains(path)
        }

        fn file_size(&self, _path: &Path) -> Option<u64> {
            None
        }

        fn is_reparse_point(&self, path: &Path) -> bool {
            self.reparse.contains(path)
        }

        fn canonicalize(&self, path: &Path) -> io::Result<std::path::PathBuf> {
            Ok(path.to_path_buf())
        }

        fn read_dir_meta(&self, path: &Path) -> io::Result<Vec<DirEntryMeta>> {
            if self.read_errors.contains(path) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "mock"));
            }
            self.dirs
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "mock"))
        }
    }

    #[test]
    fn nested_directories_sum_files_and_saturate() {
        let mut fs = MockFs::default();
        fs.dir(r"X:\Games");
        fs.file(r"X:\Games", "a.bin", 100);
        fs.subdir(r"X:\Games", "DLC");
        fs.file(r"X:\Games\DLC", "b.bin", 250);
        fs.subdir(r"X:\Games", "Empty");
        fs.file(r"X:\Games", "huge.bin", u64::MAX);
        let root = Path::new(r"X:\Games");
        assert_eq!(
            estimate_directory_size(&fs, root, SizeLimits::default()),
            Some(u64::MAX),
            "saturating add must not wrap or panic"
        );
    }

    #[test]
    fn reparse_entries_and_roots_are_never_descended() {
        let mut fs = MockFs::default();
        fs.dir(r"X:\Root");
        fs.file(r"X:\Root", "real.bin", 40);
        fs.reparse(r"X:\Root", "junction", true);
        fs.reparse(r"X:\Root", "link.bin", false);
        // Even if a reparse target has content, it must never be read.
        fs.dir(r"X:\Root\junction");
        fs.file(r"X:\Root\junction", "hidden.bin", 1_000);
        fs.dir(r"X:\Elsewhere");
        fs.file(r"X:\Elsewhere", "file.bin", 500);
        fs.reparse(r"X:\Elsewhere", "root-link", true);
        fs.dirs.insert(PathBuf::from(r"X:\LinkedRoot"), Vec::new());

        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Root"), SizeLimits::default()),
            Some(40),
            "reparse entries are counted as entries but skipped entirely"
        );
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\LinkedRoot"), SizeLimits::default()),
            Some(0),
            "an empty readable directory estimates zero bytes"
        );
        fs.reparse(r"X:\Root", "root-link", true);
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Root\root-link"), SizeLimits::default()),
            None,
            "a reparse root must be rejected"
        );
    }

    #[test]
    fn entry_cap_and_depth_cap_return_none() {
        let mut fs = MockFs::default();
        fs.dir(r"X:\Root");
        for index in 0..5 {
            fs.file(r"X:\Root", &format!("f{index}.bin"), 10);
        }
        let two = SizeLimits {
            max_entries: 2,
            max_depth: 32,
        };
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Root"), two),
            None
        );
        let exact = SizeLimits {
            max_entries: 5,
            max_depth: 32,
        };
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Root"), exact),
            Some(50)
        );

        let mut nested = MockFs::default();
        nested.dir(r"X:\Deep");
        nested.subdir(r"X:\Deep", "a");
        nested.subdir(r"X:\Deep\a", "b");
        nested.file(r"X:\Deep\a\b", "c.bin", 7);
        let shallow = SizeLimits {
            max_entries: 100,
            max_depth: 1,
        };
        assert_eq!(
            estimate_directory_size(&nested, Path::new(r"X:\Deep"), shallow),
            None,
            "a subdirectory at depth 2 exceeds max_depth 1"
        );
        let deep = SizeLimits {
            max_entries: 100,
            max_depth: 2,
        };
        assert_eq!(
            estimate_directory_size(&nested, Path::new(r"X:\Deep"), deep),
            Some(7)
        );
    }

    #[test]
    fn missing_non_directory_and_unreadable_roots_return_none_subdirs_are_skipped() {
        let mut fs = MockFs::default();
        fs.dir(r"X:\Root");
        fs.file(r"X:\Root", "ok.bin", 12);
        fs.subdir(r"X:\Root", "locked");
        fs.file(r"X:\Root\locked", "never-seen.bin", 500);
        fs.unreadable(r"X:\Root\locked");
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Root"), SizeLimits::default()),
            Some(12),
            "an unreadable subdirectory is skipped but the root result survives"
        );
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Root\ok.bin"), SizeLimits::default()),
            None,
            "a file is not a directory root"
        );
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\Missing"), SizeLimits::default()),
            None
        );
        fs.dir(r"X:\LockedRoot");
        fs.unreadable(r"X:\LockedRoot");
        assert_eq!(
            estimate_directory_size(&fs, Path::new(r"X:\LockedRoot"), SizeLimits::default()),
            None,
            "an unreadable root fails the estimate"
        );
    }

    #[test]
    fn real_tempdir_walk_matches_sizes_and_rejects_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("nested").join("deeper")).unwrap();
        std::fs::write(root.join("a.bin"), vec![0u8; 100]).unwrap();
        std::fs::write(root.join("nested").join("b.bin"), vec![0u8; 250]).unwrap();
        std::fs::write(
            root.join("nested").join("deeper").join("c.bin"),
            vec![0u8; 3],
        )
        .unwrap();
        assert_eq!(
            estimate_directory_size(&RealFileSystem, root, SizeLimits::default()),
            Some(353)
        );
        assert_eq!(
            estimate_directory_size(&RealFileSystem, &root.join("a.bin"), SizeLimits::default()),
            None
        );
        assert_eq!(
            estimate_directory_size(
                &RealFileSystem,
                &root.join("does-not-exist"),
                SizeLimits::default()
            ),
            None
        );
    }
}
