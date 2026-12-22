//! UTF-16 `.reg` export written before any registry deletion.
//!
//! Built from [`RegistryRawValue`]s: the type code and the bytes go into the
//! file exactly as the registry stores them, so importing the export puts back
//! what was there — including `REG_EXPAND_SZ` variables and value types the
//! decoded view does not model.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::ports::reg_type::{
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
};
use crate::ports::{
    FileWriter, RegistryError, RegistryHive, RegistryKey, RegistryRawValue, RegistryReader,
    RegistryView,
};
use crate::util::stable_path_id;

const MAX_KEYS: usize = 20_000;

#[derive(Debug, Clone, Serialize)]
pub struct BackupEntry {
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub key: String,
    pub file: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupManifest {
    pub created_unix: i64,
    pub entries: Vec<BackupEntry>,
}

#[derive(Debug, Clone)]
pub struct RegistryBackup {
    pub directory: PathBuf,
    pub entries: Vec<BackupEntry>,
}

impl RegistryBackup {
    /// Serialize every tree into memory, then write the files. A read error
    /// aborts before anything is written, so cleanup can abort with no deletion.
    ///
    /// `backup_root` must not exist yet: it is created as a new directory and
    /// every file is created new, so a second run can never write over the
    /// backup of a first one. An existing folder is refused before any key is
    /// read.
    pub fn build(
        reader: &dyn RegistryReader,
        writer: &dyn FileWriter,
        backup_root: &Path,
        keys: &[RegistryKey],
    ) -> Result<Self, RegistryError> {
        let created_unix = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut files = Vec::new();
        let mut entries = Vec::new();
        for key in keys {
            let mut lines = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
            let mut key_count = 0;
            export_tree(reader, key, &mut lines, &mut key_count)?;
            // Keys and view tags come from the registry, so the file name must
            // be derived only from the path-safe stable hash.
            let name = format!(
                "{}.reg",
                stable_path_id(
                    "backup",
                    &[&key.path, hive_tag(key.hive), view_tag(key.view)]
                )
            );
            files.push((backup_root.join(&name), encode_reg(&lines)));
            entries.push(BackupEntry {
                hive: key.hive,
                view: key.view,
                key: key.path.clone(),
                file: name,
                note: "values are exported with their original registry type and raw data".into(),
            });
        }
        let manifest = BackupManifest {
            created_unix,
            entries: entries.clone(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|error| RegistryError::new(-1, error.to_string()))?;

        if let Some(parent) = backup_root
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            writer
                .create_dir_all(parent)
                .map_err(|error| RegistryError::new(-2, error.to_string()))?;
        }
        writer.create_dir_new(backup_root).map_err(|error| {
            RegistryError::new(
                -3,
                format!(
                    "refusing to reuse the backup directory {}: {error}",
                    backup_root.display()
                ),
            )
        })?;
        for (path, bytes) in files {
            writer
                .write_new(&path, &bytes)
                .map_err(|error| RegistryError::new(-4, error.to_string()))?;
        }
        writer
            .write_new(&backup_root.join("manifest.json"), &manifest_bytes)
            .map_err(|error| RegistryError::new(-5, error.to_string()))?;

        Ok(Self {
            directory: backup_root.to_path_buf(),
            entries,
        })
    }
}

fn export_tree(
    reader: &dyn RegistryReader,
    key: &RegistryKey,
    output: &mut String,
    count: &mut usize,
) -> Result<(), RegistryError> {
    *count += 1;
    if *count > MAX_KEYS {
        return Err(RegistryError::new(
            -5,
            "registry tree exceeds backup key limit",
        ));
    }
    write!(output, "[{}]\r\n", registry_path(key))
        .map_err(|error| RegistryError::new(-6, error.to_string()))?;
    for value in reader.raw_values(key)? {
        write_value(output, &value);
    }
    output.push_str("\r\n");

    let mut children = reader.subkeys(key)?;
    children.sort();
    for child in children {
        export_tree(reader, &key.child(&child), output, count)?;
    }
    Ok(())
}

/// Write one value in regedit 5.00 syntax, choosing the most readable form
/// that reproduces the stored bytes exactly.
fn write_value(output: &mut String, value: &RegistryRawValue) {
    if value.name.is_empty() {
        output.push('@');
    } else {
        output.push('"');
        output.push_str(&escape_string(&value.name));
        output.push('"');
    }
    output.push('=');
    let bytes = value.bytes.as_slice();
    let kind = value.kind;
    match kind {
        REG_SZ => match plain_sz(bytes) {
            Some(text) => {
                output.push('"');
                output.push_str(&escape_string(&text));
                output.push('"');
            }
            // Unterminated, double-terminated or NUL-bearing strings keep
            // their exact bytes in the hexadecimal form.
            None => write_hex(output, REG_SZ, bytes),
        },
        REG_DWORD if bytes.len() == 4 => {
            let _ = write!(
                output,
                "dword:{:08x}",
                u32::from_le_bytes(bytes.try_into().expect("length checked"))
            );
        }
        REG_QWORD if bytes.len() == 8 => {
            output.push_str("hex(b):");
            output.push_str(&hex_bytes(bytes));
        }
        // REG_EXPAND_SZ keeps its unexpanded `%VAR%` references and
        // REG_MULTI_SZ its separators, verbatim.
        REG_EXPAND_SZ | REG_MULTI_SZ => write_hex(output, kind, bytes),
        // Unknown types keep their type code.
        kind => write_hex(output, kind, bytes),
    }
    output.push_str("\r\n");
}

fn write_hex(output: &mut String, kind: u32, bytes: &[u8]) {
    if kind == REG_BINARY {
        output.push_str("hex:");
    } else {
        let _ = write!(output, "hex({kind}):");
    }
    output.push_str(&hex_bytes(bytes));
}

/// A `REG_SZ` regedit writes as a quoted string: UTF-16 units that end with a
/// single NUL and contain no other. The length is a whole number of units
/// here because the chunks cover whole units and an odd trailing byte is
/// checked first.
fn plain_sz(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    let &last = units.last()?;
    if last != 0 || units[..units.len() - 1].contains(&0) {
        return None;
    }
    String::from_utf16(&units[..units.len() - 1]).ok()
}

fn escape_string(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

fn hex_bytes(bytes: &[u8]) -> String {
    let parts: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    wrap_hex(&parts)
}

fn wrap_hex(parts: &[String]) -> String {
    let mut output = String::new();
    for (index, part) in parts.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        if index > 0 && index % 25 == 0 {
            output.push_str("\\\r\n  ");
        }
        output.push_str(part);
    }
    output
}

fn encode_reg(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xff, 0xfe];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn registry_path(key: &RegistryKey) -> String {
    let mut path = key.path.clone();
    if key.hive == RegistryHive::Hklm && key.view == RegistryView::Native32 {
        // Native32 keys are stored logically without WOW6432Node; the export
        // must name the physical key or restoring it would hit the 64-bit view.
        if let Some(rest) = path
            .get(..9)
            .filter(|prefix| prefix.eq_ignore_ascii_case("Software\\"))
            .map(|_| &path[9..])
        {
            if !rest
                .get(..12)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("WOW6432Node\\"))
            {
                path = format!("{}\\WOW6432Node\\{}", &path[..8], rest);
            }
        }
    }
    format!("{}\\{}", hive_tag(key.hive), path)
}

fn hive_tag(hive: RegistryHive) -> &'static str {
    match hive {
        RegistryHive::Hklm => "HKEY_LOCAL_MACHINE",
        RegistryHive::Hkcu => "HKEY_CURRENT_USER",
    }
}

fn view_tag(view: RegistryView) -> &'static str {
    match view {
        RegistryView::Native64 => "64",
        RegistryView::Native32 => "32",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{RegistryValue, RegistryValueKind};
    use crate::test_support::{dword_value, string_value, MockRegistry};
    use std::sync::{Arc, Mutex};

    type WrittenFiles = Arc<Mutex<std::collections::HashMap<PathBuf, Vec<u8>>>>;

    #[derive(Default)]
    struct MemoryWriter {
        files: WrittenFiles,
        directories: Mutex<Vec<PathBuf>>,
    }

    impl FileWriter for MemoryWriter {
        fn create_dir_all(&self, _path: &Path) -> std::io::Result<()> {
            Ok(())
        }

        fn create_dir_new(&self, path: &Path) -> std::io::Result<()> {
            let mut directories = self.directories.lock().unwrap();
            if directories.iter().any(|existing| existing == path) {
                return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
            }
            directories.push(path.to_path_buf());
            Ok(())
        }

        fn write(&self, _path: &Path, _bytes: &[u8]) -> std::io::Result<()> {
            unreachable!("the backup writer only creates new files")
        }

        fn write_new(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
            let mut files = self.files.lock().unwrap();
            if files.contains_key(path) {
                return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
            }
            files.insert(path.to_path_buf(), bytes.to_vec());
            Ok(())
        }
    }

    fn utf16le(text: &str, terminated: bool) -> Vec<u8> {
        text.encode_utf16()
            .chain(terminated.then_some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn raw(name: &str, kind: u32, bytes: &[u8]) -> RegistryRawValue {
        RegistryRawValue {
            name: name.into(),
            kind,
            bytes: bytes.to_vec(),
        }
    }

    fn export(values: Vec<RegistryRawValue>) -> (String, WrittenFiles) {
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, r"Software\Acme");
        let registry = MockRegistry::new().with_raw_key(key.clone(), values);
        let writer = MemoryWriter::default();
        let backup =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup\1"), &[key]).unwrap();
        let files = writer.files.lock().unwrap();
        let bytes = files
            .get(&backup.directory.join(&backup.entries[0].file))
            .expect("reg file");
        let text = String::from_utf16(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        drop(files);
        (text, writer.files.clone())
    }

    #[test]
    fn exports_utf16_reg_with_defaults_and_types() {
        let key = RegistryKey::new(
            RegistryHive::Hklm,
            RegistryView::Native64,
            r"SOFTWARE\Acme\App",
        );
        let child = key.child("Sub");
        let registry = MockRegistry::new()
            .with_key(
                key.clone(),
                vec![
                    string_value("DisplayName", "Acme \"App\""),
                    dword_value("Flag", 7),
                    RegistryValue {
                        name: String::new(),
                        kind: RegistryValueKind::String,
                        data: crate::ports::RegistryData::String("default".into()),
                    },
                ],
            )
            .with_key(child, vec![]);
        let writer = MemoryWriter::default();
        let backup =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup\1"), &[key]).unwrap();
        assert_eq!(backup.entries.len(), 1);
        let files = writer.files.lock().unwrap();
        let reg = files
            .iter()
            .find(|(path, _)| path.extension().is_some_and(|ext| ext == "reg"))
            .map(|(_, bytes)| bytes)
            .unwrap();
        assert_eq!(&reg[..2], &[0xff, 0xfe]);
        let text = decode(reg);
        assert!(text.contains(r#"[HKEY_LOCAL_MACHINE\SOFTWARE\Acme\App]"#));
        assert!(text.contains(r#""DisplayName"="Acme \"App\"""#));
        assert!(text.contains(r#""Flag"=dword:00000007"#));
        assert!(text.contains(r#"@="default""#));
        assert!(text.contains(r#"[HKEY_LOCAL_MACHINE\SOFTWARE\Acme\App\Sub]"#));
    }

    fn decode(bytes: &[u8]) -> String {
        String::from_utf16(
            &bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    /// Read a `hex(n):…` body back into bytes.
    fn hex_body(text: &str, prefix: &str) -> Vec<u8> {
        let start = text.find(prefix).expect("prefix") + prefix.len();
        let rest = &text[start..];
        let joined = rest.replace("\\\r\n  ", "");
        let end = joined.find("\r\n").unwrap_or(joined.len());
        let body = &joined[..end];
        if body.is_empty() {
            return Vec::new();
        }
        body.split(',')
            .map(|part| u8::from_str_radix(part, 16).unwrap())
            .collect()
    }

    #[test]
    fn expand_string_keeps_its_unexpanded_bytes() {
        let stored = utf16le(r"%SystemRoot%\System32\app.dll", true);
        let (text, _) = export(vec![raw("Path", REG_EXPAND_SZ, &stored)]);
        assert!(text.contains(r#""Path"=hex(2):"#), "{text}");
        assert_eq!(hex_body(&text, r#""Path"=hex(2):"#), stored);
        assert!(
            !text.contains("SystemRoot"),
            "the variable is data, not expanded"
        );
    }

    #[test]
    fn unknown_types_keep_their_type_code_and_bytes() {
        let stored = [0x12u8, 0x00, 0xff, 0x7f];
        let (text, _) = export(vec![raw("Blob", 5, &stored), raw("None", 0, &[])]);
        assert!(text.contains(r#""Blob"=hex(5):"#), "{text}");
        assert_eq!(hex_body(&text, r#""Blob"=hex(5):"#), stored);
        assert!(text.contains(r#""None"=hex(0):"#), "{text}");
    }

    #[test]
    fn multi_string_keeps_empty_elements_and_terminators() {
        // `one`, an empty element, `three`, then the list terminator.
        let stored: Vec<u8> = "one\0\0three\0\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let (text, _) = export(vec![raw("List", REG_MULTI_SZ, &stored)]);
        assert!(text.contains(r#""List"=hex(7):"#), "{text}");
        assert_eq!(hex_body(&text, r#""List"=hex(7):"#), stored);
    }

    #[test]
    fn odd_sz_values_fall_back_to_the_exact_hex_form() {
        // Embedded NUL, a double terminator, no terminator and an odd length
        // cannot be written as a quoted string without changing the data.
        let embedded = utf16le("a\0b", true);
        let double = utf16le("ab", true)
            .into_iter()
            .chain(0u16.to_le_bytes())
            .collect::<Vec<_>>();
        let unterminated = utf16le("ab", false);
        let odd = vec![b'a', 0, 0];
        for (name, bytes) in [
            ("Embedded", embedded),
            ("Double", double),
            ("Unterminated", unterminated),
            ("Odd", odd),
        ] {
            let (text, _) = export(vec![raw(name, REG_SZ, &bytes)]);
            assert!(
                text.contains(&format!(r#""{name}"=hex(1):"#)),
                "{name}: {text}"
            );
            assert_eq!(
                hex_body(&text, &format!(r#""{name}"=hex(1):"#)),
                bytes,
                "{name}"
            );
        }
        // The ordinary and the empty string stay readable.
        let (text, _) = export(vec![
            raw("Plain", REG_SZ, &utf16le("C:\\Apps", true)),
            raw("Empty", REG_SZ, &utf16le("", true)),
        ]);
        assert!(text.contains(r#""Plain"="C:\\Apps""#), "{text}");
        assert!(text.contains(r#""Empty"=""#), "{text}");
    }

    #[test]
    fn dword_and_qword_of_unexpected_size_keep_their_bytes() {
        let (text, _) = export(vec![
            raw("Short", REG_DWORD, &[1, 0, 0]),
            raw("Big", REG_QWORD, &[7, 0, 0, 0, 0, 0, 0, 0]),
        ]);
        assert!(text.contains(r#""Short"=hex(4):"#), "{text}");
        assert!(
            text.contains(r#""Big"=hex(b):07,00,00,00,00,00,00,00"#),
            "{text}"
        );
    }

    #[test]
    fn read_failure_aborts_before_writes() {
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, r"Software\Acme");
        let registry =
            MockRegistry::new().with_failure(key.clone(), RegistryError::new(5, "access denied"));
        let writer = MemoryWriter::default();
        let error =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup"), &[key]).unwrap_err();
        assert_eq!(error.code, 5);
        assert!(writer.files.lock().unwrap().is_empty());
        assert!(writer.directories.lock().unwrap().is_empty());
    }

    #[test]
    fn an_existing_backup_directory_is_refused_and_nothing_is_written() {
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, r"Software\Acme");
        let registry = MockRegistry::new().with_key(key.clone(), vec![]);
        let writer = MemoryWriter::default();
        writer.create_dir_new(Path::new(r"C:\Backup")).unwrap();
        let error =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup"), &[key]).unwrap_err();
        assert!(
            error.message.contains("refusing to reuse"),
            "{}",
            error.message
        );
        assert!(writer.files.lock().unwrap().is_empty());
    }

    #[test]
    fn two_runs_in_one_second_keep_both_backups() {
        // Fixed clock: both runs name their folder `…-1700000000-<token>`.
        use crate::staging::backup_run_directory_at;
        let root = Path::new(r"C:\Users\demo\AppData\Local");
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, r"Software\Acme");
        let registry = MockRegistry::new().with_key(key.clone(), vec![string_value("A", "1")]);
        let writer = MemoryWriter::default();
        let first = backup_run_directory_at(root, "uninstall", 1_700_000_000);
        let second = backup_run_directory_at(root, "uninstall", 1_700_000_000);
        assert_ne!(first, second);

        let one =
            RegistryBackup::build(&registry, &writer, &first, std::slice::from_ref(&key)).unwrap();
        let two =
            RegistryBackup::build(&registry, &writer, &second, std::slice::from_ref(&key)).unwrap();

        let files = writer.files.lock().unwrap();
        assert!(files.contains_key(&one.directory.join("manifest.json")));
        assert!(files.contains_key(&two.directory.join("manifest.json")));
        assert_eq!(
            files
                .keys()
                .filter(|path| path.extension().is_some_and(|ext| ext == "reg"))
                .count(),
            2
        );
    }

    #[test]
    fn hklm_native32_export_names_wow6432node_key() {
        let key = RegistryKey::new(
            RegistryHive::Hklm,
            RegistryView::Native32,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Gone",
        );
        let registry = MockRegistry::new().with_key(key.clone(), vec![]);
        let writer = MemoryWriter::default();
        let backup =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup\1"), &[key]).unwrap();
        let files = writer.files.lock().unwrap();
        let reg = files
            .get(&backup.directory.join(&backup.entries[0].file))
            .expect("reg file");
        let text = decode(reg);
        assert!(text.contains(
            r"[HKEY_LOCAL_MACHINE\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Gone]"
        ));
    }

    #[test]
    fn hkcu_native32_export_stays_in_shared_software_view() {
        let key = RegistryKey::new(
            RegistryHive::Hkcu,
            RegistryView::Native32,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Gone",
        );
        let registry = MockRegistry::new().with_key(key.clone(), vec![]);
        let writer = MemoryWriter::default();
        let backup =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup\2"), &[key]).unwrap();
        let files = writer.files.lock().unwrap();
        let reg = files
            .get(&backup.directory.join(&backup.entries[0].file))
            .expect("reg file");
        let text = decode(reg);
        assert!(text.contains(
            r"[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\Gone]"
        ));
        assert!(!text.contains("HKEY_CURRENT_USER\\Software\\WOW6432Node"));
    }

    #[test]
    fn expand_string_from_decoded_values_is_exported_as_hex_two() {
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, r"Software\Acme");
        let registry = MockRegistry::new().with_key(
            key.clone(),
            vec![RegistryValue {
                name: "Path".into(),
                kind: RegistryValueKind::ExpandString,
                data: crate::ports::RegistryData::String(r"C:\Expanded".into()),
            }],
        );
        let writer = MemoryWriter::default();
        let backup =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup"), &[key]).unwrap();
        let files = writer.files.lock().unwrap();
        let reg = files
            .get(&backup.directory.join(&backup.entries[0].file))
            .expect("reg file");
        let text = decode(reg);
        assert!(text.contains("\"Path\"=hex(2):"));
    }

    #[test]
    fn qword_is_exported_as_eight_bytes() {
        let key = RegistryKey::new(RegistryHive::Hkcu, RegistryView::Native64, r"Software\Acme");
        let registry = MockRegistry::new().with_key(
            key.clone(),
            vec![RegistryValue {
                name: "Big".into(),
                kind: RegistryValueKind::Qword,
                data: crate::ports::RegistryData::Qword(7),
            }],
        );
        let writer = MemoryWriter::default();
        let backup =
            RegistryBackup::build(&registry, &writer, Path::new(r"C:\Backup"), &[key]).unwrap();
        let files = writer.files.lock().unwrap();
        let reg = files
            .get(&backup.directory.join(&backup.entries[0].file))
            .expect("reg file");
        let text = decode(reg);
        assert!(text.contains("\"Big\"=hex(b):07,00,00,00,00,00,00,00"));
    }
}
