//! Installer identification and silent-uninstall argument synthesis.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rayon::prelude::*;

use crate::command::{parse_command, CommandArgument, CommandSpec, ParsedCommand};
use crate::model::{AppEntry, AppSource, InstallerType, QuietSupport};
use crate::package_id::{
    choco_uninstall_command, scoop_uninstall_command, winget_uninstall_command,
};
use crate::ports::FileSystem;
use crate::util::normalize_path_key;

/// Only the beginning of an executable is scanned for installer markers.
///
/// shortcut: 512 KiB covers the marker regions of the known stubs; if a real
/// installer is missed, parse the PE section table and read only the
/// marker-bearing sections and overlay instead of raising this again.
const PE_SCAN_LIMIT: usize = 512 * 1024;

const PE_MARKERS: &[&str] = &[
    "Inno Setup",
    "NullsoftInst",
    "WixBundle",
    "InstallShield",
    "ISSetup",
    "Squirrel",
    "Velopack",
];

/// Work deferred to the second pass. The normalized command keys are computed
/// once here: the marker scan needs them, and so does the classification pass,
/// which used to re-normalize every command's program path.
enum Pending {
    Resolved(InstallerType),
    Inspect {
        commands: Vec<ParsedCommand>,
        keys: Vec<String>,
        signals: CommandSignals,
    },
}

/// Lowercased text fields reused by both classification passes.
struct CommandSignals {
    command: String,
    registry: String,
    file_name: String,
}

impl CommandSignals {
    fn build(app: &AppEntry, commands: &[ParsedCommand], command: String) -> Self {
        Self {
            command,
            registry: app
                .registry_key
                .as_ref()
                .map(|key| key.path.to_ascii_lowercase())
                .unwrap_or_default(),
            file_name: program_file_name(commands),
        }
    }

    fn has_msi(&self) -> bool {
        self.command.contains("msiexec")
            || self.command.contains("windowsinstaller")
            || contains_msi_guid(&self.command)
    }

    fn has_inno(&self) -> bool {
        self.registry.ends_with("_is1") || is_inno_uninstaller(&self.file_name)
    }
}

/// Adds installer classification and quiet uninstall commands to discovered apps.
pub struct InstallerHeuristics {
    fs: Arc<dyn FileSystem>,
}

impl InstallerHeuristics {
    pub fn new(fs: Arc<dyn FileSystem>) -> Self {
        Self { fs }
    }

    pub fn apply(&self, app: &mut AppEntry) {
        if app.installer_type == InstallerType::Unknown {
            app.installer_type = self.detect(app);
        }
        self.update_quiet(app);
    }

    pub fn apply_all(&self, apps: &mut [AppEntry]) {
        let pending: Vec<Pending> = apps
            .par_iter()
            .map(|app| {
                if app.installer_type != InstallerType::Unknown {
                    return Pending::Resolved(app.installer_type);
                }
                if let Some(installer_type) = source_installer_type(app.source) {
                    return Pending::Resolved(installer_type);
                }
                let command = command_text(app);
                if is_msi_text(&command) {
                    return Pending::Resolved(InstallerType::Msi);
                }
                let commands = self.commands(app);
                let keys = commands
                    .iter()
                    .map(|command| normalize_path_key(&command.program))
                    .collect();
                let signals = CommandSignals::build(app, &commands, command);
                Pending::Inspect {
                    commands,
                    keys,
                    signals,
                }
            })
            .collect();

        let mut scan_paths: Vec<(String, PathBuf)> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();
        for pending in &pending {
            let Pending::Inspect {
                commands,
                keys,
                signals,
            } = pending
            else {
                continue;
            };
            if signals.has_inno() {
                continue;
            }
            for (command, key) in commands.iter().zip(keys) {
                if seen.insert(key.as_str()) {
                    scan_paths.push((key.clone(), command.program.clone()));
                }
            }
        }

        let markers: HashMap<String, Vec<&'static str>> = scan_paths
            .par_iter()
            .map(|(key, program)| (key.clone(), self.scan_markers(program)))
            .collect();

        apps.par_iter_mut().zip(pending).for_each(|(app, pending)| {
            let mut pre_parsed = None;
            if app.installer_type == InstallerType::Unknown {
                app.installer_type = match pending {
                    Pending::Resolved(installer_type) => installer_type,
                    Pending::Inspect {
                        commands,
                        keys,
                        signals,
                    } => {
                        let found = keys
                            .iter()
                            .filter_map(|key| markers.get(key))
                            .flatten()
                            .copied()
                            .collect::<Vec<_>>();
                        let detected = classify(app, &signals, &commands, &found);
                        if app.quiet_uninstall_string.is_none() && commands.len() == 1 {
                            pre_parsed = commands.into_iter().next();
                        }
                        detected
                    }
                };
            }
            self.update_quiet_with_parsed(app, pre_parsed);
        });
    }

    fn detect(&self, app: &AppEntry) -> InstallerType {
        // A provider (or a dedupe merge with a Registry entry) may already know
        // the concrete installer; never overwrite it with a launcher default.
        if app.installer_type != InstallerType::Unknown {
            return app.installer_type;
        }
        if let Some(installer_type) = source_installer_type(app.source) {
            return installer_type;
        }
        let commands = self.commands(app);
        let markers = self.pe_markers(&commands);
        let signals = CommandSignals::build(app, &commands, command_text(app));
        classify(app, &signals, &commands, &markers)
    }

    fn update_quiet(&self, app: &mut AppEntry) {
        self.update_quiet_with_parsed(app, None);
    }

    fn update_quiet_with_parsed(&self, app: &mut AppEntry, pre_parsed: Option<ParsedCommand>) {
        if app.installer_type == InstallerType::AppX {
            app.quiet_support = QuietSupport::Supported;
            return;
        }
        if app
            .quiet_uninstall_string
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
        {
            app.quiet_support = QuietSupport::Supported;
            return;
        }
        if app.installer_type == InstallerType::Steam {
            app.quiet_support = QuietSupport::Unsupported;
            return;
        }

        let quiet = match app.installer_type {
            InstallerType::Winget => app
                .id
                .strip_prefix("winget:")
                .and_then(winget_uninstall_command),
            InstallerType::Scoop => app
                .id
                .strip_prefix("scoop:")
                .and_then(scoop_uninstall_command),
            InstallerType::Chocolatey => app
                .id
                .strip_prefix("choco:")
                .and_then(choco_uninstall_command),
            InstallerType::AppX
            | InstallerType::Steam
            | InstallerType::Portable
            | InstallerType::Unknown => None,
            InstallerType::Msi
            | InstallerType::InnoSetup
            | InstallerType::Nsis
            | InstallerType::InstallShield
            | InstallerType::Squirrel
            | InstallerType::Burn => {
                let parsed = match pre_parsed {
                    Some(parsed) => parsed,
                    None => {
                        let Some(raw) = app.uninstall_string.as_deref() else {
                            return;
                        };
                        parse_command(raw, self.fs.as_ref())
                    }
                };
                match app.installer_type {
                    InstallerType::Msi => synthesize_msi(&parsed),
                    InstallerType::InnoSetup => append_arguments(
                        &parsed,
                        &["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"],
                    ),
                    InstallerType::Nsis => append_nsis_switch(&parsed),
                    InstallerType::InstallShield => {
                        app.quiet_support = QuietSupport::Uncertain;
                        append_raw_arguments(&parsed, &["/s", "/v\"/qn /norestart\""])
                    }
                    InstallerType::Squirrel => {
                        let mut spec = CommandSpec::from_parsed(&parsed);
                        if !spec
                            .arguments
                            .iter()
                            .any(|argument| argument.as_str() == "--uninstall")
                        {
                            spec.arguments
                                .push(CommandArgument::Quoted("--uninstall".to_string()));
                        }
                        if !spec
                            .arguments
                            .iter()
                            .any(|argument| argument.as_str() == "-s")
                        {
                            spec.arguments
                                .push(CommandArgument::Quoted("-s".to_string()));
                        }
                        Some(spec.command_line())
                    }
                    InstallerType::Burn => {
                        append_arguments(&parsed, &["/uninstall", "/quiet", "/norestart"])
                    }
                    _ => None,
                }
            }
        };

        if let Some(quiet) = quiet {
            app.quiet_uninstall_string = Some(quiet);
            if app.quiet_support != QuietSupport::Uncertain {
                app.quiet_support = QuietSupport::Supported;
            }
        }
    }

    fn commands(&self, app: &AppEntry) -> Vec<ParsedCommand> {
        app.uninstall_string
            .iter()
            .chain(app.quiet_uninstall_string.iter())
            .map(|raw| parse_command(raw, self.fs.as_ref()))
            .filter(|command| command.program_exists)
            .collect()
    }

    fn scan_markers(&self, program: &Path) -> Vec<&'static str> {
        let Ok(bytes) = self.fs.read_prefix(program, PE_SCAN_LIMIT) else {
            return Vec::new();
        };
        PE_MARKERS
            .iter()
            .filter(|marker| contains_ascii(&bytes, marker) || contains_utf16le(&bytes, marker))
            .copied()
            .collect()
    }

    fn pe_markers(&self, commands: &[ParsedCommand]) -> Vec<&'static str> {
        let mut seen = Vec::new();
        let mut scanned = HashSet::new();
        for command in commands {
            if !scanned.insert(normalize_path_key(&command.program)) {
                continue;
            }
            for marker in self.scan_markers(&command.program) {
                if !seen.contains(&marker) {
                    seen.push(marker);
                }
            }
        }
        seen
    }
}

fn source_installer_type(source: AppSource) -> Option<InstallerType> {
    match source {
        AppSource::AppX => Some(InstallerType::AppX),
        AppSource::Steam => Some(InstallerType::Steam),
        AppSource::Scoop => Some(InstallerType::Scoop),
        AppSource::Chocolatey => Some(InstallerType::Chocolatey),
        AppSource::Winget => Some(InstallerType::Winget),
        AppSource::Msi => Some(InstallerType::Msi),
        AppSource::Epic
        | AppSource::Gog
        | AppSource::Ea
        | AppSource::Ubisoft
        | AppSource::Registry
        | AppSource::Orphaned => None,
    }
}

fn command_text(app: &AppEntry) -> String {
    app.uninstall_string
        .iter()
        .chain(app.quiet_uninstall_string.iter())
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_msi_text(text: &str) -> bool {
    text.contains("msiexec") || text.contains("windowsinstaller") || contains_msi_guid(text)
}

fn program_file_name(commands: &[ParsedCommand]) -> String {
    commands
        .iter()
        .filter_map(|command| command.program.file_name())
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

fn classify(
    app: &AppEntry,
    signals: &CommandSignals,
    commands: &[ParsedCommand],
    markers: &[&'static str],
) -> InstallerType {
    if signals.has_msi() {
        return InstallerType::Msi;
    }
    if signals.has_inno() || markers.contains(&"Inno Setup") {
        return InstallerType::InnoSetup;
    }
    if signals.file_name == "uninstall.exe"
        || signals.file_name == "uninst.exe"
        || markers.contains(&"NullsoftInst")
    {
        return InstallerType::Nsis;
    }
    let program_text = commands
        .iter()
        .map(|command| command.program.to_string_lossy().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    if (signals.file_name == "update.exe" && signals.command.contains("--uninstall"))
        || program_text.contains("squirrel")
        || markers.contains(&"Squirrel")
        || markers.contains(&"Velopack")
    {
        return InstallerType::Squirrel;
    }
    let publisher_text = app.publisher.as_deref().unwrap_or("").to_ascii_lowercase();
    if publisher_text.contains("installshield")
        || program_text.contains("installshield")
        || markers.contains(&"InstallShield")
        || markers.contains(&"ISSetup")
    {
        return InstallerType::InstallShield;
    }
    if markers.contains(&"WixBundle") || markers.contains(&"Burn") {
        return InstallerType::Burn;
    }
    InstallerType::Unknown
}

fn contains_ascii(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

fn contains_utf16le(haystack: &[u8], needle: &str) -> bool {
    let encoded = needle
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    haystack
        .windows(encoded.len())
        .any(|window| window == encoded)
}

fn contains_msi_guid(text: &str) -> bool {
    let mut index = 0;
    while let Some(offset) = text[index..].find('{') {
        let start = index + offset;
        if let Some(end) = text[start..].find('}') {
            let candidate = &text[start + 1..start + end];
            if candidate.len() == 36
                && candidate
                    .chars()
                    .all(|character| character.is_ascii_hexdigit() || character == '-')
            {
                return true;
            }
            index = start + end + 1;
        } else {
            break;
        }
    }
    false
}

fn is_inno_uninstaller(file_name: &str) -> bool {
    let Some(rest) = file_name.strip_prefix("unins") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(".exe") else {
        return false;
    };
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

fn append_arguments(parsed: &ParsedCommand, arguments: &[&str]) -> Option<String> {
    let mut spec = CommandSpec::from_parsed(parsed);
    for argument in arguments {
        spec.arguments
            .push(CommandArgument::Quoted((*argument).to_string()));
    }
    Some(spec.command_line())
}

fn append_raw_arguments(parsed: &ParsedCommand, arguments: &[&str]) -> Option<String> {
    let mut spec = CommandSpec::from_parsed(parsed);
    for argument in arguments {
        spec.arguments
            .push(CommandArgument::Raw((*argument).to_string()));
    }
    Some(spec.command_line())
}

fn append_nsis_switch(parsed: &ParsedCommand) -> Option<String> {
    let mut spec = CommandSpec::from_parsed(parsed);
    if spec
        .arguments
        .iter()
        .any(|argument| argument.as_str().eq_ignore_ascii_case("/S"))
    {
        return Some(spec.command_line());
    }
    let switch = CommandArgument::Quoted("/S".to_string());
    if matches!(spec.arguments.last(), Some(CommandArgument::Raw(value)) if value.starts_with("_?="))
    {
        let last = spec.arguments.len() - 1;
        spec.arguments.insert(last, switch);
    } else {
        spec.arguments.push(switch);
    }
    Some(spec.command_line())
}

fn synthesize_msi(parsed: &ParsedCommand) -> Option<String> {
    if let Some(code) = extract_guid(&parsed.arguments.join(" ")) {
        return Some(format!("msiexec.exe /x {code} /qn /norestart"));
    }
    append_arguments(parsed, &["/qn", "/norestart"])
}

fn extract_guid(text: &str) -> Option<String> {
    let mut index = 0;
    while let Some(offset) = text[index..].find('{') {
        let start = index + offset;
        let Some(end) = text[start..].find('}') else {
            break;
        };
        let candidate = &text[start..=start + end];
        let inner = &candidate[1..candidate.len() - 1];
        if inner.len() == 36
            && inner
                .chars()
                .all(|character| character.is_ascii_hexdigit() || character == '-')
        {
            return Some(candidate.to_string());
        }
        index = start + end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::InMemoryFileSystem;

    fn app(id: &str, source: AppSource, uninstall: &str) -> AppEntry {
        let mut app = AppEntry::new(id, "Demo", source);
        app.uninstall_string = Some(uninstall.to_string());
        app
    }

    fn heuristics() -> InstallerHeuristics {
        InstallerHeuristics::new(Arc::new(
            InMemoryFileSystem::new()
                .with_file(
                    r"C:\Program Files\Demo\unins000.exe",
                    b"MZ....Inno Setup".to_vec(),
                )
                .with_file(
                    r"C:\Program Files\Demo\uninstall.exe",
                    b"MZ....NullsoftInst".to_vec(),
                ),
        ))
    }

    #[test]
    fn classifies_msi_and_builds_canonical_quiet_command() {
        let mut entry = app(
            "reg:1",
            AppSource::Registry,
            r"msiexec.exe /I{11111111-2222-3333-4444-555555555555}",
        );
        heuristics().apply(&mut entry);
        assert_eq!(entry.installer_type, InstallerType::Msi);
        assert_eq!(
            entry.quiet_uninstall_string.as_deref(),
            Some("msiexec.exe /x {11111111-2222-3333-4444-555555555555} /qn /norestart")
        );
        assert_eq!(entry.quiet_support, QuietSupport::Supported);
    }

    #[test]
    fn classifies_inno_from_filename_and_pe_marker() {
        let mut entry = app(
            "reg:2",
            AppSource::Registry,
            r#""C:\Program Files\Demo\unins000.exe" /SILENT"#,
        );
        heuristics().apply(&mut entry);
        assert_eq!(entry.installer_type, InstallerType::InnoSetup);
        assert!(entry
            .quiet_uninstall_string
            .as_deref()
            .unwrap()
            .contains("/VERYSILENT"));
    }

    #[test]
    fn classifies_nsis_and_keeps_raw_suffix_last() {
        let mut entry = app(
            "reg:3",
            AppSource::Registry,
            r#""C:\Program Files\Demo\uninstall.exe" _?=C:\Program Files\Demo"#,
        );
        heuristics().apply(&mut entry);
        assert_eq!(entry.installer_type, InstallerType::Nsis);
        let quiet = entry.quiet_uninstall_string.unwrap();
        assert!(quiet.ends_with("_?=C:\\Program Files\\Demo"));
        assert!(quiet.contains("/S "));
    }

    #[test]
    fn classifies_installshield_as_uncertain() {
        let mut entry = app(
            "reg:4",
            AppSource::Registry,
            r"C:\Program Files\Demo\setup.exe",
        );
        entry.publisher = Some("InstallShield Software".to_string());
        heuristics().apply(&mut entry);
        assert_eq!(entry.installer_type, InstallerType::InstallShield);
        assert_eq!(entry.quiet_support, QuietSupport::Uncertain);
        assert!(entry
            .quiet_uninstall_string
            .as_deref()
            .unwrap()
            .contains("/v\"/qn /norestart\""));
    }

    #[test]
    fn appx_and_steam_quiet_support() {
        let mut appx = AppEntry::new("appx:x", "App", AppSource::AppX);
        heuristics().apply(&mut appx);
        assert_eq!(appx.installer_type, InstallerType::AppX);
        assert_eq!(appx.quiet_support, QuietSupport::Supported);
        assert!(appx.quiet_uninstall_string.is_none());

        let mut steam = AppEntry::new("steam:1", "Game", AppSource::Steam);
        heuristics().apply(&mut steam);
        assert_eq!(steam.installer_type, InstallerType::Steam);
        assert_eq!(steam.quiet_support, QuietSupport::Unsupported);
    }

    #[test]
    fn preserves_existing_quiet_command() {
        let mut entry = app(
            "reg:5",
            AppSource::Registry,
            r"C:\Program Files\Demo\unins000.exe",
        );
        entry.quiet_uninstall_string = Some(r#""C:\Program Files\Demo\unins000.exe" /S"#.into());
        entry.quiet_support = QuietSupport::Unknown;
        heuristics().apply(&mut entry);
        assert_eq!(entry.installer_type, InstallerType::InnoSetup);
        assert_eq!(
            entry.quiet_uninstall_string.as_deref(),
            Some(r#""C:\Program Files\Demo\unins000.exe" /S"#)
        );
        assert_eq!(entry.quiet_support, QuietSupport::Supported);
    }

    #[test]
    fn winget_and_chocolatey_synthesize_commands() {
        let h = InstallerHeuristics::new(Arc::new(InMemoryFileSystem::new()));
        let mut winget = AppEntry::new("winget:Git.Git", "Git", AppSource::Winget);
        winget.uninstall_string = Some("winget uninstall Git.Git".into());
        h.apply(&mut winget);
        assert_eq!(
            winget.quiet_uninstall_string.as_deref(),
            Some(r#"winget uninstall --id "Git.Git" --silent --accept-source-agreements"#)
        );

        let mut choco = AppEntry::new("choco:git", "Git", AppSource::Chocolatey);
        choco.uninstall_string = Some("choco uninstall git".into());
        h.apply(&mut choco);
        assert_eq!(
            choco.quiet_uninstall_string.as_deref(),
            Some(r#"choco uninstall "git" -y --no-progress"#)
        );
    }

    #[test]
    fn refuses_to_synthesize_a_command_for_a_hostile_package_id() {
        let h = InstallerHeuristics::new(Arc::new(InMemoryFileSystem::new()));
        let mut entry = AppEntry::new("winget:demo\" & calc & \"", "Evil", AppSource::Winget);
        entry.uninstall_string = Some("winget uninstall demo".into());
        h.apply(&mut entry);
        assert!(
            entry.quiet_uninstall_string.is_none(),
            "synthesized {:?}",
            entry.quiet_uninstall_string
        );
    }

    #[derive(Clone)]
    struct CountingFileSystem {
        inner: InMemoryFileSystem,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FileSystem for CountingFileSystem {
        fn read_dir(&self, path: &Path) -> std::io::Result<Vec<crate::ports::DirEntryInfo>> {
            self.inner.read_dir(path)
        }
        fn read_to_string(&self, path: &Path) -> std::io::Result<String> {
            self.inner.read_to_string(path)
        }
        fn read_prefix(&self, path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.read_prefix(path, limit)
        }
        fn exists(&self, path: &Path) -> bool {
            self.inner.exists(path)
        }
        fn is_dir(&self, path: &Path) -> bool {
            self.inner.is_dir(path)
        }
        fn file_size(&self, path: &Path) -> Option<u64> {
            self.inner.file_size(path)
        }
        fn is_reparse_point(&self, path: &Path) -> bool {
            self.inner.is_reparse_point(path)
        }
        fn canonicalize(&self, path: &Path) -> std::io::Result<std::path::PathBuf> {
            self.inner.canonicalize(path)
        }
    }

    #[test]
    fn shared_uninstaller_is_scanned_once() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fs = CountingFileSystem {
            inner: InMemoryFileSystem::new().with_file(
                r"C:\Program Files\Demo\setup.exe",
                b"MZ....Inno Setup".to_vec(),
            ),
            reads: reads.clone(),
        };
        let heuristics = InstallerHeuristics::new(Arc::new(fs));
        let mut apps = vec![
            app(
                "reg:6",
                AppSource::Registry,
                r"C:\Program Files\Demo\setup.exe",
            ),
            app(
                "reg:7",
                AppSource::Registry,
                r#""C:\Program Files\Demo\setup.exe" /S"#,
            ),
        ];
        heuristics.apply_all(&mut apps);
        assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(apps
            .iter()
            .all(|app| app.installer_type == InstallerType::InnoSetup));
    }

    #[test]
    fn extract_guid_scans_past_non_guid_braces() {
        let text = r#"setup.exe --note "{not-a-guid}" /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"#;
        assert_eq!(
            extract_guid(text).as_deref(),
            Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")
        );
        assert_eq!(extract_guid(r#"setup.exe "{not-a-guid}""#), None);
    }
}
