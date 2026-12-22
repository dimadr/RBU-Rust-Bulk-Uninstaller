//! Robust parsing and rebuilding of Windows command lines.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::AppEntry;
use crate::ports::FileSystem;
use crate::util::expand_env_vars;

/// A parsed uninstall command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedCommand {
    pub program: PathBuf,
    pub arguments: Vec<String>,
    pub program_exists: bool,
}

/// An argument that must be passed through verbatim, without quoting.
///
/// NSIS requires a trailing `_?=<directory>` argument to stay unquoted even
/// when the directory contains spaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandArgument {
    Quoted(String),
    Raw(String),
}

impl CommandArgument {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Quoted(value) | Self::Raw(value) => value,
        }
    }

    pub fn render(&self) -> String {
        match self {
            Self::Quoted(value) => quote_argument(value),
            Self::Raw(value) => value.clone(),
        }
    }
}

/// A fully resolved command ready for a process launcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub arguments: Vec<CommandArgument>,
    pub working_directory: Option<PathBuf>,
    /// Additional environment variables for the launched process only.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// The only folders a bare [`Self::program`] may be started from, besides
    /// the Windows directory.
    ///
    /// `None` keeps the plain search order (`%SystemRoot%\System32`, then
    /// `PATH`) for commands the user wrote themselves. An uninstall string
    /// carries `Some`: a name such as `winget` is only trusted where the
    /// application, or the package manager that owns the entry, actually
    /// installed it — never wherever `PATH` happens to point.
    #[serde(default)]
    pub owner_roots: Option<Vec<PathBuf>>,
}

impl CommandSpec {
    pub fn from_parsed(parsed: &ParsedCommand) -> Self {
        let mut spec = Self {
            program: parsed.program.clone(),
            arguments: Vec::new(),
            working_directory: None,
            env: BTreeMap::new(),
            owner_roots: None,
        };
        spec.push_arguments(parsed.arguments.clone());
        spec
    }

    /// Append already-tokenized arguments, applying the same `_?=` rule as
    /// [`Self::from_parsed`]: NSIS treats everything after it as a raw target
    /// directory and breaks if the token is quoted.
    pub fn push_arguments(&mut self, tokens: impl IntoIterator<Item = String>) {
        self.arguments.extend(tokens.into_iter().map(|token| {
            if token.trim_start().starts_with("_?=") {
                CommandArgument::Raw(token)
            } else {
                CommandArgument::Quoted(token)
            }
        }));
    }

    /// Rebuild a Windows command line. The program is always quoted when needed.
    pub fn command_line(&self) -> String {
        let mut parts = Vec::with_capacity(self.arguments.len() + 1);
        parts.push(quote_argument(&self.program.to_string_lossy()));
        parts.extend(self.arguments.iter().map(CommandArgument::render));
        parts.join(" ")
    }
}

/// Parse a raw `UninstallString` / `QuietUninstallString`.
///
/// Quoted programs are taken literally. For unquoted input, the longest
/// whitespace-delimited prefix that exists on disk is the program; this handles
/// the common `C:\Program Files\Foo\unins000.exe /S` case. If nothing exists,
/// the parser falls back to the first `.exe`/`.bat`/`.cmd`/`.msi` boundary and
/// then to the first whitespace token.
pub fn parse_command(raw: &str, fs: &dyn FileSystem) -> ParsedCommand {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedCommand {
            program: PathBuf::new(),
            arguments: Vec::new(),
            program_exists: false,
        };
    }

    let expanded = expand_env_vars(trimmed);

    if expanded.starts_with('"') {
        return parse_quoted(&expanded, fs);
    }

    let whole = Path::new(&expanded);
    if fs.exists(whole) && !fs.is_dir(whole) {
        return ParsedCommand {
            program: whole.to_path_buf(),
            arguments: Vec::new(),
            program_exists: true,
        };
    }

    if let Some((program, remainder)) = longest_existing_prefix(&expanded, fs) {
        return ParsedCommand {
            program: PathBuf::from(program),
            arguments: tokenize_arguments(remainder),
            program_exists: true,
        };
    }

    if let Some((program, remainder)) = extension_boundary(&expanded) {
        return ParsedCommand {
            program: PathBuf::from(program),
            program_exists: fs.exists(Path::new(program)) && !fs.is_dir(Path::new(program)),
            arguments: tokenize_arguments(remainder),
        };
    }

    let mut tokens = tokenize_windows(&expanded);
    if tokens.is_empty() {
        return ParsedCommand {
            program: PathBuf::new(),
            arguments: Vec::new(),
            program_exists: false,
        };
    }
    let program = PathBuf::from(tokens.remove(0));
    ParsedCommand {
        program_exists: fs.exists(&program) && !fs.is_dir(&program),
        program,
        arguments: tokens,
    }
}

/// Resolve the executable a command line would start, if it exists on disk.
///
/// The tokenizer owns the quoting and path-with-space rules; the extra
/// `exe_path_from_command` pass covers commands whose program token is missing
/// or is a bare wrapper (for example a `QuietUninstallString` that only names
/// the uninstaller further along the line). Both paths must be a real file.
pub fn resolve_executable(command: &str, fs: &dyn FileSystem) -> Option<PathBuf> {
    let parsed = parse_command(command, fs);
    if parsed.program_exists && !parsed.program.as_os_str().is_empty() {
        return Some(parsed.program);
    }
    let candidate = crate::util::exe_path_from_command(command)?;
    (fs.exists(&candidate) && !fs.is_dir(&candidate)).then_some(candidate)
}

/// The executable behind an app's uninstaller, resolved through the tokenizer.
pub fn uninstaller_executable(app: &AppEntry, fs: &dyn FileSystem) -> Option<PathBuf> {
    resolve_executable(app.uninstaller_command()?, fs)
}

/// Where the program token of a command line is going to be looked up.
///
/// Decided from the spelling alone, so it means the same on every host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramLocation {
    /// `C:\dir\app.exe` or `\\server\share\app.exe`: run as written.
    Absolute,
    /// `app.exe`: looked up in `%SystemRoot%\System32`, then `PATH`.
    Bare,
    /// `dir\app.exe`, `.\app.exe`, `C:app.exe`, `\app.exe`: depends on the
    /// current directory, or on the per-drive one.
    Relative,
}

pub fn program_location(program: &Path) -> ProgramLocation {
    let raw = program.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return match bytes.get(2) {
            Some(b'\\') | Some(b'/') => ProgramLocation::Absolute,
            _ => ProgramLocation::Relative,
        };
    }
    if let Some(after) = raw.strip_prefix(r"\\") {
        return match after.split_once(['\\', '/']) {
            // `\\server` alone is a relative root; `\\server\share` is not.
            Some((server, rest)) if !server.is_empty() && !rest.is_empty() => {
                ProgramLocation::Absolute
            }
            _ => ProgramLocation::Relative,
        };
    }
    if raw.contains(['\\', '/']) {
        return ProgramLocation::Relative;
    }
    ProgramLocation::Bare
}

/// The directories a bare program name is looked up in, in search order.
///
/// `%SystemRoot%\System32` comes first, as it does for the loader. Only
/// absolute `PATH` entries spelled plainly take part, see
/// [`search_directory_key`]: a relative entry would be resolved against
/// whatever the current directory happens to be.
pub fn program_search_directories(
    windows_dir: Option<&Path>,
    path: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    search_directories(
        windows_dir,
        path.into_iter().flat_map(std::env::split_paths),
    )
}

/// [`program_search_directories`] over already split `PATH` entries.
pub fn search_directories(
    windows_dir: Option<&Path>,
    path_entries: impl IntoIterator<Item = PathBuf>,
) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    if let Some(root) = windows_dir {
        directories.push(Path::new(root).join("System32"));
    }
    directories.extend(
        path_entries
            .into_iter()
            .filter(|entry| search_directory_key(entry).is_some()),
    );
    directories
}

/// Case-folded key of an absolute path that names exactly what it says.
///
/// `None` when the spelling needs interpreting before it is a path: a
/// drive-relative `C:dir`, a root-relative `\dir`, a `.`/`..` segment, a
/// verbatim `\\?\` prefix (which skips normalization, so a later `..` follows
/// the real parent, not the spelled one), an alternate stream, or no root at
/// all. Such entries never take part in a trust decision.
pub fn search_directory_key(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let bytes = raw.as_bytes();
    if bytes.contains(&0) || bytes.contains(&b'"') || raw.starts_with(r"\\.\") {
        return None;
    }
    let rooted = if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        matches!(bytes.get(2), Some(b'\\') | Some(b'/'))
    } else {
        // `\\server\share`, but never the verbatim `\\?\` namespace.
        raw.starts_with(r"\\")
            && !raw.starts_with(r"\\?\")
            && matches!(raw[2..].split_once(['\\', '/']), Some((_, rest)) if !rest.is_empty())
    };
    if !rooted {
        return None;
    }
    for segment in raw.split(['\\', '/']).skip(1) {
        if segment == "." || segment == ".." || segment.contains(':') {
            return None;
        }
    }
    Some(crate::util::normalize_path_key(path))
}

/// Whether a bare program token is a plain file name, so that joining it to a
/// search directory yields the path that will actually be opened.
pub fn is_plain_program_name(program: &Path) -> bool {
    let raw = program.to_string_lossy();
    !raw.is_empty()
        && !raw.contains(['\\', '/', ':', '"', '\0'])
        && !raw.ends_with(['.', ' '])
        && raw != "."
        && raw != ".."
}

/// What a bare program name resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BareProgram {
    /// The first existing candidate, and one the command is allowed to run.
    Trusted(PathBuf),
    /// The first existing candidate lies outside every trusted folder.
    Untrusted(PathBuf),
    /// No search directory contains the name.
    NotFound,
}

/// Find a bare program name, without letting `PATH` decide what gets run.
///
/// The candidates are tried in loader order. With `roots == None` the first
/// existing one wins. With roots, it must also be inside `windows_dir` or one
/// of them; otherwise the search stops right there instead of skipping ahead
/// to a later match, which would quietly run a different program than the
/// environment points at. `is_file` is the only filesystem access.
pub fn resolve_bare_program(
    program: &Path,
    directories: &[PathBuf],
    extensions: &[String],
    roots: Option<&[PathBuf]>,
    windows_dir: Option<&Path>,
    is_file: impl Fn(&Path) -> bool,
) -> BareProgram {
    let unrestricted = roots.is_none();
    let roots = roots.unwrap_or(&[]);
    for name in candidate_names(program, extensions) {
        for directory in directories {
            let candidate = directory.join(&name);
            if !is_file(&candidate) {
                continue;
            }
            let trusted = unrestricted
                || std::iter::once(windows_dir)
                    .chain(roots.iter().map(|root| Some(root.as_path())))
                    .filter_map(|root| root.and_then(search_directory_key))
                    .any(|root| {
                        search_directory_key(&candidate)
                            .is_some_and(|key| crate::util::path_is_within(&key, &root))
                    });
            return if trusted {
                BareProgram::Trusted(candidate)
            } else {
                BareProgram::Untrusted(candidate)
            };
        }
    }
    BareProgram::NotFound
}

/// Names to probe for a bare program: the exact name, then the `PATHEXT`
/// expansions.
///
/// Synthesized WinGet/Scoop/Chocolatey commands (`winget uninstall ...`) carry
/// no extension, so probing the bare name alone never finds `winget.exe` or
/// `scoop.cmd`.
pub fn candidate_names(program: &Path, extensions: &[String]) -> Vec<PathBuf> {
    let mut names = vec![program.to_path_buf()];
    if program.extension().is_none() {
        for extension in extensions {
            let mut name = program.as_os_str().to_owned();
            name.push(extension);
            names.push(PathBuf::from(name));
        }
    }
    names
}

fn parse_quoted(expanded: &str, fs: &dyn FileSystem) -> ParsedCommand {
    let after_quote = &expanded[1..];
    if let Some(end) = after_quote.find('"') {
        let program = PathBuf::from(&after_quote[..end]);
        let remainder = after_quote[end + 1..].trim();
        return ParsedCommand {
            program_exists: fs.exists(&program) && !fs.is_dir(&program),
            program,
            arguments: tokenize_arguments(remainder),
        };
    }

    // Keep legacy uninstaller strings permissive here; user-configured hook
    // commands are rejected by `has_unclosed_quote` before reaching this path.
    let program = PathBuf::from(after_quote.trim());
    ParsedCommand {
        program_exists: fs.exists(&program) && !fs.is_dir(&program),
        program,
        arguments: Vec::new(),
    }
}

fn longest_existing_prefix<'a>(input: &'a str, fs: &dyn FileSystem) -> Option<(&'a str, &'a str)> {
    let mut boundaries: Vec<usize> = input
        .char_indices()
        .filter_map(|(index, ch)| ch.is_whitespace().then_some(index))
        .collect();
    boundaries.reverse();

    for index in boundaries {
        let candidate = input[..index].trim_end();
        if candidate.is_empty() {
            continue;
        }
        if fs.exists(Path::new(candidate)) && !fs.is_dir(Path::new(candidate)) {
            return Some((candidate, input[index..].trim_start()));
        }
    }
    None
}

fn extension_boundary(input: &str) -> Option<(&str, &str)> {
    let lower = input.to_ascii_lowercase();
    let mut best: Option<usize> = None;
    for extension in [".exe", ".bat", ".cmd", ".msi"] {
        if let Some(index) = lower.find(extension) {
            let end = index + extension.len();
            best = Some(best.map_or(end, |current| current.min(end)));
        }
    }
    let end = best?;
    let program = input[..end].trim();
    let remainder = input[end..].trim_start();
    (!program.is_empty()).then_some((program, remainder))
}

/// Longest custom quiet-flag string the settings file accepts.
///
/// A pasted command is a realistic mistake; the cap keeps it out of the state
/// file without rejecting ordinary flag sets.
pub const MAX_QUIET_OVERRIDE_LEN: usize = 512;

/// Split user-entered silent flags into process arguments.
///
/// The tokens are handed to `CreateProcessW` as argv entries; they never pass
/// through `cmd.exe`, so shell metacharacters are inert data rather than
/// syntax. An empty string yields no tokens (the caller clears the override).
pub fn quiet_override_tokens(input: &str) -> Result<Vec<String>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.chars().count() > MAX_QUIET_OVERRIDE_LEN {
        return Err(format!(
            "Custom quiet flags are limited to {MAX_QUIET_OVERRIDE_LEN} characters"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Custom quiet flags cannot contain control characters".into());
    }
    let tokens = tokenize_arguments(trimmed);
    if tokens.is_empty() {
        return Err("No arguments were found".into());
    }
    Ok(tokens)
}

/// Rebuild the command line the Inspector previews: the resolved executable,
/// the app's recorded arguments, then the user's override tokens.
///
/// `base_command` is the app's raw uninstall string. Recovering its arguments
/// without touching the filesystem is best-effort; when the recorded path
/// cannot be matched against `program` (env vars, a provider rewrite) the first
/// token is dropped and the rest is kept.
pub fn preview_with_override(
    program: &Path,
    base_command: Option<&str>,
    overrides: &[String],
) -> String {
    let mut spec = CommandSpec {
        program: program.to_path_buf(),
        arguments: Vec::new(),
        working_directory: None,
        env: BTreeMap::new(),
        owner_roots: None,
    };
    spec.push_arguments(base_arguments(base_command, program));
    spec.push_arguments(overrides.iter().cloned());
    spec.command_line()
}

fn base_arguments(raw: Option<&str>, program: &Path) -> Vec<String> {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Vec::new();
    };
    if let Some(remainder) = quoted_program_remainder(raw) {
        return tokenize_arguments(remainder);
    }
    let tokens = tokenize_windows(raw);
    let program_text = program.to_string_lossy();
    let mut joined = String::new();
    for (index, token) in tokens.iter().enumerate() {
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(token);
        if joined.eq_ignore_ascii_case(&program_text) {
            return tokens[index + 1..].to_vec();
        }
        if joined.chars().count() >= program_text.chars().count() {
            break;
        }
    }
    tokens.into_iter().skip(1).collect()
}

fn quoted_program_remainder(raw: &str) -> Option<&str> {
    let rest = raw.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[end + 1..])
}

/// Split a command-line argument string with Windows `CommandLineToArgvW`
/// rules. A trailing unquoted `_?=<dir>` is kept whole, spaces included.
pub fn tokenize_arguments(input: &str) -> Vec<String> {
    if let Some(index) = nsis_raw_argument_start(input) {
        let mut arguments = tokenize_windows(input[..index].trim_end());
        arguments.push(input[index..].trim().to_string());
        return arguments;
    }
    tokenize_windows(input)
}

fn nsis_raw_argument_start(input: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut previous_is_space = true;
    for (index, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            previous_is_space = ch.is_whitespace();
            continue;
        }
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                previous_is_space = false;
            }
            '\\' if in_quotes => escaped = true,
            _ if previous_is_space && !in_quotes && input[index..].starts_with("_?=") => {
                return Some(index);
            }
            _ => previous_is_space = ch.is_whitespace(),
        }
    }
    None
}

/// Tokenize with the same backslash and quote rules used by Windows.
pub fn tokenize_windows(input: &str) -> Vec<String> {
    let mut arguments = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                let mut count = 1;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    count += 1;
                }
                if chars.peek() == Some(&'"') {
                    current.push_str(&"\\".repeat(count / 2));
                    if count % 2 == 0 {
                        chars.next();
                        in_quotes = !in_quotes;
                    } else {
                        chars.next();
                        current.push('"');
                    }
                    has_token = true;
                } else {
                    current.push_str(&"\\".repeat(count));
                }
            }
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
                has_token = true;
            }
            ch if ch.is_whitespace() && !in_quotes => {
                if has_token {
                    arguments.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            ch => {
                current.push(ch);
                has_token = true;
            }
        }
    }

    if has_token {
        arguments.push(current);
    }
    arguments
}

/// True when a double or token-leading single quote is never closed.
///
/// Double quotes follow the same backslash-escape rules as [`tokenize_windows`].
/// Single quotes are treated as delimiters only at the start of a token, so an
/// apostrophe inside a path such as `C:\Users\O'Brien\tool.exe` stays literal.
pub(crate) fn has_unclosed_quote(input: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut token_start = true;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_double {
            match ch {
                '\\' => {
                    let mut count = 1;
                    while chars.peek() == Some(&'\\') {
                        chars.next();
                        count += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        if count % 2 == 0 {
                            in_double = false;
                        }
                    }
                }
                '"' => {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                    } else {
                        in_double = false;
                    }
                }
                _ => {}
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '\\' => {
                    let mut count = 1;
                    while chars.peek() == Some(&'\\') {
                        chars.next();
                        count += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        if count % 2 == 0 {
                            in_double = true;
                        }
                    }
                    token_start = false;
                }
                '"' => {
                    in_double = true;
                    token_start = false;
                }
                '\'' if token_start => {
                    in_single = true;
                    token_start = false;
                }
                ch if ch.is_whitespace() => token_start = true,
                _ => token_start = false,
            }
        }
    }

    in_double || in_single
}

/// Quote one argument for `CreateProcessW` / Windows `CommandLineToArgvW`.
pub fn quote_argument(argument: &str) -> String {
    if !argument.is_empty() && !argument.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        return argument.to_string();
    }

    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for ch in argument.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                quoted.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                quoted.push(ch);
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::InMemoryFileSystem;

    fn exts() -> Vec<String> {
        [".EXE", ".CMD"].iter().map(|ext| ext.to_string()).collect()
    }

    fn existing(paths: &[&str]) -> impl Fn(&Path) -> bool {
        let known: Vec<String> = paths.iter().map(|path| path.to_ascii_lowercase()).collect();
        move |path| {
            known
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(&path.to_string_lossy()))
        }
    }

    #[test]
    fn program_location_follows_the_spelling_on_every_host() {
        for absolute in [
            r"C:\Demo\unins000.exe",
            r"\\server\share\un.exe",
            "c:/demo/un.exe",
        ] {
            assert_eq!(
                program_location(Path::new(absolute)),
                ProgramLocation::Absolute
            );
        }
        for bare in ["winget", "msiexec.exe", "rundll32.exe"] {
            assert_eq!(program_location(Path::new(bare)), ProgramLocation::Bare);
        }
        for relative in [
            r"bin\uninstall.exe",
            r".\uninstall.exe",
            r"..\uninstall.exe",
            r"C:uninstall.exe",
            r"\uninstall.exe",
            r"\\server",
        ] {
            assert_eq!(
                program_location(Path::new(relative)),
                ProgramLocation::Relative,
                "{relative}"
            );
        }
        assert!(!is_plain_program_name(Path::new("winget.exe:hidden")));
        assert!(!is_plain_program_name(Path::new("winget.")));
        assert!(!is_plain_program_name(Path::new("..")));
        assert!(is_plain_program_name(Path::new("winget.exe")));
    }

    #[test]
    fn search_directory_key_accepts_only_plain_absolute_paths() {
        for plain in [
            r"C:\Windows\System32",
            r"c:\WINDOWS\system32\",
            r"\\srv\share\bin",
        ] {
            assert!(search_directory_key(Path::new(plain)).is_some(), "{plain}");
        }
        for tricky in [
            r"bin",
            r".\bin",
            r"C:bin",
            r"C:\Windows\..\Users\u",
            r"C:\Windows\.\System32",
            r"\\?\C:\Windows\System32",
            r"\\.\C:\Windows\System32",
            r"C:\Windows\System32:stream",
            r"\Windows",
            r"\\srv",
        ] {
            assert!(
                search_directory_key(Path::new(tricky)).is_none(),
                "{tricky}"
            );
        }
        assert_eq!(
            search_directory_key(Path::new(r"C:\WINDOWS\System32\")).unwrap(),
            search_directory_key(Path::new(r"c:\windows\system32")).unwrap()
        );
    }

    #[test]
    fn search_directories_start_with_system32_and_skip_unusable_path_entries() {
        let entries = [
            r"bin",
            r".\Tools",
            r"C:drive\relative",
            r"\\?\C:\Verbatim",
            r"C:\Windows\..\Users\demo",
            r"C:\Program Files\Choco\bin",
            r"C:\Tools\",
        ]
        .map(PathBuf::from);
        let spelled: Vec<String> = search_directories(Some(Path::new(r"C:\Windows")), entries)
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            spelled,
            [
                "C:\\Windows\\System32",
                "C:\\Program Files\\Choco\\bin",
                "C:\\Tools\\",
            ]
        );
    }

    #[test]
    fn an_untrusted_first_match_stops_the_search_instead_of_skipping_ahead() {
        let directories = [
            PathBuf::from(r"C:\Windows\System32"),
            PathBuf::from(r"C:\Users\demo\AppData\Local\Microsoft\WindowsApps"),
            PathBuf::from(r"C:\Users\demo\Downloads"),
            PathBuf::from(r"C:\ProgramData\chocolatey\bin"),
        ];
        let exists = existing(&[
            r"C:\Windows\System32\choco.exe",
            r"C:\Users\demo\Downloads\choco.exe",
            r"C:\ProgramData\chocolatey\bin\choco.exe",
        ]);
        let roots = [PathBuf::from(r"C:\ProgramData\chocolatey\bin")];
        // System32 wins first, as it always did.
        let windows = Path::new(r"C:\Windows");
        assert_eq!(
            resolve_bare_program(
                Path::new("choco"),
                &directories,
                &exts(),
                Some(&roots),
                Some(windows),
                &exists
            ),
            BareProgram::Trusted(PathBuf::from(r"C:\Windows\System32\choco.EXE"))
        );

        // Without the System32 copy, the planted copy is the first match. It is
        // reported, and the real one further down `PATH` is never reached.
        let without_system32 = &directories[1..];
        let planted = PathBuf::from(r"C:\Users\demo\Downloads\choco.EXE");
        assert_eq!(
            resolve_bare_program(
                Path::new("choco"),
                without_system32,
                &exts(),
                Some(&roots),
                Some(windows),
                &exists
            ),
            BareProgram::Untrusted(planted.clone())
        );
        // The same layout without an ownership policy runs the planted copy.
        assert_eq!(
            resolve_bare_program(
                Path::new("choco"),
                without_system32,
                &exts(),
                None,
                Some(windows),
                &exists
            ),
            BareProgram::Trusted(planted.clone())
        );
        // An empty policy is the strictest one: nothing outside Windows.
        assert_eq!(
            resolve_bare_program(
                Path::new("choco"),
                without_system32,
                &exts(),
                Some(&[]),
                Some(windows),
                &exists
            ),
            BareProgram::Untrusted(planted)
        );
    }

    #[test]
    fn a_bare_name_is_trusted_inside_the_windows_directory_or_an_owner_root() {
        let directories = [
            PathBuf::from(r"C:\Windows\System32"),
            PathBuf::from(r"C:\Users\demo\scoop\shims"),
        ];
        let roots = [PathBuf::from(r"C:\Users\demo\Scoop")];
        let exists = existing(&[
            r"C:\Windows\System32\msiexec.exe",
            r"C:\Users\demo\scoop\shims\scoop.cmd",
        ]);
        let windows = Path::new(r"C:\WINDOWS");
        assert_eq!(
            resolve_bare_program(
                Path::new("msiexec"),
                &directories,
                &exts(),
                Some(&roots),
                Some(windows),
                &exists
            ),
            BareProgram::Trusted(PathBuf::from(r"C:\Windows\System32\msiexec.EXE"))
        );
        assert_eq!(
            resolve_bare_program(
                Path::new("scoop"),
                &directories,
                &exts(),
                Some(&roots),
                Some(windows),
                &exists
            ),
            BareProgram::Trusted(PathBuf::from(r"C:\Users\demo\scoop\shims\scoop.CMD"))
        );
        // A spelling that only looks like the owner root is not inside it.
        let lookalike = [PathBuf::from(r"C:\Users\demo\Scoop Data")];
        assert_eq!(
            resolve_bare_program(
                Path::new("scoop"),
                &directories,
                &exts(),
                Some(&lookalike),
                Some(windows),
                &exists
            ),
            BareProgram::Untrusted(PathBuf::from(r"C:\Users\demo\scoop\shims\scoop.CMD"))
        );
        assert_eq!(
            resolve_bare_program(
                Path::new("missing"),
                &directories,
                &exts(),
                Some(&roots),
                Some(windows),
                &exists
            ),
            BareProgram::NotFound
        );
    }

    fn fs_with(paths: &[&str]) -> InMemoryFileSystem {
        let mut fs = InMemoryFileSystem::new();
        for path in paths {
            fs = fs.with_file(path, b"MZ");
        }
        fs
    }

    #[test]
    fn directory_named_like_an_executable_is_not_a_program() {
        let fs = InMemoryFileSystem::new().with_dir(r"C:\Program Files\Demo\setup.exe");
        let parsed = parse_command(r"C:\Program Files\Demo\setup.exe /S", &fs);
        assert!(
            !parsed.program_exists,
            "a directory must never be reported as a runnable program"
        );
    }

    #[test]
    fn parses_quoted_program() {
        let fs = fs_with(&[r"C:\Program Files\Demo\unins000.exe"]);
        let parsed = parse_command(r#""C:\Program Files\Demo\unins000.exe" /S"#, &fs);
        assert_eq!(
            parsed.program,
            PathBuf::from(r"C:\Program Files\Demo\unins000.exe")
        );
        assert_eq!(parsed.arguments, vec!["/S"]);
        assert!(parsed.program_exists);
    }

    #[test]
    fn env_expansion_introducing_leading_quote_uses_quoted_parsing() {
        let var = "RBU_TEST_L1_QUOTED_ENV_CMD";
        std::env::set_var(var, r#""C:\Program Files\Demo\unins000.exe" /S"#);
        let fs = fs_with(&[r"C:\Program Files\Demo\unins000.exe"]);
        let parsed = parse_command(&format!("%{var}%"), &fs);
        std::env::remove_var(var);
        assert_eq!(
            parsed.program,
            PathBuf::from(r"C:\Program Files\Demo\unins000.exe")
        );
        assert_eq!(parsed.arguments, vec!["/S"]);
        assert!(parsed.program_exists);
    }

    #[test]
    fn quoted_env_expansion_inside_quotes_uses_expanded_program() {
        let var = "RBU_TEST_L1_QUOTED_ENV_PATH";
        std::env::set_var(var, r"C:\Program Files\Demo\unins000.exe");
        let fs = fs_with(&[r"C:\Program Files\Demo\unins000.exe"]);
        let parsed = parse_command(&format!(r#""%{var}%" /S"#), &fs);
        std::env::remove_var(var);
        assert_eq!(
            parsed.program,
            PathBuf::from(r"C:\Program Files\Demo\unins000.exe")
        );
        assert_eq!(parsed.arguments, vec!["/S"]);
        assert!(parsed.program_exists);
    }

    #[test]
    fn resolves_unquoted_path_with_spaces_using_filesystem() {
        let fs = fs_with(&[r"C:\Program Files\Demo\uninstall.exe"]);
        let parsed = parse_command(r"C:\Program Files\Demo\uninstall.exe --flag value", &fs);
        assert_eq!(
            parsed.program,
            PathBuf::from(r"C:\Program Files\Demo\uninstall.exe")
        );
        assert_eq!(parsed.arguments, vec!["--flag", "value"]);
        assert!(parsed.program_exists);
    }

    #[test]
    fn falls_back_to_extension_boundary_without_filesystem() {
        let fs = InMemoryFileSystem::new();
        let parsed = parse_command(r"C:\Missing Folder\uninstall.exe /S", &fs);
        assert_eq!(
            parsed.program,
            PathBuf::from(r"C:\Missing Folder\uninstall.exe")
        );
        assert_eq!(parsed.arguments, vec!["/S"]);
        assert!(!parsed.program_exists);
    }

    #[test]
    fn tokenizes_escaped_quotes_and_dotted_arguments() {
        let arguments = tokenize_windows(r#"--flag "say \"hi\"" -Dfoo.bar=baz"#);
        assert_eq!(arguments, vec!["--flag", "say \"hi\"", "-Dfoo.bar=baz"]);
    }

    #[test]
    fn tokenizes_empty_quoted_argument() {
        assert_eq!(
            tokenize_windows(r#"app.exe "" --x"#),
            vec!["app.exe", "", "--x"]
        );
    }

    #[test]
    fn detects_unclosed_quotes_with_windows_escapes() {
        for invalid in [
            r#""foo"#,
            r#"'foo"#,
            r#"""#,
            r#"' "#,
            r#"C:\tools\hook.exe "arg"#,
        ] {
            assert!(has_unclosed_quote(invalid), "{invalid:?} is unclosed");
        }
        for valid in [
            r#""C:\Program Files\tool.exe" --flag"#,
            r#"app.exe "" --x"#,
            r#"--flag "say \"hi\"" -Dfoo.bar=baz"#,
            r#"C:\Users\O'Brien\tool.exe"#,
            r#"tool.exe -Command "Write-Host 'hi'""#,
        ] {
            assert!(!has_unclosed_quote(valid), "{valid:?} is balanced");
        }
    }

    #[test]
    fn parses_msiexec_guid_command() {
        let fs = InMemoryFileSystem::new();
        let parsed = parse_command(r"MsiExec.exe /X{11111111-2222-3333-4444-555555555555}", &fs);
        assert_eq!(parsed.program, PathBuf::from("MsiExec.exe"));
        assert_eq!(
            parsed.arguments,
            vec!["/X{11111111-2222-3333-4444-555555555555}"]
        );
    }

    #[test]
    fn keeps_whole_existing_unquoted_path() {
        let fs = fs_with(&[r"C:\Program Files\Demo\uninstall.exe"]);
        let parsed = parse_command(r"C:\Program Files\Demo\uninstall.exe", &fs);
        assert_eq!(
            parsed.program,
            PathBuf::from(r"C:\Program Files\Demo\uninstall.exe")
        );
        assert!(parsed.arguments.is_empty());
    }

    #[test]
    fn nsis_question_mark_argument_stays_raw_and_unquoted() {
        let fs = fs_with(&[r"C:\Program Files\Demo\uninstall.exe"]);
        let parsed = parse_command(
            r#""C:\Program Files\Demo\uninstall.exe" /S _?=C:\Program Files\Demo"#,
            &fs,
        );
        assert_eq!(
            parsed.arguments,
            vec!["/S".to_string(), r"_?=C:\Program Files\Demo".to_string()]
        );

        let spec = CommandSpec::from_parsed(&parsed);
        assert_eq!(
            spec.arguments[1],
            CommandArgument::Raw(r"_?=C:\Program Files\Demo".to_string())
        );
        assert!(spec
            .command_line()
            .ends_with(r"/S _?=C:\Program Files\Demo"));
    }

    #[test]
    fn quotes_only_when_needed() {
        assert_eq!(quote_argument("--flag"), "--flag");
        assert_eq!(quote_argument("two words"), "\"two words\"");
        assert_eq!(quote_argument("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(
            quote_argument("C:\\path with space\\"),
            "\"C:\\path with space\\\\\""
        );
    }

    #[test]
    fn empty_input_has_no_program() {
        let fs = InMemoryFileSystem::new();
        let parsed = parse_command("   ", &fs);
        assert!(parsed.program.as_os_str().is_empty());
        assert!(parsed.arguments.is_empty());
    }

    #[test]
    fn resolves_the_executable_behind_an_uninstall_command() {
        let fs = fs_with(&[r"C:\Program Files\Demo\unins000.exe"]);
        assert_eq!(
            resolve_executable(r#""C:\Program Files\Demo\unins000.exe" /S"#, &fs),
            Some(PathBuf::from(r"C:\Program Files\Demo\unins000.exe"))
        );
        // No quoting: the tokenizer still has to find the longest existing prefix.
        assert_eq!(
            resolve_executable(r"C:\Program Files\Demo\unins000.exe /SILENT", &fs),
            Some(PathBuf::from(r"C:\Program Files\Demo\unins000.exe"))
        );
    }

    #[test]
    fn resolve_executable_reports_a_missing_program() {
        let fs = InMemoryFileSystem::new();
        assert_eq!(
            resolve_executable(r#""C:\Gone\uninstall.exe" /S"#, &fs),
            None
        );
        assert_eq!(resolve_executable("", &fs), None);
    }

    #[test]
    fn resolve_executable_never_returns_a_directory() {
        let fs = InMemoryFileSystem::new()
            .with_file(r"C:\Demo\uninstall.exe", b"MZ")
            .with_dir(r"C:\Demo\uninstall.d");
        assert_eq!(
            resolve_executable(r#""C:\Demo\uninstall.exe""#, &fs),
            Some(PathBuf::from(r"C:\Demo\uninstall.exe"))
        );
        assert_eq!(
            resolve_executable(r#""C:\Demo\uninstall.d""#, &fs),
            None,
            "a directory is not an uninstaller"
        );
    }

    #[test]
    fn uninstaller_executable_prefers_the_quiet_command() {
        let fs = fs_with(&[r"C:\Demo\uninstall.exe", r"C:\Demo\quiet-uninstall.exe"]);
        let mut app = AppEntry::new("demo", "Demo", crate::AppSource::Registry);
        app.uninstall_string = Some(r#""C:\Demo\uninstall.exe""#.to_owned());
        assert_eq!(
            uninstaller_executable(&app, &fs),
            Some(PathBuf::from(r"C:\Demo\uninstall.exe"))
        );

        app.quiet_uninstall_string = Some(r#""C:\Demo\quiet-uninstall.exe" /S"#.to_owned());
        assert_eq!(
            uninstaller_executable(&app, &fs),
            Some(PathBuf::from(r"C:\Demo\quiet-uninstall.exe")),
            "the silent command is what RBU would run"
        );
    }

    #[test]
    fn uninstaller_executable_is_none_without_a_command() {
        let fs = InMemoryFileSystem::new();
        let app = AppEntry::new("demo", "Demo", crate::AppSource::Registry);
        assert_eq!(uninstaller_executable(&app, &fs), None);
    }

    #[test]
    fn quiet_override_tokens_follow_windows_quoting() {
        assert_eq!(
            quiet_override_tokens(r#"/VERYSILENT /DIR="C:\Program Files\Demo""#).unwrap(),
            vec![r"/VERYSILENT", r"/DIR=C:\Program Files\Demo"]
        );
        assert_eq!(quiet_override_tokens("   ").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn quiet_override_rejects_control_characters_and_runaway_input() {
        assert!(quiet_override_tokens("/S\r\ncalc").is_err());
        assert!(quiet_override_tokens(&"/S".repeat(MAX_QUIET_OVERRIDE_LEN)).is_err());
    }

    #[test]
    fn push_arguments_keeps_the_nsis_raw_suffix_unquoted() {
        let mut spec = CommandSpec {
            program: PathBuf::from(r"C:\Demo\unins000.exe"),
            arguments: Vec::new(),
            working_directory: None,
            env: BTreeMap::new(),
            owner_roots: None,
        };
        spec.push_arguments(vec!["/S".into(), "_?=C:\\Program Files\\Demo".into()]);
        assert_eq!(
            spec.command_line(),
            r#"C:\Demo\unins000.exe /S _?=C:\Program Files\Demo"#
        );
    }

    #[test]
    fn preview_appends_override_tokens_after_the_recorded_flags() {
        let program = Path::new(r"C:\Demo\unins000.exe");
        let preview = preview_with_override(
            program,
            Some(r#""C:\Demo\unins000.exe" /S"#),
            &["/SUPPRESSMSGBOXES".to_owned()],
        );
        assert_eq!(preview, r#"C:\Demo\unins000.exe /S /SUPPRESSMSGBOXES"#);
    }

    #[test]
    fn preview_recovers_flags_from_an_unquoted_raw_command() {
        let program = Path::new(r"C:\Program Files\Demo\unins000.exe");
        let preview = preview_with_override(
            program,
            Some(r"C:\Program Files\Demo\unins000.exe /S"),
            &["/NORESTART".to_owned()],
        );
        assert_eq!(
            preview,
            r#""C:\Program Files\Demo\unins000.exe" /S /NORESTART"#
        );
    }
}
