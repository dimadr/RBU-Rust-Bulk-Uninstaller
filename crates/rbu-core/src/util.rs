use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use time::{Date, Month};

/// Whether a command is a launcher protocol URI rather than an executable.
///
/// Steam, Epic, Origin/EA and Ubisoft register protocol handlers instead of a
/// per-game uninstaller. RBU renders these in the UI but cannot execute them
/// through its process launcher, so callers treat them as a fallback command.
pub fn is_launcher_protocol(command: &str) -> bool {
    let command = command.trim().to_ascii_lowercase();
    const PREFIXES: [&str; 6] = [
        "steam://",
        "com.epicgames.launcher://",
        "origin://",
        "uplay://",
        "ubisoftconnect://",
        "goggalaxy://",
    ];
    PREFIXES.iter().any(|prefix| command.starts_with(prefix))
}

/// Lowercase path used as a deduplication key.
/// Case- and separator-insensitive key for a Windows path.
///
/// The key is a *lexical* identity, so it must not be fooled by alternate
/// spellings of the same path: Win32 namespace prefixes (`\\?\`, `\\.\`,
/// `\\?\UNC\`), forward slashes, repeated separators, `.`/`..` segments, and
/// the trailing dots or spaces that Win32 strips from each component are all
/// normalized away without touching the filesystem.
pub fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let raw: Cow<'_, str> = if raw.contains('/') {
        Cow::Owned(raw.replace('/', "\\"))
    } else {
        raw
    };
    let mut key = resolve_key(&strip_win32_namespace_borrowed(&raw));
    while key.ends_with('\\') && key.len() > 3 {
        key.pop();
    }
    key
}

/// Remove a Win32 namespace prefix when it names the same file as a normal path.
///
/// `\\?\C:\x` and `\\.\C:\x` are both `C:\x`; `\\?\UNC\server\share` is
/// `\\server\share`. Device paths such as `\\?\Volume{...}` have no normal-path
/// equivalent and are left intact so callers can recognize and reject them.
pub(crate) fn strip_win32_namespace(path: &str) -> String {
    strip_win32_namespace_borrowed(path).into_owned()
}

/// Borrowing form of [`strip_win32_namespace`]: the common case allocates nothing.
fn strip_win32_namespace_borrowed(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        return Cow::Owned(format!(r"\\{rest}"));
    }
    for prefix in [r"\\?\", r"\\.\"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let bytes = rest.as_bytes();
            if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
                return Cow::Borrowed(rest);
            }
            return Cow::Borrowed(path);
        }
    }
    Cow::Borrowed(path)
}

/// Collapse `.`/`..` and redundant separators, keeping the root prefix intact.
///
/// The key is written straight into one buffer, so a call costs a single
/// allocation instead of a prefix copy, a component list, and a full-string
/// `to_lowercase` copy.
fn resolve_key(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let rest: &str = if let Some(after) = path.strip_prefix(r"\\") {
        let mut parts = after.splitn(3, '\\');
        let server = parts.next().unwrap_or_default();
        let share = parts.next().unwrap_or_default();
        out.push_str(r"\\");
        out.push_str(server);
        if !share.is_empty() {
            out.push('\\');
            out.push_str(share);
        }
        parts.next().unwrap_or_default()
    } else if path.len() >= 2
        && path.as_bytes()[1] == b':'
        && path.as_bytes()[0].is_ascii_alphabetic()
    {
        out.push_str(&path[..2]);
        out.push('\\');
        path[2..].trim_start_matches('\\')
    } else if let Some(after) = path.strip_prefix('\\') {
        out.push('\\');
        after
    } else {
        path
    };

    let base = out.len();
    for component in rest.split('\\') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            // Pop the trailing component, never the root prefix written above.
            let pop_to = out[base..].rfind('\\').map(|index| base + index);
            out.truncate(pop_to.unwrap_or(base));
            continue;
        }
        let component = component.trim_end_matches([' ', '.']);
        if component.is_empty() {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(component);
    }

    if out.is_ascii() {
        out.make_ascii_lowercase();
        out
    } else {
        out.to_lowercase()
    }
}

/// Case- and whitespace-insensitive name used for conservative matching.
pub fn normalize_name_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for word in name.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    if out.is_ascii() {
        out.make_ascii_lowercase();
        out
    } else {
        out.to_lowercase()
    }
}

/// Whether a whitespace token is a version/architecture suffix rather than a name.
fn is_version_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if token
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.')
    {
        return true;
    }
    matches!(
        token.to_ascii_lowercase().as_str(),
        "x64" | "x86" | "x86_64" | "amd64" | "arm64" | "win32" | "win64" | "32-bit" | "64-bit"
    )
}

/// Application-name variants that identify an app without naming its publisher.
///
/// Discovery and the safety engine share this list so a candidate discovery
/// proposes is never hard-blocked by the guard that vets it. Marketing
/// separators and trailing version tokens are stripped (`7-Zip 24.08 (x64)`
/// becomes `7-zip`) and word prefixes keep shortened registry keys matchable.
/// Bare publisher names are deliberately absent; callers that accept publisher
/// folders must add them explicitly.
pub fn app_name_variants(display_name: &str) -> Vec<String> {
    let mut variants = vec![normalize_name_key(display_name)];

    let mut base = display_name;
    for separator in [" - ", " (", " v"] {
        if let Some((head, _)) = base.split_once(separator) {
            base = head;
        }
    }

    let mut tokens: Vec<&str> = base.split_whitespace().collect();
    while tokens.len() > 1 && is_version_token(tokens[tokens.len() - 1]) {
        tokens.pop();
    }
    // The version-stripped name itself: "7-Zip 24.08 (x64)" becomes "7-zip".
    // The 4-character floor keeps abbreviations such as "VS 2022" out.
    let stripped = normalize_name_key(&tokens.join(" "));
    if stripped.len() >= 4 {
        variants.push(stripped);
    }

    let words: Vec<&str> = display_name.split_whitespace().collect();
    for count in 2..=3.min(words.len()) {
        let candidate = words[..count].join(" ");
        if candidate.len() >= 4
            && !candidate
                .chars()
                .all(|character| character.is_ascii_digit())
        {
            variants.push(normalize_name_key(&candidate));
        }
    }

    variants.retain(|variant| !variant.is_empty());
    variants.sort();
    variants.dedup();
    variants
}

/// Whether `name` is a publisher name or a leading part of one.
///
/// A registry key whose leaf is the publisher ("Acme Inc" or its leading
/// "Acme") is shared by every product from that vendor, so it is never enough
/// evidence that the key belongs to one removed application.
pub fn is_publisher_name(name: &str, publisher: &str) -> bool {
    let name = normalize_name_key(name);
    let publisher = normalize_name_key(publisher);
    !name.is_empty()
        && (publisher == name
            || publisher
                .strip_prefix(name.as_str())
                .is_some_and(|rest| rest.starts_with(' ')))
}

/// Decode task-XML bytes: UTF-16 LE/BE with a BOM, otherwise UTF-8 (no BOM or
/// with one). Task Scheduler writes UTF-16 LE, which is not valid UTF-8.
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16(rest, u16::from_le_bytes);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return decode_utf16(rest, u16::from_be_bytes);
    }
    let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(rest).into_owned()
}

fn decode_utf16(bytes: &[u8], decode: fn([u8; 2]) -> u16) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| decode(*chunk))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decode the XML entities Windows Task Scheduler writes into task XML.
pub fn decode_xml_entities(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        rest = &rest[index..];
        let Some(end) = rest.find(';') else {
            out.push_str(rest);
            return out;
        };
        let entity = &rest[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&entity[2..], 16) {
                    if let Some(character) = char::from_u32(code) {
                        out.push(character);
                    }
                }
            }
            _ if entity.starts_with('#') => {
                if let Ok(code) = entity[1..].parse::<u32>() {
                    if let Some(character) = char::from_u32(code) {
                        out.push(character);
                    }
                }
            }
            _ => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Whether two normalized paths are equal or one contains the other.
pub fn paths_overlap(left: &str, right: &str) -> bool {
    left == right || is_path_child(left, right) || is_path_child(right, left)
}

/// Whether a normalized path is equal to or below another normalized path.
pub fn path_is_within(path: &str, parent: &str) -> bool {
    path == parent || is_path_child(path, parent)
}

/// Whether `child` sits strictly below `parent` in the component tree.
///
/// Allocation-free replacement for `child.starts_with(&format!("{parent}\\"))`.
pub(crate) fn is_path_child(child: &str, parent: &str) -> bool {
    child.len() > parent.len()
        && child.as_bytes()[parent.len()] == b'\\'
        && child.as_bytes().starts_with(parent.as_bytes())
}

/// FNV-1a over length-delimited parts. Stable across runs and platforms.
pub fn stable_hash(parts: &[&str]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for part in parts {
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Provider-prefixed stable identifier, e.g. `reg:0123456789abcdef`.
pub fn stable_id(prefix: &str, parts: &[&str]) -> String {
    format!("{prefix}:{:016x}", stable_hash(parts))
}

/// Windows forbids these characters in a single file or directory name, and
/// treats control characters the same way.
fn is_illegal_segment_char(ch: char) -> bool {
    ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
}

/// [`stable_id`] formatted as one Windows-safe file or directory name.
///
/// The `prefix:hash` separator is illegal in a Windows path segment (it makes
/// `CreateDirectoryW`/`CreateFileW` fail with `os error 267`), so this sibling
/// uses `-` instead and replaces every character Windows rejects in a name.
/// The trailing hash keeps the segment clear of the trailing dot and space
/// rules. Identifiers that never reach disk must keep using [`stable_id`].
pub fn stable_path_id(prefix: &str, parts: &[&str]) -> String {
    let prefix: String = prefix
        .chars()
        .map(|ch| if is_illegal_segment_char(ch) { '-' } else { ch })
        .collect();
    format!("{prefix}-{:016x}", stable_hash(parts))
}

/// Expand `%VAR%` references, leaving unknown variables untouched.
pub fn expand_env_vars(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let variable = &after[..end];
                match std::env::var_os(variable) {
                    Some(value) => output.push_str(&value.to_string_lossy()),
                    None => {
                        output.push('%');
                        output.push_str(variable);
                        output.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                output.push('%');
                rest = after;
            }
        }
    }

    output.push_str(rest);
    output
}

/// Parse an install date in either `YYYYMMDD` or `YYYY-MM-DD` form.
pub fn parse_install_date(raw: &str) -> Option<Date> {
    let trimmed = raw.trim();
    let (year, month, day) = if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        (
            trimmed[0..4].parse::<i32>().ok()?,
            trimmed[4..6].parse::<u8>().ok()?,
            trimmed[6..8].parse::<u8>().ok()?,
        )
    } else {
        let mut parts = trimmed.split('-');
        (
            parts.next()?.parse::<i32>().ok()?,
            parts.next()?.parse::<u8>().ok()?,
            parts.next()?.parse::<u8>().ok()?,
        )
    };
    Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()
}

/// Best-effort extraction of an executable path from an uninstall command.
/// Quoted commands are respected; unquoted commands are cut at `.exe`.
pub fn exe_path_from_command(command: &str) -> Option<PathBuf> {
    let expanded = expand_env_vars(command.trim());
    if expanded.is_empty() {
        return None;
    }

    if let Some(rest) = expanded.strip_prefix('"') {
        let end = rest.find('"').unwrap_or(rest.len());
        let quoted = rest[..end].trim();
        return (!quoted.is_empty()).then(|| PathBuf::from(quoted));
    }

    let lower = expanded.to_ascii_lowercase();
    let end = lower.find(".exe")? + 4;
    let path = expanded[..end].trim();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// Directory names that sit above every program on the machine.
///
/// A vendor that reports one of these as its install location (a shared launcher
/// folder, an anti-cheat root) would otherwise claim every startup entry on the
/// drive, so those roots are dropped instead of matching broadly.
const GENERIC_ROOT_NAMES: [&str; 7] = [
    "program files",
    "program files (x86)",
    "programdata",
    "windows",
    "users",
    "appdata",
    "common files",
];

/// Whether a normalized install-location key is narrow enough to name one app.
///
/// A drive root (`c:\\`), a bare UNC share, and the well-known shared containers
/// above are rejected; anything narrower is kept, so `d:\\games` still owns the
/// games installed underneath it.
pub(crate) fn is_specific_install_root(key: &str) -> bool {
    let parts: Vec<&str> = key.split('\\').filter(|part| !part.is_empty()).collect();
    match parts.last() {
        Some(name) if parts.len() > 1 => !GENERIC_ROOT_NAMES.contains(name),
        _ => false,
    }
}

/// Maps an executable path back to the installed app whose directory contains it.
///
/// Ownership is longest-prefix over [`normalize_path_key`], so an app installed
/// inside another app's tree (a game under its launcher, an add-on under its
/// host) owns its own files. Lookup walks the executable's ancestors from the
/// full path upward, so the first match is the longest root; duplicate roots
/// keep the smallest app id, so a command always resolves to the same owner
/// between runs.
#[derive(Debug, Clone, Default)]
pub struct InstallOwnerIndex {
    roots: HashMap<String, (String, String)>,
}

impl InstallOwnerIndex {
    /// Builds the index from `(id, display name, install location)` triples.
    pub fn build<I>(apps: I) -> Self
    where
        I: IntoIterator<Item = (String, String, Option<PathBuf>)>,
    {
        let apps = apps.into_iter();
        let mut roots = HashMap::with_capacity(apps.size_hint().0);
        for (id, name, location) in apps {
            let Some(location) = location else {
                continue;
            };
            let key = normalize_path_key(&location);
            if !is_specific_install_root(&key) {
                continue;
            }
            match roots.entry(key) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert((id, name));
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    if id < entry.get().0 {
                        entry.insert((id, name));
                    }
                }
            }
        }
        Self { roots }
    }

    /// The app that owns `exe`, as `(id, display name)`.
    pub fn owner_of(&self, exe: &Path) -> Option<(&str, &str)> {
        self.owner_of_key(&normalize_path_key(exe))
    }

    /// The app that owns the executable a startup or uninstall command launches.
    pub fn owner_of_command(&self, command: &str) -> Option<(&str, &str)> {
        self.owner_of(&exe_path_from_command(command)?)
    }

    fn owner_of_key(&self, key: &str) -> Option<(&str, &str)> {
        let mut current = key;
        loop {
            if let Some((id, name)) = self.roots.get(current) {
                return Some((id.as_str(), name.as_str()));
            }
            let separator = current.rfind('\\')?;
            if separator == 0 {
                return None;
            }
            if separator == 2 && current.as_bytes().get(1) == Some(&b':') {
                current = &current[..3];
                return self
                    .roots
                    .get(current)
                    .map(|(id, name)| (id.as_str(), name.as_str()));
            }
            current = &current[..separator];
        }
    }
}

/// Case-insensitive string comparison without allocating in the common ASCII case.
pub fn cmp_ignore_case(left: &str, right: &str) -> std::cmp::Ordering {
    if left.is_ascii() && right.is_ascii() {
        for (a, b) in left.bytes().zip(right.bytes()) {
            let ord = a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase());
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        return left.len().cmp(&right.len());
    }
    left.to_lowercase().cmp(&right.to_lowercase())
}

/// Unicode simple case folding for case-insensitive search.
///
/// Unlike `to_lowercase`, folding maps both sides of every case pair to one
/// code point (`ΕΛΛΑΣ` and `ελλασ`, `ſ` and `s`, `ẞ` and `ß`), so a folded
/// needle is found in a folded haystack however either was typed. The length
/// never changes, which keeps substring matching exact. Multi-character full
/// foldings such as `ß` → `ss` are deliberately not applied.
pub fn fold_case(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_lowercase());
            continue;
        }
        let folded = crate::case_fold::fold_char(ch as u32);
        out.push(char::from_u32(folded).unwrap_or(ch));
    }
    out
}

/// Format a byte count Explorer-style, base 1024, capped at GB.
///
/// Labels stay `KB`/`MB`/`GB` (matching Windows Explorer and the historical
/// GUI) even though the divisor is 1024, so CLI and GUI agree on every size.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(
            normalize_path_key(Path::new(r"C:\Program Files\App\")),
            r"c:\program files\app"
        );
        assert_eq!(
            normalize_path_key(Path::new("D:/Games/App")),
            r"d:\games\app"
        );
    }

    #[test]
    fn normalizes_win32_namespace_and_traversal_forms() {
        // A verbatim prefix must not disguise a protected path.
        assert_eq!(
            normalize_path_key(Path::new(r"\\?\C:\Windows\System32")),
            r"c:\windows\system32"
        );
        assert_eq!(
            normalize_path_key(Path::new(r"\\?\UNC\server\share\folder")),
            r"\\server\share\folder"
        );
        // Dot segments resolve lexically, without touching the filesystem.
        assert_eq!(
            normalize_path_key(Path::new(r"C:\Windows\..\Users")),
            r"c:\users"
        );
        assert_eq!(
            normalize_path_key(Path::new(r"C:\Windows\.\System32\")),
            r"c:\windows\system32"
        );
        // Win32 strips trailing dots and spaces from each component.
        assert_eq!(
            normalize_path_key(Path::new(r"C:\Windows.\System32 ")),
            r"c:\windows\system32"
        );
        // Repeated separators collapse.
        assert_eq!(
            normalize_path_key(Path::new(r"C:\\Windows\\System32")),
            r"c:\windows\system32"
        );
        // Roots keep their shape.
        assert_eq!(normalize_path_key(Path::new(r"C:\")), r"c:\");
        assert_eq!(
            normalize_path_key(Path::new(r"\\server\share\")),
            r"\\server\share"
        );
        // A volume name has no normal-path equivalent; keep it visible.
        assert_eq!(
            normalize_path_key(Path::new(
                r"\\?\Volume{00000000-0000-0000-0000-000000000000}\"
            )),
            r"\\?\volume{00000000-0000-0000-0000-000000000000}"
        );
    }

    #[test]
    fn expands_known_and_unknown_variables() {
        std::env::set_var("RBU_TEST_ENV_VAR", "expanded");
        assert_eq!(expand_env_vars(r"%RBU_TEST_ENV_VAR%\bin"), r"expanded\bin");
        assert_eq!(expand_env_vars("%RBU_MISSING_VAR%"), "%RBU_MISSING_VAR%");
        assert_eq!(expand_env_vars("plain"), "plain");
    }

    #[test]
    fn parses_both_date_forms() {
        let compact = parse_install_date("20240315").unwrap();
        let dashed = parse_install_date("2024-03-15").unwrap();
        assert_eq!(compact, dashed);
        assert!(parse_install_date("not a date").is_none());
        assert!(parse_install_date("2024-13-01").is_none());
    }

    #[test]
    fn extracts_quoted_and_unquoted_exe_paths() {
        assert_eq!(
            exe_path_from_command(r#""C:\Program Files\App\uninstall.exe" /S"#),
            Some(PathBuf::from(r"C:\Program Files\App\uninstall.exe"))
        );
        assert_eq!(
            exe_path_from_command(r"C:\Program Files\App\unins000.exe /SILENT"),
            Some(PathBuf::from(r"C:\Program Files\App\unins000.exe"))
        );
        assert_eq!(
            exe_path_from_command(r"MsiExec.exe /X{00000000-0000-0000-0000-000000000000}"),
            Some(PathBuf::from("MsiExec.exe"))
        );
        assert_eq!(exe_path_from_command("no executable here"), None);
        // U+0130 lowercases to a longer UTF-8 sequence; the `.exe` offset must
        // stay in the original string's coordinate space (regression: panic).
        assert_eq!(
            exe_path_from_command("\u{0130}.exe /S"),
            Some(PathBuf::from("\u{0130}.exe"))
        );
    }

    #[test]
    fn stable_ids_are_deterministic_and_separated() {
        assert_eq!(stable_id("x", &["a", "b"]), stable_id("x", &["a", "b"]));
        assert_ne!(stable_id("x", &["a", "b"]), stable_id("x", &["ab"]));
    }

    #[test]
    fn stable_path_ids_never_carry_windows_illegal_characters() {
        // Windows rejects these in one path segment; a directory named after the
        // identifier would fail with os error 267.
        const ILLEGAL: [char; 9] = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

        let id = stable_path_id("dead", &["reg:test", "a/b\\c"]);
        assert!(!id.contains(':'), "{id}");
        assert!(id.starts_with("dead-"), "{id}");
        assert_eq!(id, stable_path_id("dead", &["reg:test", "a/b\\c"]));
        assert_ne!(id, stable_path_id("dead", &["reg:other", "a/b\\c"]));

        let hostile = stable_path_id("<a:b/\\\\c|d?*e", &["x"]);
        assert!(
            !hostile.chars().any(|ch| ILLEGAL.contains(&ch)),
            "{hostile}"
        );
        assert!(!hostile.contains(char::is_control));
        assert!(
            !hostile.ends_with('.') && !hostile.ends_with(' '),
            "{hostile}"
        );
    }

    #[test]
    fn formats_bytes_base_1024() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GB");
        assert_eq!(format_bytes(13_500_000), "12.9 MB");
        assert_eq!(format_bytes(1_500_000_000), "1.4 GB");
    }

    #[test]
    fn cmp_ignore_case_matches_lowercase_order() {
        use std::cmp::Ordering;
        assert_eq!(cmp_ignore_case("Alpha", "alpha"), Ordering::Equal);
        assert_eq!(cmp_ignore_case("app", "AppB"), Ordering::Less);
        assert_eq!(cmp_ignore_case("Zebra", "apple"), Ordering::Greater);
        assert_eq!(cmp_ignore_case("Über", "über"), Ordering::Equal);
    }

    #[test]
    fn fold_case_applies_unicode_simple_folding() {
        // Every pair shares a case-folded form; `to_lowercase` fails each of
        // them in one direction or another.
        for (left, right) in [
            ("ΟΔΟΣ", "οδος"),
            ("ΟΔΟΣ", "οδοσ"),
            ("ελλας", "ελλασ"),
            ("ſ", "S"),
            ("ẞ", "ß"),
            ("µ", "Μ"),
            ("ꭰ", "Ꭰ"),
            ("K", "k"),
            ("Ω", "Ω"),
            ("Пример", "ПРИМЕР"),
            ("Éditeur", "éditeur"),
            ("Example", "eXaMpLe"),
        ] {
            assert_eq!(fold_case(left), fold_case(right), "{left} ~ {right}");
        }
    }

    #[test]
    fn fold_case_never_applies_full_or_locale_foldings() {
        for (left, right) in [("ß", "ss"), ("İ", "i"), ("ı", "I"), ("ﬁ", "fi")] {
            assert_ne!(fold_case(left), fold_case(right), "{left} !~ {right}");
        }
    }

    #[test]
    fn fold_case_is_idempotent_and_length_preserving() {
        for text in [
            "ΕΛΛΑΣ ελλασ ſ ẞ µ ꭰ Пример",
            "",
            "plain ASCII",
            "😀 İstanbul",
        ] {
            let once = fold_case(text);
            assert_eq!(fold_case(&once), once, "{text}");
            assert_eq!(once.chars().count(), text.chars().count(), "{text}");
        }
    }

    #[test]
    fn every_folding_target_is_already_folded() {
        for (from, to) in crate::case_fold::SIMPLE_FOLD {
            assert_eq!(crate::case_fold::fold_char(to), to, "{from:#X} -> {to:#X}");
            assert_ne!(from, to);
        }
    }

    fn owner_index(apps: &[(&str, &str, &str)]) -> InstallOwnerIndex {
        InstallOwnerIndex::build(apps.iter().map(|(id, name, location)| {
            (
                (*id).to_owned(),
                (*name).to_owned(),
                Some(PathBuf::from(location)),
            )
        }))
    }

    #[test]
    fn install_owner_picks_the_longest_matching_location() {
        let index = owner_index(&[
            ("steam:1", "Steam", r"C:\Games"),
            ("game:1", "Cyberpunk 2077", r"C:\Games\Cyberpunk 2077"),
        ]);
        // The nested install root wins over the launcher that contains it.
        assert_eq!(
            index.owner_of(Path::new(
                r"C:\Games\Cyberpunk 2077\bin\x64\Cyberpunk2077.exe"
            )),
            Some(("game:1", "Cyberpunk 2077"))
        );
        // A sibling under the parent still belongs to the parent alone.
        assert_eq!(
            index.owner_of(Path::new(r"C:\Games\Other\other.exe")),
            Some(("steam:1", "Steam"))
        );
    }

    #[test]
    fn install_owner_rejects_generic_roots() {
        let index = owner_index(&[
            ("a", "Program Files Thing", r"C:\Program Files"),
            ("b", "Drive Root", r"C:\"),
            ("c", "Acme", r"C:\Program Files\Acme"),
        ]);
        // Only the specific root claims the executable...
        assert_eq!(
            index.owner_of(Path::new(r"C:\Program Files\Acme\acme.exe")),
            Some(("c", "Acme"))
        );
        // ...and a program outside every specific root stays unowned instead of
        // being attributed to the drive or the shared Program Files folder.
        assert_eq!(
            index.owner_of(Path::new(r"C:\Program Files\Other\other.exe")),
            None
        );
        assert_eq!(
            index.owner_of(Path::new(r"C:\Windows\system32\x.exe")),
            None
        );
    }

    #[test]
    fn install_owner_reads_the_command_line() {
        let index = owner_index(&[("c", "Acme", r"C:\Program Files\Acme")]);
        // Quoted, unquoted, forward-slash and case-varied spellings all resolve.
        assert_eq!(
            index.owner_of_command(r#""C:\Program Files\Acme\acme.exe" /background"#),
            Some(("c", "Acme"))
        );
        assert_eq!(
            index.owner_of_command(r"C:\Program Files\Acme\acme.exe --tray"),
            Some(("c", "Acme"))
        );
        assert_eq!(
            index.owner_of_command("c:/program files/acme/ACME.EXE"),
            Some(("c", "Acme"))
        );
        // A bare system launcher and a missing location never match.
        assert_eq!(
            index.owner_of_command(r"C:\Windows\system32\rundll32.exe beta.dll,Run"),
            None
        );
        assert_eq!(
            index.owner_of_command("com.epicgames.launcher://apps/x"),
            None
        );
    }

    #[test]
    fn install_owner_ties_break_on_the_app_id() {
        // Two providers can report the same folder; the lowest id wins so the
        // linked app never flickers between scans.
        let index = owner_index(&[
            ("z", "Zed", r"C:\Program Files\Shared"),
            ("a", "Ay", r"c:\program files\shared\"),
        ]);
        assert_eq!(
            index
                .owner_of(Path::new(r"C:\Program Files\Shared\x.exe"))
                .map(|(id, _)| id),
            Some("a")
        );
    }
}
