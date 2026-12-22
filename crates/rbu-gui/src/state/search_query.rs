//! Advanced application search query parsing and matching.
//!
//! Owned by SA-3C. The query is compiled once by [`SearchQuery::parse`] and then
//! evaluated per row by [`SearchQuery::matches`] without per-call recompilation.

use std::borrow::Cow;

use rbu_core::{AppEntry, AppSource};
use regex::RegexBuilder;

use crate::state::sort::source_label;

/// Which application field a query targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SearchField {
    /// Match against all searchable fields.
    #[default]
    Any,
    /// Match the display name only.
    Name,
    /// Match the publisher only.
    Publisher,
    /// Match the install location/path only.
    Path,
    /// Match the registry key/path string only.
    Registry,
}

impl SearchField {
    pub const ALL: [(Self, &'static str); 5] = [
        (Self::Any, "Any field"),
        (Self::Name, "Name"),
        (Self::Publisher, "Publisher"),
        (Self::Path, "Path"),
        (Self::Registry, "Registry"),
    ];

    pub fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find_map(|(field, label)| (*field == self).then_some(*label))
            .unwrap_or("Any field")
    }
}

/// How a query is interpreted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SearchMode {
    /// Case-insensitive substring match.
    #[default]
    Contains,
    /// Case-insensitive whole-field equality.
    Exact,
    /// Case-insensitive regular expression.
    Regex,
}

impl SearchMode {
    pub const ALL: [(Self, &'static str); 3] = [
        (Self::Contains, "Contains"),
        (Self::Exact, "Exact"),
        (Self::Regex, "Regex"),
    ];

    pub fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find_map(|(mode, label)| (*mode == self).then_some(*label))
            .unwrap_or("Contains")
    }
}

/// Options that control query parsing and matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchOptions {
    pub field: SearchField,
    pub mode: SearchMode,
    pub invert: bool,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            field: SearchField::Any,
            mode: SearchMode::Contains,
            invert: false,
        }
    }
}

/// A human-readable search parse/compile error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchError(pub String);

impl std::fmt::Display for SearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SearchError {}

/// Case-folded searchable fields for one app, rebuilt only when its catalog
/// entry or note changes. Matching a query against these fields does not
/// allocate, while the original values stay in `AppEntry` for regex matching.
pub(crate) struct PreparedSearchFields {
    name_lower: String,
    publisher_lower: Option<String>,
    path_lower: Option<String>,
    registry_text: Option<String>,
    registry_lower: Option<String>,
    id_lower: String,
    notes_text: Option<String>,
    notes_lower: Option<String>,
}

impl PreparedSearchFields {
    pub(crate) fn new(app: &AppEntry, registry_text: Option<String>, notes: Option<&str>) -> Self {
        let path_lower = app.install_location.as_deref().map(|path| {
            let path = path.to_string_lossy();
            lowercase_text(&path)
        });
        Self {
            name_lower: lowercase_text(&app.display_name),
            publisher_lower: app.publisher.as_deref().map(lowercase_text),
            path_lower,
            registry_lower: registry_text.as_deref().map(lowercase_text),
            registry_text,
            id_lower: lowercase_text(&app.id),
            notes_text: notes.map(str::to_owned),
            notes_lower: notes.map(lowercase_text),
        }
    }

    pub(crate) fn name_lower(&self) -> &str {
        &self.name_lower
    }
}

fn lowercase_text(text: &str) -> String {
    rbu_core::util::fold_case(text)
}

fn source_label_lower(source: AppSource) -> &'static str {
    match source {
        AppSource::Registry => "registry",
        AppSource::Msi => "msi",
        AppSource::AppX => "store",
        AppSource::Winget => "winget",
        AppSource::Scoop => "scoop",
        AppSource::Chocolatey => "chocolatey",
        AppSource::Steam => "steam",
        AppSource::Epic => "epic",
        AppSource::Gog => "gog",
        AppSource::Ea => "ea",
        AppSource::Ubisoft => "ubisoft",
        AppSource::Orphaned => "orphaned",
    }
}

fn prepared_field_lower(fields: &PreparedSearchFields, field: SearchField) -> Option<&str> {
    match field {
        SearchField::Any => None,
        SearchField::Name => Some(fields.name_lower.as_str()),
        SearchField::Publisher => fields.publisher_lower.as_deref(),
        SearchField::Path => fields.path_lower.as_deref(),
        SearchField::Registry => fields.registry_lower.as_deref(),
    }
}

#[derive(Debug, Clone)]
enum Matcher {
    /// Empty/whitespace query: matches everything (invert is ignored by caller).
    All,
    ContainsAny {
        terms: Vec<String>,
    },
    ContainsField {
        needle: String,
    },
    ExactAny {
        needle: String,
    },
    ExactField {
        needle: String,
    },
    RegexAny {
        regex: regex::Regex,
    },
    RegexField {
        regex: regex::Regex,
    },
}

/// A compiled search query.
///
/// Compilation happens once in [`parse`](Self::parse); [`matches`](Self::matches)
/// reuses the compiled matcher and performs no regex recompilation.
#[derive(Debug, Clone)]
pub struct SearchQuery {
    options: SearchOptions,
    matcher: Matcher,
}

impl SearchQuery {
    /// Parse and compile a search query.
    pub fn parse(input: &str, options: SearchOptions) -> Result<Self, SearchError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Ok(Self {
                options,
                matcher: Matcher::All,
            });
        }

        let matcher = match options.mode {
            SearchMode::Contains => compile_contains(trimmed, options.field),
            SearchMode::Exact => compile_exact(trimmed, options.field),
            SearchMode::Regex => compile_regex(trimmed, options.field)?,
        };

        Ok(Self { options, matcher })
    }

    /// Returns whether `app` matches this query.
    ///
    /// `registry_key` is the registry path string shown to the user; it is the
    /// field used for [`SearchField::Registry`] and is also included in
    /// [`SearchField::Any`]. `notes` and `source_label` participate in Any-mode
    /// matching, mirroring the existing app-list haystack.
    pub fn matches(
        &self,
        app: &AppEntry,
        registry_key: Option<&str>,
        notes: Option<&str>,
        source_label: &str,
    ) -> bool {
        let matched = match &self.matcher {
            Matcher::All => return true,
            Matcher::ContainsAny { terms } => {
                contains_any(terms, app, registry_key, notes, source_label)
            }
            Matcher::ContainsField { needle } => field_text(app, registry_key, self.options.field)
                .is_some_and(|value| contains_ci(&value, needle)),
            Matcher::ExactAny { needle } => {
                exact_any(needle, app, registry_key, notes, source_label)
            }
            Matcher::ExactField { needle } => field_text(app, registry_key, self.options.field)
                .is_some_and(|value| eq_ci(&value, needle)),
            Matcher::RegexAny { regex } => regex_any(regex, app, registry_key, notes, source_label),
            Matcher::RegexField { regex } => field_text(app, registry_key, self.options.field)
                .is_some_and(|value| regex.is_match(&value)),
        };

        if self.options.invert {
            !matched
        } else {
            matched
        }
    }

    pub(crate) fn matches_prepared(&self, app: &AppEntry, fields: &PreparedSearchFields) -> bool {
        let matched = match &self.matcher {
            Matcher::All => return true,
            Matcher::ContainsAny { terms } => terms.iter().all(|term| {
                fields.name_lower.contains(term)
                    || fields
                        .publisher_lower
                        .as_deref()
                        .is_some_and(|value| value.contains(term))
                    || fields
                        .path_lower
                        .as_deref()
                        .is_some_and(|value| value.contains(term))
                    || fields
                        .registry_lower
                        .as_deref()
                        .is_some_and(|value| value.contains(term))
                    || fields.id_lower.contains(term)
                    || source_label_lower(app.source).contains(term)
                    || fields
                        .notes_lower
                        .as_deref()
                        .is_some_and(|value| value.contains(term))
            }),
            Matcher::ContainsField { needle } => prepared_field_lower(fields, self.options.field)
                .is_some_and(|value| value.contains(needle)),
            Matcher::ExactAny { needle } => {
                fields.name_lower == *needle
                    || fields.publisher_lower.as_deref() == Some(needle.as_str())
                    || fields.path_lower.as_deref() == Some(needle.as_str())
                    || fields.registry_lower.as_deref() == Some(needle.as_str())
                    || fields.id_lower == *needle
                    || source_label_lower(app.source) == needle.as_str()
                    || fields.notes_lower.as_deref() == Some(needle.as_str())
            }
            Matcher::ExactField { needle } => prepared_field_lower(fields, self.options.field)
                .is_some_and(|value| value == needle.as_str()),
            Matcher::RegexAny { regex } => regex_any(
                regex,
                app,
                fields.registry_text.as_deref(),
                fields.notes_text.as_deref(),
                source_label(app.source),
            ),
            Matcher::RegexField { regex } => {
                field_text(app, fields.registry_text.as_deref(), self.options.field)
                    .is_some_and(|value| regex.is_match(value.as_ref()))
            }
        };

        if self.options.invert {
            !matched
        } else {
            matched
        }
    }
}

fn compile_contains(trimmed: &str, field: SearchField) -> Matcher {
    match field {
        SearchField::Any => {
            let terms = trimmed
                .split_whitespace()
                .map(rbu_core::util::fold_case)
                .collect();
            Matcher::ContainsAny { terms }
        }
        _ => Matcher::ContainsField {
            needle: rbu_core::util::fold_case(trimmed),
        },
    }
}

fn compile_exact(trimmed: &str, field: SearchField) -> Matcher {
    let needle = rbu_core::util::fold_case(trimmed);
    match field {
        SearchField::Any => Matcher::ExactAny { needle },
        _ => Matcher::ExactField { needle },
    }
}

fn compile_regex(trimmed: &str, field: SearchField) -> Result<Matcher, SearchError> {
    let char_count = trimmed.chars().count();
    if char_count > 512 {
        return Err(SearchError(format!(
            "regex pattern is too long ({char_count} characters; maximum is 512)"
        )));
    }

    let regex = RegexBuilder::new(trimmed)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .build()
        .map_err(|err| SearchError(err.to_string()))?;

    Ok(match field {
        SearchField::Any => Matcher::RegexAny { regex },
        _ => Matcher::RegexField { regex },
    })
}

fn field_text<'a>(
    app: &'a AppEntry,
    registry_key: Option<&'a str>,
    field: SearchField,
) -> Option<Cow<'a, str>> {
    match field {
        SearchField::Any => None,
        SearchField::Name => Some(Cow::Borrowed(app.display_name.as_str())),
        SearchField::Publisher => app.publisher.as_deref().map(Cow::Borrowed),
        SearchField::Path => path_text(app),
        SearchField::Registry => registry_key.map(Cow::Borrowed),
    }
}

/// Borrows valid UTF-8 paths and allocates only for lossy conversions.
fn path_text(app: &AppEntry) -> Option<Cow<'_, str>> {
    app.install_location
        .as_deref()
        .map(|path| match path.to_str() {
            Some(text) => Cow::Borrowed(text),
            None => Cow::Owned(path.to_string_lossy().into_owned()),
        })
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() {
        if !needle_lower.is_ascii() {
            return false;
        }
        return haystack
            .as_bytes()
            .windows(needle_lower.len())
            .any(|window| window.eq_ignore_ascii_case(needle_lower.as_bytes()));
    }
    rbu_core::util::fold_case(haystack).contains(needle_lower)
}

fn eq_ci(value: &str, needle_lower: &str) -> bool {
    if value.is_ascii() {
        return value.eq_ignore_ascii_case(needle_lower);
    }
    rbu_core::util::fold_case(value) == needle_lower
}

fn contains_any(
    terms: &[String],
    app: &AppEntry,
    registry_key: Option<&str>,
    notes: Option<&str>,
    source_label: &str,
) -> bool {
    let path = path_text(app);
    terms.iter().all(|term| {
        contains_ci(&app.display_name, term)
            || app
                .publisher
                .as_deref()
                .is_some_and(|v| contains_ci(v, term))
            || path.as_deref().is_some_and(|v| contains_ci(v, term))
            || registry_key.is_some_and(|v| contains_ci(v, term))
            || contains_ci(&app.id, term)
            || contains_ci(source_label, term)
            || notes.is_some_and(|v| contains_ci(v, term))
    })
}

fn exact_any(
    needle_lower: &str,
    app: &AppEntry,
    registry_key: Option<&str>,
    notes: Option<&str>,
    source_label: &str,
) -> bool {
    let path = path_text(app);
    eq_ci(&app.display_name, needle_lower)
        || app
            .publisher
            .as_deref()
            .is_some_and(|v| eq_ci(v, needle_lower))
        || path.as_deref().is_some_and(|v| eq_ci(v, needle_lower))
        || registry_key.is_some_and(|v| eq_ci(v, needle_lower))
        || eq_ci(&app.id, needle_lower)
        || eq_ci(source_label, needle_lower)
        || notes.is_some_and(|v| eq_ci(v, needle_lower))
}

fn regex_any(
    regex: &regex::Regex,
    app: &AppEntry,
    registry_key: Option<&str>,
    notes: Option<&str>,
    source_label: &str,
) -> bool {
    let path = path_text(app);
    regex.is_match(&app.display_name)
        || app.publisher.as_deref().is_some_and(|v| regex.is_match(v))
        || path.as_deref().is_some_and(|v| regex.is_match(v))
        || registry_key.is_some_and(|v| regex.is_match(v))
        || regex.is_match(&app.id)
        || regex.is_match(source_label)
        || notes.is_some_and(|v| regex.is_match(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::AppSource;
    use std::path::PathBuf;
    use std::time::Instant;

    fn app(name: &str, publisher: Option<&str>, path: Option<&str>) -> AppEntry {
        let mut entry = AppEntry::new(format!("id-{name}"), name.to_owned(), AppSource::Registry);
        entry.publisher = publisher.map(str::to_owned);
        entry.install_location = path.map(PathBuf::from);
        entry
    }

    fn parse(input: &str, field: SearchField, mode: SearchMode, invert: bool) -> SearchQuery {
        SearchQuery::parse(
            input,
            SearchOptions {
                field,
                mode,
                invert,
            },
        )
        .expect("query should parse")
    }

    #[test]
    fn contains_any_multi_term_and_case_insensitive_across_fields() {
        let mut entry = app("Alpha App", Some("Acme Corp"), Some(r"C:\Tools\Alpha"));
        entry.id = "pkg.alpha".into();
        let q = parse("ALPHA acme", SearchField::Any, SearchMode::Contains, false);
        assert!(q.matches(&entry, None, None, "Registry"));

        // term split across different searchable fields (name + source + note)
        let q2 = parse(
            "alpha registry marker",
            SearchField::Any,
            SearchMode::Contains,
            false,
        );
        assert!(q2.matches(&entry, None, Some("MARKER note"), "Registry"));

        // registry key participates in Any contains
        let q3 = parse("uninstall", SearchField::Any, SearchMode::Contains, false);
        assert!(q3.matches(
            &entry,
            Some(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Alpha"),
            None,
            "Registry"
        ));

        // id participates
        let q4 = parse("pkg.alpha", SearchField::Any, SearchMode::Contains, false);
        assert!(q4.matches(&entry, None, None, "Registry"));

        // missing term fails AND
        let q5 = parse(
            "alpha missing",
            SearchField::Any,
            SearchMode::Contains,
            false,
        );
        assert!(!q5.matches(&entry, None, None, "Registry"));
    }

    #[test]
    fn contains_field_specific_targets_only_that_field() {
        let entry = app("Alpha", Some("Bravo Publisher"), Some(r"C:\Gamma\Path"));

        assert!(parse("alp", SearchField::Name, SearchMode::Contains, false)
            .matches(&entry, None, None, "Registry"));
        assert!(
            !parse("bravo", SearchField::Name, SearchMode::Contains, false)
                .matches(&entry, None, None, "Registry")
        );

        assert!(
            parse("BRAVO", SearchField::Publisher, SearchMode::Contains, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            !parse("alpha", SearchField::Publisher, SearchMode::Contains, false)
                .matches(&entry, None, None, "Registry")
        );

        assert!(
            parse("gamma", SearchField::Path, SearchMode::Contains, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            !parse("bravo", SearchField::Path, SearchMode::Contains, false)
                .matches(&entry, None, None, "Registry")
        );

        let reg = r"HKCU\Software\Vendor\App";
        assert!(
            parse("vendor", SearchField::Registry, SearchMode::Contains, false).matches(
                &entry,
                Some(reg),
                None,
                "Registry"
            )
        );
        assert!(
            !parse("alpha", SearchField::Registry, SearchMode::Contains, false).matches(
                &entry,
                Some(reg),
                None,
                "Registry"
            )
        );
        assert!(
            !parse("vendor", SearchField::Registry, SearchMode::Contains, false)
                .matches(&entry, None, None, "Registry")
        );
    }

    #[test]
    fn exact_any_and_fields_case_insensitive_whole_value() {
        let entry = app("Alpha App", Some("Acme Corp"), Some(r"C:\Tools\Alpha"));
        assert!(
            parse("alpha app", SearchField::Any, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            parse("ACME CORP", SearchField::Any, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(parse(
            r"c:\tools\alpha",
            SearchField::Any,
            SearchMode::Exact,
            false
        )
        .matches(&entry, None, None, "Registry"));
        assert!(
            parse("id-alpha app", SearchField::Any, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            parse("registry", SearchField::Any, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            parse("my note", SearchField::Any, SearchMode::Exact, false).matches(
                &entry,
                None,
                Some("My Note"),
                "Registry"
            )
        );
        // partial does not match
        assert!(!parse("alpha", SearchField::Any, SearchMode::Exact, false)
            .matches(&entry, None, None, "Registry"));

        assert!(
            parse("alpha app", SearchField::Name, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(!parse("alpha", SearchField::Name, SearchMode::Exact, false)
            .matches(&entry, None, None, "Registry"));

        assert!(parse(
            "acme corp",
            SearchField::Publisher,
            SearchMode::Exact,
            false
        )
        .matches(&entry, None, None, "Registry"));
        assert!(
            !parse("acme", SearchField::Publisher, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );

        assert!(parse(
            r"C:\TOOLS\ALPHA",
            SearchField::Path,
            SearchMode::Exact,
            false
        )
        .matches(&entry, None, None, "Registry"));
        assert!(
            !parse(r"C:\Tools", SearchField::Path, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );

        let reg = r"HKLM\Software\App";
        assert!(parse(
            r"hklm\software\app",
            SearchField::Registry,
            SearchMode::Exact,
            false
        )
        .matches(&entry, Some(reg), None, "Registry"));
        assert!(!parse(
            r"hklm\software",
            SearchField::Registry,
            SearchMode::Exact,
            false
        )
        .matches(&entry, Some(reg), None, "Registry"));
    }

    #[test]
    fn exact_missing_optional_fields_do_not_match() {
        let entry = app("Alpha", None, None);
        assert!(
            !parse("anything", SearchField::Publisher, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            !parse("anything", SearchField::Path, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            !parse("anything", SearchField::Registry, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
        // Any exact must not match because optional is missing
        assert!(
            !parse("missing", SearchField::Any, SearchMode::Exact, false)
                .matches(&entry, None, None, "Registry")
        );
    }

    #[test]
    fn regex_case_insensitive_field_specific_and_escaping() {
        let entry = app("Foo.Bar", Some("Acme+Inc"), Some(r"C:\Temp\foo.bar"));
        assert!(
            parse(r"foo\.bar", SearchField::Name, SearchMode::Regex, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(!parse(
            r"foo\.bar",
            SearchField::Publisher,
            SearchMode::Regex,
            false
        )
        .matches(&entry, None, None, "Registry"));
        assert!(parse(
            r"acme\+inc",
            SearchField::Publisher,
            SearchMode::Regex,
            false
        )
        .matches(&entry, None, None, "Registry"));
        // case-insensitive by default
        assert!(
            parse(r"FOO\.BAR", SearchField::Name, SearchMode::Regex, false)
                .matches(&entry, None, None, "Registry")
        );
        // Any matches when any field matches
        assert!(
            parse(r"temp\\foo", SearchField::Any, SearchMode::Regex, false)
                .matches(&entry, None, None, "Registry")
        );
        assert!(
            parse(r"acme\+inc", SearchField::Any, SearchMode::Regex, false)
                .matches(&entry, None, None, "Registry")
        );
        // no match
        assert!(!parse(r"^zzz$", SearchField::Any, SearchMode::Regex, false)
            .matches(&entry, None, None, "Registry"));
    }

    #[test]
    fn regex_invalid_and_unsupported_lookaround_return_error() {
        let err = SearchQuery::parse(
            "(",
            SearchOptions {
                field: SearchField::Any,
                mode: SearchMode::Regex,
                invert: false,
            },
        )
        .expect_err("invalid regex must error");
        assert!(!err.0.is_empty(), "error message should be human-readable");
        assert!(
            err.to_string().contains("regex")
                || err.to_string().to_lowercase().contains("unclosed")
                || err.to_string().to_lowercase().contains("error")
        );

        // lookaround is not supported by regex crate
        let lookahead = SearchQuery::parse(
            r"foo(?=bar)",
            SearchOptions {
                field: SearchField::Any,
                mode: SearchMode::Regex,
                invert: false,
            },
        );
        assert!(lookahead.is_err(), "lookahead should be rejected");

        let lookbehind = SearchQuery::parse(
            r"(?<=foo)bar",
            SearchOptions {
                field: SearchField::Name,
                mode: SearchMode::Regex,
                invert: false,
            },
        );
        assert!(lookbehind.is_err(), "lookbehind should be rejected");
    }

    #[test]
    fn regex_length_cap_512_accepted_513_rejected() {
        let ok = "a".repeat(512);
        let parsed = SearchQuery::parse(
            &ok,
            SearchOptions {
                field: SearchField::Any,
                mode: SearchMode::Regex,
                invert: false,
            },
        );
        assert!(parsed.is_ok(), "512 chars should be accepted");

        let too_long = "a".repeat(513);
        let err = SearchQuery::parse(
            &too_long,
            SearchOptions {
                field: SearchField::Any,
                mode: SearchMode::Regex,
                invert: false,
            },
        )
        .expect_err("513 chars should be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("513"),
            "message should mention actual length: {msg}"
        );
        assert!(msg.contains("512"), "message should mention limit: {msg}");
    }

    #[test]
    fn invert_negates_non_empty_and_empty_stays_match_all() {
        let entry = app("Alpha", Some("Acme"), None);
        let q = parse("alpha", SearchField::Name, SearchMode::Contains, true);
        assert!(!q.matches(&entry, None, None, "Registry"));
        let q2 = parse("zzz", SearchField::Name, SearchMode::Contains, true);
        assert!(q2.matches(&entry, None, None, "Registry"));

        // empty/whitespace query matches all even when invert is true
        for mode in [SearchMode::Contains, SearchMode::Exact, SearchMode::Regex] {
            for field in [
                SearchField::Any,
                SearchField::Name,
                SearchField::Publisher,
                SearchField::Path,
                SearchField::Registry,
            ] {
                let q = SearchQuery::parse(
                    "   ",
                    SearchOptions {
                        field,
                        mode,
                        invert: true,
                    },
                )
                .unwrap();
                assert!(
                    q.matches(&entry, None, None, "Registry"),
                    "empty query must match all for {field:?}/{mode:?}"
                );
            }
        }
    }

    #[test]
    fn empty_query_matches_all_fields_and_modes() {
        let entry = app("Alpha", Some("Acme"), Some(r"C:\Alpha"));
        for mode in [SearchMode::Contains, SearchMode::Exact, SearchMode::Regex] {
            for field in [
                SearchField::Any,
                SearchField::Name,
                SearchField::Publisher,
                SearchField::Path,
                SearchField::Registry,
            ] {
                let q = SearchQuery::parse(
                    "",
                    SearchOptions {
                        field,
                        mode,
                        invert: false,
                    },
                )
                .unwrap();
                assert!(q.matches(&entry, Some(r"HKLM\X"), Some("note"), "Registry"));
            }
        }
    }

    #[test]
    fn performance_sanity_500_items() {
        let mut apps: Vec<AppEntry> = (0..500)
            .map(|i| {
                let mut e =
                    AppEntry::new(format!("id-{i}"), format!("App {i}"), AppSource::Registry);
                e.publisher = Some(format!("Publisher {}", i % 20));
                e.install_location = Some(PathBuf::from(format!(r"C:\Program Files\App{i}")));
                e
            })
            .collect();
        // a known target
        apps.push({
            let mut e = AppEntry::new(
                "special".to_owned(),
                "NeedleTarget".to_owned(),
                AppSource::Registry,
            );
            e.publisher = Some("SpecialPub".into());
            e
        });

        let q = parse("needle.*", SearchField::Any, SearchMode::Regex, false);
        let start = Instant::now();
        let count = apps
            .iter()
            .filter(|a| q.matches(a, None, None, "Registry"))
            .count();
        let elapsed = start.elapsed();
        assert_eq!(count, 1, "only the NeedleTarget/name-regex match expected");
        assert!(
            elapsed.as_secs() < 2,
            "matching 501 items took too long: {elapsed:?}"
        );

        let q2 = parse(
            "app publisher",
            SearchField::Any,
            SearchMode::Contains,
            false,
        );
        let start = Instant::now();
        let count2 = apps
            .iter()
            .filter(|a| q2.matches(a, None, None, "Registry"))
            .count();
        let elapsed2 = start.elapsed();
        assert!(count2 > 0);
        assert!(
            elapsed2.as_secs() < 2,
            "contains matching took too long: {elapsed2:?}"
        );
    }
}
