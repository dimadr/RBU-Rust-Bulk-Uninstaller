//! Byte-exact export formats shared by `rbu export` and the GUI's selection
//! export.
//!
//! One owner for the three shapes the product writes:
//!
//! - [`app_id_list`] — one app id per line, the exact input
//!   [`parse_app_id_list`] accepts, so the file can be handed straight to
//!   `rbu uninstall <file>`.
//! - [`csv_bytes`] — RFC 4180 columns with the spreadsheet formula
//!   neutralization owned by [`crate::csv`].
//! - [`json_bytes`] — the documented [`DiscoveryReport`] shape, so a JSON export
//!   from either frontend parses with the same consumer.

use std::path::Path;

use crate::csv;
use crate::model::{AppEntry, AppSource, DiscoveryReport, InstallerType};

/// Columns of the CSV export, in order. Never reorder without a version bump
/// on every reader.
pub const CSV_HEADER: [&str; 12] = [
    "id",
    "display_name",
    "publisher",
    "version",
    "install_date",
    "install_location",
    "source",
    "installer_type",
    "architecture",
    "estimated_size_bytes",
    "certificate_status",
    "quiet_support",
];

/// Every record ends with CRLF, including the last one.
pub const LINE_ENDING: &str = "\r\n";

/// Lower-case variant name used in the CSV `source` column.
pub fn source_name(source: AppSource) -> String {
    format!("{source:?}").to_ascii_lowercase()
}

/// Lower-case variant name used in the CSV `installer_type` column.
pub fn installer_name(installer: InstallerType) -> String {
    format!("{installer:?}").to_ascii_lowercase()
}

/// `id` per line in the exact form [`parse_app_id_list`] consumes.
///
/// The CLI trims each line and skips blanks, so the trailing CRLF is harmless
/// and CRLF keeps the file readable in Notepad.
pub fn app_id_list(ids: &[String]) -> String {
    let mut text = String::with_capacity(ids.iter().map(|id| id.len() + 2).sum());
    for id in ids {
        text.push_str(id.trim());
        text.push_str(LINE_ENDING);
    }
    text
}

/// Ids from a text file, trimmed of whitespace and a leading UTF-8 BOM.
///
/// This is the parser behind `rbu uninstall <file>`; the exporter above is
/// tested against it so the two can never drift.
pub fn parse_app_id_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.trim_start_matches('\u{feff}').trim())
        .filter(|line| !line.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// CSV export of every app in `apps`, header included.
pub fn csv_bytes(apps: &[AppEntry]) -> Vec<u8> {
    let mut text = String::new();
    let header: Vec<String> = CSV_HEADER
        .iter()
        .map(|value| (*value).to_string())
        .collect();
    text.push_str(&csv::line(&header));
    text.push_str(LINE_ENDING);
    for app in apps {
        text.push_str(&csv::line(&csv_row(app)));
        text.push_str(LINE_ENDING);
    }
    text.into_bytes()
}

/// JSON export in the documented [`DiscoveryReport`] shape.
///
/// `failures` carries the providers that failed during discovery, so a reader
/// can tell an incomplete inventory from a complete one. A selection export has
/// no scan to report; build it with [`selection_report`].
pub fn json_bytes(report: &DiscoveryReport) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec_pretty(report)
}

/// The report shape for an app selection: the apps and no provider failures.
pub fn selection_report(apps: &[AppEntry]) -> DiscoveryReport {
    DiscoveryReport {
        apps: apps.to_vec(),
        failures: Vec::new(),
    }
}

fn csv_row(app: &AppEntry) -> Vec<String> {
    vec![
        app.id.clone(),
        app.display_name.clone(),
        app.publisher.clone().unwrap_or_default(),
        app.version.clone().unwrap_or_default(),
        app.install_date
            .map(|date| date.to_string())
            .unwrap_or_default(),
        path_text(app.install_location.as_deref()),
        source_name(app.source),
        installer_name(app.installer_type),
        format!("{:?}", app.architecture).to_ascii_lowercase(),
        app.estimated_size_bytes
            .map(|value| value.to_string())
            .unwrap_or_default(),
        format!("{:?}", app.certificate_status).to_ascii_lowercase(),
        format!("{:?}", app.quiet_support).to_ascii_lowercase(),
    ]
}

/// Install location as text; an absent path exports as an empty cell.
pub fn path_text(path: Option<&Path>) -> String {
    path.map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProviderFailure;
    use std::path::PathBuf;

    /// Count RFC 4180 fields, respecting quoted commas and doubled quotes.
    fn count_fields(line: &str) -> usize {
        let mut count = 1;
        let mut in_quotes = false;
        let mut chars = line.chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '"' if in_quotes && chars.peek() == Some(&'"') => {
                    chars.next();
                }
                '"' => in_quotes = !in_quotes,
                ',' if !in_quotes => count += 1,
                _ => {}
            }
        }
        count
    }

    fn hostile_app() -> AppEntry {
        let mut app = AppEntry::new("app:1", "=cmd|' /C calc'!A0", AppSource::Registry);
        app.publisher = Some("+Evil".into());
        app.install_location = Some(PathBuf::from(r"C:\Program Files\A,B"));
        app
    }

    #[test]
    fn csv_export_keeps_column_parity_and_neutralizes_formulas() {
        let apps = vec![hostile_app()];
        let bytes = csv_bytes(&apps);
        let text = String::from_utf8(bytes).expect("csv is utf-8");
        let lines: Vec<&str> = text.split("\r\n").filter(|line| !line.is_empty()).collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert_eq!(count_fields(lines[0]), CSV_HEADER.len());
        assert_eq!(count_fields(lines[1]), CSV_HEADER.len());
        assert!(lines[0].starts_with("id,display_name"), "{}", lines[0]);
        assert!(
            lines[1].starts_with("app:1,'=cmd|' /C calc'!A0,"),
            "{}",
            lines[1]
        );
        assert!(lines[1].contains(",'+Evil,"), "{}", lines[1]);
        assert!(
            lines[1].contains("\"C:\\Program Files\\A,B\""),
            "{}",
            lines[1]
        );
        assert!(text.ends_with("\r\n"), "every row is CRLF terminated");
    }

    #[test]
    fn json_export_keeps_the_discovery_report_shape() {
        let bytes = json_bytes(&selection_report(&[hostile_app()])).unwrap();
        let decoded: DiscoveryReport = serde_json::from_slice(&bytes).expect("report shape");
        assert_eq!(decoded.apps.len(), 1);
        assert_eq!(decoded.apps[0].display_name, "=cmd|' /C calc'!A0");
        assert!(decoded.failures.is_empty());
        // Pretty-printed like the CLI, not a single line.
        assert!(bytes.windows(2).any(|pair| pair == b"\n "));
    }

    #[test]
    fn json_export_keeps_every_provider_failure_of_the_report() {
        // One healthy provider and one that failed: the file must say so
        // instead of presenting the inventory as complete.
        let report = DiscoveryReport {
            apps: vec![hostile_app()],
            failures: vec![ProviderFailure {
                provider: "registry".into(),
                message: "access denied".into(),
            }],
        };
        let decoded: DiscoveryReport =
            serde_json::from_slice(&json_bytes(&report).unwrap()).expect("report shape");
        assert_eq!(decoded.apps.len(), 1);
        assert_eq!(decoded.failures, report.failures);

        let text = String::from_utf8(json_bytes(&report).unwrap()).unwrap();
        assert!(text.contains("\"provider\": \"registry\""), "{text}");
        assert!(text.contains("\"message\": \"access denied\""), "{text}");
    }

    #[test]
    fn app_id_list_round_trips_through_the_cli_parser() {
        let ids = vec![
            "app:1".to_owned(),
            " msi:{GUID} ".to_owned(),
            "app:3".to_owned(),
        ];
        let text = app_id_list(&ids);
        assert!(text.ends_with("\r\n"), "the last line is terminated");
        assert_eq!(text.lines().count(), 3);
        assert_eq!(
            parse_app_id_list(&text),
            vec![
                "app:1".to_owned(),
                "msi:{GUID}".to_owned(),
                "app:3".to_owned()
            ],
            "an exported list is directly consumable by `rbu uninstall <file>`"
        );
    }

    #[test]
    fn app_id_parser_tolerates_bom_blanks_and_crlf() {
        assert_eq!(
            parse_app_id_list("\u{feff}app:1\r\n\r\n  app:2\r\n"),
            vec!["app:1".to_owned(), "app:2".to_owned()]
        );
        assert!(parse_app_id_list(" \r\n \r\n").is_empty());
    }

    #[test]
    fn an_empty_selection_exports_an_empty_file() {
        assert_eq!(app_id_list(&[]), "");
        let csv_text = String::from_utf8(csv_bytes(&[])).unwrap();
        assert_eq!(
            csv_text,
            format!("{}\r\n", csv::line(&CSV_HEADER.map(String::from)))
        );
    }
}
