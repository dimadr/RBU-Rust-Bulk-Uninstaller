use crate::cli::ExportArgs;
use crate::context::Context;
use crate::exit::{CommandError, ExitStatus};
use crate::output;

pub fn run(args: ExportArgs, context: &Context) -> Result<ExitStatus, CommandError> {
    let extension = args
        .path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());
    if !matches!(extension.as_deref(), Some("json" | "csv")) {
        return Err(CommandError::usage("export path must end in .json or .csv"));
    }

    let report = context.discovery().discover();
    for failure in &report.failures {
        eprintln!("warning: {}: {}", failure.provider, failure.message);
    }

    // The byte-exact encoders live in `rbu_core::export`, shared with the GUI's
    // selection export, so both surfaces write the same columns and the same
    // JSON shape.
    let bytes = if extension.as_deref() == Some("json") {
        // The whole report, provider failures included: a file that lists
        // applications without saying which providers failed to run looks
        // complete when it is not.
        rbu_core::json_bytes(&report).map_err(|error| {
            CommandError::fatal(format!("failed to encode JSON: {error}"), false)
        })?
    } else {
        if !report.failures.is_empty() {
            eprintln!(
                "warning: CSV holds the application list only; {} provider failure(s) from this run are not in it, export .json to keep them",
                report.failures.len()
            );
        }
        rbu_core::csv_bytes(&report.apps)
    };

    if let Some(parent) = args
        .path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        context.writer.create_dir_all(parent).map_err(|error| {
            CommandError::fatal(
                format!("failed to create {}: {error}", parent.display()),
                false,
            )
        })?;
    }
    context.writer.write(&args.path, &bytes).map_err(|error| {
        CommandError::fatal(
            format!("failed to write {}: {error}", args.path.display()),
            false,
        )
    })?;

    output::print_text(&format!("{}\n", args.path.display())).map(|()| ExitStatus::Success)
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn csv_export_keeps_column_parity_and_neutralizes_formulas() {
        let mut app =
            rbu_core::AppEntry::new("app:1", "=cmd|' /C calc'!A0", rbu_core::AppSource::Registry);
        app.publisher = Some("+Evil".into());
        app.install_location = Some(std::path::PathBuf::from(r"C:\Program Files\A,B"));

        let bytes = rbu_core::csv_bytes(&[app]);
        let text = String::from_utf8(bytes).expect("csv is utf-8");
        let lines: Vec<&str> = text.split("\r\n").filter(|line| !line.is_empty()).collect();
        assert_eq!(lines.len(), 2, "{text:?}");
        assert_eq!(count_fields(lines[0]), rbu_core::export::CSV_HEADER.len());
        assert_eq!(count_fields(lines[1]), rbu_core::export::CSV_HEADER.len());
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
    fn export_path_text_renders_locations_for_the_shared_encoder() {
        assert_eq!(rbu_core::export::path_text(None), "");
        assert_eq!(
            rbu_core::export::path_text(Some(std::path::Path::new(r"C:\Apps"))),
            r"C:\Apps"
        );
    }
}
