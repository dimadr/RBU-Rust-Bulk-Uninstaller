//! Command-line definitions.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use rbu_core::{AppSource, ConfidenceLevel};

#[derive(Debug, Parser)]
#[command(
    name = "rbu",
    version,
    about = "RBU - Rust Bulk Uninstaller command-line interface"
)]
pub struct Cli {
    /// Verify uninstaller signatures during discovery.
    ///
    /// Opt-in: without this flag the `certificate_status` field stays
    /// `unchecked` and discovery skips the WinVerifyTrust pass.
    #[arg(long, global = true)]
    pub verify_signatures: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List discovered applications.
    List(ListArgs),
    /// Uninstall applications by id or a file containing ids.
    Uninstall(UninstallArgs),
    /// Scan for leftovers from one application.
    #[command(name = "scan-junk")]
    ScanJunk(ScanJunkArgs),
    /// List or change startup entries.
    Startup(StartupArgs),
    /// Export applications to JSON or CSV.
    Export(ExportArgs),
    /// List dead uninstall registry entries and delete them after a backup.
    #[command(name = "dead-registry")]
    DeadRegistry(DeadRegistryArgs),
    /// Scan unclaimed Program Files folders and remove selected ones.
    #[command(name = "program-files")]
    ProgramFiles(ProgramFilesArgs),
    /// Create a Windows System Restore point.
    #[command(name = "restore-point")]
    RestorePoint(RestorePointArgs),
    /// Check for a newer RBU release, or apply it.
    Update(UpdateArgs),
}

/// Field `--sort` orders the application list by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortField {
    Name,
    Size,
    Date,
    Publisher,
}

#[derive(Debug, Args)]
pub struct ListArgs {
    #[arg(long, value_parser = parse_source, value_name = "SOURCE")]
    pub source: Option<AppSource>,
    #[arg(long, value_name = "QUERY")]
    pub filter: Option<String>,
    /// Include hidden system components.
    #[arg(long, alias = "include-system")]
    pub all: bool,
    /// Show only registry entries whose uninstall command no longer exists.
    #[arg(long)]
    pub dead_only: bool,
    /// Show only apps whose uninstaller signature is missing or invalid.
    ///
    /// Requires `--verify-signatures`, because without it the status stays
    /// unchecked and could not be filtered honestly.
    #[arg(long)]
    pub unsigned_only: bool,
    /// Order results by name, size, date, or publisher.
    #[arg(long, value_parser = parse_sort, value_name = "FIELD")]
    pub sort: Option<SortField>,
    /// Reverse the `--sort` order. The option without a field is a usage error.
    #[arg(long, requires = "sort")]
    pub desc: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    #[arg(
        value_name = "APP_ID_OR_LIST_FILE",
        required_unless_present = "preset",
        conflicts_with = "preset"
    )]
    pub targets: Vec<String>,
    /// Resolve app selection from a JSON v1 `.rbul` preset.
    #[arg(long, value_name = "PATH", conflicts_with = "targets")]
    pub preset: Option<PathBuf>,
    #[arg(long)]
    pub quiet: bool,
    #[arg(
        long,
        value_parser = parse_confidence,
        value_name = "CONFIDENCE"
    )]
    pub remove_junk: Option<ConfidenceLevel>,
    #[arg(long)]
    pub restore_point: bool,
    /// Terminate processes that hold an uninstaller open instead of skipping the app.
    #[arg(long)]
    pub kill_locking: bool,
    /// Disabled in this build: refused with a usage error. Leftovers a running
    /// process keeps locked are skipped instead of being deleted at reboot.
    #[arg(long, requires = "remove_junk")]
    pub schedule_reboot_delete: bool,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ScanJunkArgs {
    #[arg(value_name = "APP_ID")]
    pub app_id: String,
    #[arg(
        long,
        default_value = "good",
        value_parser = parse_confidence,
        value_name = "CONFIDENCE"
    )]
    pub min_confidence: ConfidenceLevel,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct StartupArgs {
    #[command(subcommand)]
    pub command: StartupCommand,
}

#[derive(Debug, Subcommand)]
pub enum StartupCommand {
    /// List startup entries.
    List(StartupListArgs),
    /// Disable startup entries.
    Disable(StartupMutateArgs),
    /// Enable startup entries.
    Enable(StartupMutateArgs),
    /// Delete startup entries.
    Delete(StartupMutateArgs),
}

#[derive(Debug, Args)]
pub struct StartupListArgs {
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct StartupMutateArgs {
    #[arg(required = true, value_name = "ENTRY_ID")]
    pub ids: Vec<String>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct DeadRegistryArgs {
    /// Report what would be removed without writing a backup or deleting a key.
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProgramFilesArgs {
    /// Remove the selected folders instead of only listing them.
    #[arg(long)]
    pub remove: bool,
    /// With `--remove`, remove every reported folder rather than the default selection.
    #[arg(long)]
    pub all: bool,
    /// Remove one specific folder. Repeatable; every folder is re-validated.
    #[arg(long, value_name = "DIR")]
    pub path: Vec<PathBuf>,
    /// Minimum confidence to report and remove.
    #[arg(
        long,
        default_value = "good",
        value_parser = parse_confidence,
        value_name = "CONFIDENCE"
    )]
    pub min_confidence: ConfidenceLevel,
    /// Delete permanently instead of moving folders to the Recycle Bin.
    #[arg(long)]
    pub permanent: bool,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RestorePointArgs {
    #[command(subcommand)]
    pub command: RestorePointCommand,
}

#[derive(Debug, Subcommand)]
pub enum RestorePointCommand {
    /// Create a System Restore point. Requires an elevated terminal.
    Create(CreateRestorePointArgs),
}

#[derive(Debug, Args)]
pub struct CreateRestorePointArgs {
    /// Description stored with the restore point.
    #[arg(long, value_name = "TEXT")]
    pub description: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Check for a newer release without applying it (the default).
    #[arg(long, conflicts_with = "apply")]
    pub check: bool,
    /// Download, verify the checksum, and start the update.
    #[arg(long)]
    pub apply: bool,
    /// Show what an update would do without downloading or applying anything.
    #[arg(long, conflicts_with = "apply")]
    pub dry_run: bool,
    #[arg(long)]
    pub json: bool,
}

fn parse_source(value: &str) -> Result<AppSource, String> {
    match value.to_ascii_lowercase().as_str() {
        "registry" => Ok(AppSource::Registry),
        "msi" => Ok(AppSource::Msi),
        "appx" => Ok(AppSource::AppX),
        "winget" => Ok(AppSource::Winget),
        "scoop" => Ok(AppSource::Scoop),
        "chocolatey" => Ok(AppSource::Chocolatey),
        "steam" => Ok(AppSource::Steam),
        "epic" | "epic-games" => Ok(AppSource::Epic),
        "gog" | "gog-galaxy" => Ok(AppSource::Gog),
        "ea" | "ea-app" | "origin" => Ok(AppSource::Ea),
        "ubisoft" | "ubisoft-connect" | "uplay" => Ok(AppSource::Ubisoft),
        "orphaned" | "orphan" => Ok(AppSource::Orphaned),
        _ => Err(format!(
            "unknown source '{value}'; expected registry, msi, appx, winget, scoop, chocolatey, steam, epic, gog, ea, ubisoft, or orphaned"
        )),
    }
}

fn parse_confidence(value: &str) -> Result<ConfidenceLevel, String> {
    match value
        .to_ascii_lowercase()
        .replace([' ', '-', '_'], "")
        .as_str()
    {
        "bad" => Ok(ConfidenceLevel::Bad),
        "questionable" => Ok(ConfidenceLevel::Questionable),
        "good" => Ok(ConfidenceLevel::Good),
        "verygood" => Ok(ConfidenceLevel::VeryGood),
        _ => Err(format!(
            "unknown confidence '{value}'; expected bad, questionable, good, or very-good"
        )),
    }
}

fn parse_sort(value: &str) -> Result<SortField, String> {
    match value.to_ascii_lowercase().as_str() {
        "name" => Ok(SortField::Name),
        "size" => Ok(SortField::Size),
        "date" => Ok(SortField::Date),
        "publisher" => Ok(SortField::Publisher),
        _ => Err(format!(
            "unknown sort field '{value}'; expected name, size, date, or publisher"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_phase_four_commands() {
        let cli = Cli::try_parse_from([
            "rbu",
            "uninstall",
            "app-1",
            "--remove-junk",
            "questionable",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Uninstall(args) => {
                assert_eq!(args.targets, ["app-1"]);
                assert_eq!(args.remove_junk, Some(ConfidenceLevel::Questionable));
                assert!(args.dry_run);
                assert!(args.json);
            }
            _ => panic!("wrong command"),
        }

        let cli = Cli::try_parse_from(["rbu", "startup", "delete", "id-1", "id-2"]).unwrap();
        assert!(matches!(cli.command, Command::Startup(_)));
    }

    #[test]
    fn rejects_unknown_source() {
        assert!(Cli::try_parse_from(["rbu", "list", "--source", "nope"]).is_err());
    }

    #[test]
    fn signature_verification_is_opt_in_and_global() {
        let default = Cli::try_parse_from(["rbu", "list"]).unwrap();
        assert!(!default.verify_signatures);

        let opted_in = Cli::try_parse_from(["rbu", "list", "--verify-signatures"]).unwrap();
        assert!(opted_in.verify_signatures);

        // Global flags may also precede the subcommand.
        let before =
            Cli::try_parse_from(["rbu", "--verify-signatures", "startup", "list"]).unwrap();
        assert!(before.verify_signatures);
    }

    #[test]
    fn parses_list_filters_and_sorting() {
        let cli = Cli::try_parse_from([
            "rbu",
            "list",
            "--dead-only",
            "--unsigned-only",
            "--sort",
            "size",
            "--desc",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::List(args) => {
                assert!(args.dead_only);
                assert!(args.unsigned_only);
                assert_eq!(args.sort, Some(SortField::Size));
                assert!(args.desc);
                assert!(args.json);
            }
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn sort_accepts_every_documented_field() {
        for (raw, expected) in [
            ("name", SortField::Name),
            ("SIZE", SortField::Size),
            ("date", SortField::Date),
            ("Publisher", SortField::Publisher),
        ] {
            let cli = Cli::try_parse_from(["rbu", "list", "--sort", raw]).unwrap();
            match cli.command {
                Command::List(args) => assert_eq!(args.sort, Some(expected)),
                _ => panic!("wrong command"),
            }
        }
    }

    #[test]
    fn desc_without_sort_is_rejected() {
        assert!(Cli::try_parse_from(["rbu", "list", "--desc"]).is_err());
    }

    #[test]
    fn unknown_sort_field_is_rejected() {
        assert!(Cli::try_parse_from(["rbu", "list", "--sort", "colour"]).is_err());
    }

    #[test]
    fn parses_uninstall_kill_locking() {
        let cli = Cli::try_parse_from(["rbu", "uninstall", "app-1", "--kill-locking"]).unwrap();
        match cli.command {
            Command::Uninstall(args) => assert!(args.kill_locking),
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn parses_uninstall_preset_with_dry_run_and_json() {
        let cli = Cli::try_parse_from([
            "rbu",
            "uninstall",
            "--preset",
            r"C:\presets\dev.rbul",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Uninstall(args) => {
                assert!(args.targets.is_empty());
                assert_eq!(args.preset, Some(PathBuf::from(r"C:\presets\dev.rbul")));
                assert!(args.dry_run);
                assert!(args.json);
                assert!(!args.quiet);
            }
            _ => panic!("wrong command"),
        }
        assert!(Cli::try_parse_from(["rbu", "uninstall"]).is_err());
        assert!(
            Cli::try_parse_from(["rbu", "uninstall", "app-1", "--preset", "dev.rbul"]).is_err()
        );
    }

    #[test]
    fn parses_dead_registry_flags() {
        let cli = Cli::try_parse_from(["rbu", "dead-registry", "--dry-run", "--json"]).unwrap();
        match cli.command {
            Command::DeadRegistry(args) => {
                assert!(args.dry_run);
                assert!(args.json);
            }
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn parses_program_files_selection() {
        let cli = Cli::try_parse_from([
            "rbu",
            "program-files",
            "--remove",
            "--all",
            "--path",
            r"C:\Program Files\Old",
            "--min-confidence",
            "very-good",
            "--permanent",
            "--dry-run",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::ProgramFiles(args) => {
                assert!(args.remove);
                assert!(args.all);
                assert_eq!(args.path, [PathBuf::from(r"C:\Program Files\Old")]);
                assert_eq!(args.min_confidence, ConfidenceLevel::VeryGood);
                assert!(args.permanent);
                assert!(args.dry_run);
                assert!(args.json);
            }
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn program_files_defaults_to_recycle_bin_and_good_confidence() {
        let cli = Cli::try_parse_from(["rbu", "program-files"]).unwrap();
        match cli.command {
            Command::ProgramFiles(args) => {
                assert!(!args.remove);
                assert!(!args.all);
                assert!(args.path.is_empty());
                assert_eq!(args.min_confidence, ConfidenceLevel::Good);
                assert!(!args.permanent);
            }
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn parses_restore_point_create_with_and_without_a_description() {
        let cli = Cli::try_parse_from(["rbu", "restore-point", "create"]).unwrap();
        match cli.command {
            Command::RestorePoint(args) => match args.command {
                RestorePointCommand::Create(args) => {
                    assert_eq!(args.description, None);
                    assert!(!args.json);
                }
            },
            _ => panic!("wrong command"),
        }

        let cli = Cli::try_parse_from([
            "rbu",
            "restore-point",
            "create",
            "--description",
            "before cleanup",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::RestorePoint(args) => match args.command {
                RestorePointCommand::Create(args) => {
                    assert_eq!(args.description.as_deref(), Some("before cleanup"));
                    assert!(args.json);
                }
            },
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn parses_update_check_apply_and_dry_run() {
        for args in [
            vec!["rbu", "update"],
            vec!["rbu", "update", "--check"],
            vec!["rbu", "update", "--dry-run"],
        ] {
            let cli = Cli::try_parse_from(args.clone()).unwrap();
            match cli.command {
                Command::Update(update) => assert!(!update.apply, "{args:?}"),
                _ => panic!("wrong command for {args:?}"),
            }
        }

        let cli = Cli::try_parse_from(["rbu", "update", "--apply"]).unwrap();
        match cli.command {
            Command::Update(update) => assert!(update.apply),
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn update_apply_conflicts_with_check_and_dry_run() {
        assert!(Cli::try_parse_from(["rbu", "update", "--apply", "--check"]).is_err());
        assert!(Cli::try_parse_from(["rbu", "update", "--apply", "--dry-run"]).is_err());
    }

    #[test]
    fn parses_launcher_game_sources() {
        for (value, expected) in [
            ("epic", AppSource::Epic),
            ("gog", AppSource::Gog),
            ("ea", AppSource::Ea),
            ("ubisoft", AppSource::Ubisoft),
        ] {
            assert_eq!(parse_source(value).unwrap(), expected, "{value}");
            assert_eq!(
                parse_source(&value.to_ascii_uppercase()).unwrap(),
                expected,
                "{value} is case-insensitive"
            );
        }
        assert!(parse_source("not-a-source").is_err());
    }
}
