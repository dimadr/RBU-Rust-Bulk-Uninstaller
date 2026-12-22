//! Process-level checks for the documented command-line contract.
//!
//! These tests only exercise paths that fail before touching the host: usage
//! errors, argument validation, and help/version output. Nothing here scans,
//! uninstalls, or writes to the live OS.

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rbu"))
        .args(args)
        .output()
        .expect("rbu binary should start")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("process exited normally")
}

#[test]
fn version_and_help_succeed() {
    let version = run(&["--version"]);
    assert_eq!(code(&version), 0);
    let stdout = String::from_utf8_lossy(&version.stdout);
    assert!(
        stdout.contains("rbu"),
        "unexpected version output: {stdout}"
    );

    let help = run(&["--help"]);
    assert_eq!(code(&help), 0);
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage"));
}

#[test]
fn help_documents_opt_in_signature_verification() {
    let list = run(&["list", "--help"]);
    assert_eq!(code(&list), 0);
    assert!(
        String::from_utf8_lossy(&list.stdout).contains("--verify-signatures"),
        "list help must document the opt-in flag: {}",
        String::from_utf8_lossy(&list.stdout)
    );

    let startup = run(&["startup", "list", "--help"]);
    assert_eq!(code(&startup), 0);
    assert!(
        String::from_utf8_lossy(&startup.stdout).contains("--verify-signatures"),
        "startup also runs discovery lazily but still accepts the global flag"
    );
}

#[test]
fn missing_subcommand_is_a_usage_error() {
    let output = run(&[]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty(), "--help text belongs on stderr");
    assert!(!output.stderr.is_empty());
}

#[test]
fn unknown_subcommand_is_a_usage_error() {
    let output = run(&["definitely-not-a-command"]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty());
}

#[test]
fn invalid_export_extension_exits_with_usage_status() {
    // Validation happens before discovery, so this never writes a file.
    let output = run(&["export", "inventory.txt"]);
    assert_eq!(code(&output), 2);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must end in .json or .csv"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn required_positional_arguments_are_enforced() {
    for args in [
        vec!["uninstall"],
        vec!["uninstall", "--json"],
        vec!["uninstall", "--kill-locking"],
        vec!["startup", "disable"],
        vec!["scan-junk"],
    ] {
        let output = run(&args);
        assert_eq!(code(&output), 2, "{args:?} should be a usage error");
        assert!(output.stdout.is_empty(), "{args:?} polluted stdout");
    }
}

#[test]
fn every_new_subcommand_appears_in_top_level_help() {
    let help = run(&["--help"]);
    assert_eq!(code(&help), 0);
    let stdout = String::from_utf8_lossy(&help.stdout);
    for command in ["dead-registry", "program-files", "restore-point", "update"] {
        assert!(
            stdout.contains(command),
            "top-level help is missing {command}: {stdout}"
        );
    }
}

#[test]
fn dead_registry_help_documents_backup_and_safety_flags() {
    let help = run(&["dead-registry", "--help"]);
    assert_eq!(code(&help), 0);
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("backup"), "help: {stdout}");
    assert!(stdout.contains("--dry-run"), "help: {stdout}");
    assert!(stdout.contains("--json"), "help: {stdout}");
}

#[test]
fn program_files_help_documents_recycle_bin_and_selection_flags() {
    let help = run(&["program-files", "--help"]);
    assert_eq!(code(&help), 0);
    let stdout = String::from_utf8_lossy(&help.stdout);
    for expected in [
        "--remove",
        "--all",
        "--path",
        "--min-confidence",
        "--permanent",
        "--dry-run",
        "--json",
        "Recycle Bin",
    ] {
        assert!(
            stdout.contains(expected),
            "program-files help is missing {expected}: {stdout}"
        );
    }
}

#[test]
fn program_files_refuses_options_that_would_be_ignored() {
    for args in [
        vec!["program-files", "--all"],
        vec!["program-files", "--permanent"],
        vec!["program-files", "--path", r"C:\Program Files\Demo"],
        vec![
            "program-files",
            "--remove",
            "--all",
            "--path",
            r"C:\Program Files\Demo",
        ],
    ] {
        let output = run(&args);
        assert_eq!(code(&output), 2, "{args:?} should be a usage error");
        assert!(output.stdout.is_empty(), "{args:?} polluted stdout");
        assert!(!output.stderr.is_empty(), "{args:?} printed no explanation");
    }
}

#[test]
fn list_refuses_desc_without_sort() {
    let output = run(&["list", "--desc"]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn list_refuses_an_unknown_sort_field() {
    let output = run(&["list", "--sort", "colour"]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("expected name, size, date, or publisher"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn list_unsigned_only_requires_signature_verification() {
    let output = run(&["list", "--unsigned-only", "--json"]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty(), "usage errors never emit JSON");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--verify-signatures"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn restore_point_help_lists_create_and_json() {
    let help = run(&["restore-point", "--help"]);
    assert_eq!(code(&help), 0);
    assert!(String::from_utf8_lossy(&help.stdout).contains("create"));

    let create = run(&["restore-point", "create", "--help"]);
    assert_eq!(code(&create), 0);
    let stdout = String::from_utf8_lossy(&create.stdout);
    assert!(stdout.contains("--description"), "help: {stdout}");
    assert!(stdout.contains("--json"), "help: {stdout}");
}

#[test]
fn restore_point_create_rejects_a_blank_description_before_touching_windows() {
    let output = run(&["restore-point", "create", "--description", "   "]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("blank"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn missing_restore_point_subcommand_is_a_usage_error() {
    let output = run(&["restore-point"]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty());
}

#[test]
fn update_help_documents_check_apply_and_dry_run() {
    let help = run(&["update", "--help"]);
    assert_eq!(code(&help), 0);
    let stdout = String::from_utf8_lossy(&help.stdout);
    for expected in ["--check", "--apply", "--dry-run", "--json"] {
        assert!(stdout.contains(expected), "update help: {stdout}");
    }
}

#[test]
fn update_apply_conflicts_with_check_and_dry_run() {
    for args in [
        vec!["update", "--apply", "--check"],
        vec!["update", "--apply", "--dry-run"],
    ] {
        let output = run(&args);
        assert_eq!(code(&output), 2, "{args:?} should be a usage error");
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn uninstall_help_documents_the_opt_in_reboot_fallback() {
    let help = run(&["uninstall", "--help"]);
    assert_eq!(code(&help), 0);
    assert!(
        String::from_utf8_lossy(&help.stdout).contains("--schedule-reboot-delete"),
        "uninstall help must document the opt-in reboot fallback: {}",
        String::from_utf8_lossy(&help.stdout)
    );
}

#[test]
fn reboot_fallback_is_refused_as_disabled_before_anything_runs() {
    // With its prerequisite present the flag parses, and is then refused.
    let output = run(&[
        "uninstall",
        "--schedule-reboot-delete",
        "--remove-junk",
        "very-good",
        "--dry-run",
        "--json",
        "app-1",
    ]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty(), "usage errors never emit JSON");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("disabled"), "stderr: {stderr}");
    assert!(!stderr.contains("--remove-junk"), "stderr: {stderr}");
}

#[test]
fn reboot_fallback_requires_leftover_cleanup() {
    // Nothing to schedule unless the run also asks for leftover cleanup.
    let output = run(&["uninstall", "--schedule-reboot-delete", "--json", "app-1"]);
    assert_eq!(code(&output), 2);
    assert!(output.stdout.is_empty(), "usage errors never emit JSON");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--remove-junk"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
