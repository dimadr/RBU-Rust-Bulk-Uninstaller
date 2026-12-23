//! `rbu update`: check the GitHub release feed, verify, and start an update.
//!
//! The network fetch is the only part this crate owns; version comparison,
//! release validation, asset selection, checksums, and archive extraction all
//! come from `rbu-core::update`, and the handoff to the installer or the
//! portable file swap comes from `rbu-win32`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rbu_core::ports::ElevationService;
use rbu_core::update::{
    detect_install_mode, detect_scope, expected_digest, parse_checksums, parse_latest_release,
    select_assets, sha256_file, Arch, AssetKind, InstallMode, InstallScope, UpdateInfo, UpdatePlan,
    Version, RELEASE_API_URL,
};
use rbu_win32::http::{http_download, http_get};
use rbu_win32::Win32Elevation;
use serde::Serialize;

use crate::cli::UpdateArgs;
use crate::context::Context;
use crate::exit::{CommandError, ExitStatus};
use crate::output;
/// The release payload never legitimately needs more than this.
const MAX_RELEASE_BYTES: u64 = 512 * 1024;
/// A checksum manifest is a few lines, never a download.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
/// An installer or portable archive is capped so a broken server cannot fill the disk.
const MAX_ASSET_BYTES: u64 = 512 * 1024 * 1024;
const CHECK_TIMEOUT: Duration = Duration::from_secs(15);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Serialize)]
struct UpdateOutput {
    current: String,
    up_to_date: bool,
    latest: Option<String>,
    url: Option<String>,
    notes: Option<String>,
    asset: Option<String>,
    kind: Option<&'static str>,
    arch: Option<&'static str>,
    scope: Option<&'static str>,
    sha256: Option<String>,
    applied: bool,
}

/// Where this `rbu.exe` lives, which decides what an update replaces.
struct LocalTarget {
    arch: Arch,
    mode: InstallMode,
    scope: InstallScope,
    dir: PathBuf,
}

pub fn run(args: UpdateArgs, _context: &Context) -> Result<ExitStatus, CommandError> {
    let current = current_version();
    let user_agent = format!("RBU/{current}");
    let info = match check_latest(current, &user_agent, args.json)? {
        Some(info) => info,
        None => {
            print_up_to_date(current, args.json)?;
            return Ok(ExitStatus::Success);
        }
    };

    let target = detect_target().map_err(|message| CommandError::fatal(message, args.json))?;
    let plan =
        plan_for(&info, &target).map_err(|message| CommandError::fatal(message, args.json))?;

    // `--check` (or `--dry-run`) stops here: the plan is printed, nothing is
    // downloaded, and no UAC prompt is raised.
    if args.check || args.dry_run || !args.apply {
        let output = plan_output(current, &info, &target, &plan);
        render(&output, args.json)?;
        return Ok(ExitStatus::Success);
    }

    let applied = apply(&plan, &target, &user_agent, args.json)?;
    let mut output = plan_output(current, &info, &target, &plan);
    output.sha256 = Some(applied.digest.clone());
    output.applied = true;
    render(&output, args.json)?;
    if !args.json {
        output::print_text(&format!("{}\n", applied.message))?;
    }
    Ok(ExitStatus::Success)
}

fn current_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("rbu version is valid SemVer")
}

fn check_latest(
    current: Version,
    user_agent: &str,
    json: bool,
) -> Result<Option<UpdateInfo>, CommandError> {
    let body = http_get(
        RELEASE_API_URL,
        user_agent,
        CHECK_TIMEOUT,
        MAX_RELEASE_BYTES,
    )
    .map_err(|error| CommandError::fatal(format!("update check failed: {error}"), json))?;
    let body = String::from_utf8(body).map_err(|error| {
        CommandError::fatal(
            format!("the release feed was not valid UTF-8: {error}"),
            json,
        )
    })?;
    // A feed that cannot be trusted to describe a stable release is a failed
    // check, never "up to date".
    parse_latest_release(&body, current)
        .map_err(|error| CommandError::fatal(format!("update check failed: {error}"), json))
}

/// Detect architecture, install mode, and scope of the running copy.
fn detect_target() -> Result<LocalTarget, String> {
    let exe =
        std::env::current_exe().map_err(|error| format!("could not locate rbu.exe: {error}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "rbu.exe has no parent folder".to_owned())?
        .to_path_buf();
    let arch = Arch::detect().map_err(|error| error.to_string())?;
    let mode = detect_install_mode(&dir);
    let roots: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    let root_refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
    let scope = detect_scope(&dir, &root_refs);
    Ok(LocalTarget {
        arch,
        mode,
        scope,
        dir,
    })
}

/// Resolve the installer or portable asset for this host.
fn plan_for(info: &UpdateInfo, target: &LocalTarget) -> Result<UpdatePlan, String> {
    select_assets(
        &info.assets,
        &info.latest.to_string(),
        target.arch,
        target.mode.asset_kind(),
    )
    .map_err(|error| error.to_string())
}

fn plan_output(
    current: Version,
    info: &UpdateInfo,
    target: &LocalTarget,
    plan: &UpdatePlan,
) -> UpdateOutput {
    UpdateOutput {
        current: current.to_string(),
        up_to_date: false,
        latest: Some(info.latest.to_string()),
        url: Some(info.html_url.clone()),
        notes: Some(info.summary(500)),
        asset: Some(plan.download.name.clone()),
        kind: Some(kind_label(plan.kind)),
        arch: Some(match target.arch {
            Arch::X86_64 => "x64",
            Arch::Aarch64 => "ARM64",
        }),
        scope: Some(scope_label(target.scope)),
        sha256: None,
        applied: false,
    }
}

struct Applied {
    digest: String,
    message: String,
}

/// Download the manifest and the asset, verify the checksum, then hand the
/// verified payload to `rbu-win32`.
fn apply(
    plan: &UpdatePlan,
    target: &LocalTarget,
    user_agent: &str,
    json: bool,
) -> Result<Applied, CommandError> {
    let file_name = asset_file_name(plan, json)?;

    let manifest = http_get(
        &plan.checksums.browser_download_url,
        user_agent,
        CHECK_TIMEOUT,
        MAX_MANIFEST_BYTES,
    )
    .map_err(|error| {
        CommandError::fatal(format!("could not download SHA256SUMS.txt: {error}"), json)
    })?;
    let manifest = String::from_utf8(manifest).map_err(|error| {
        CommandError::fatal(format!("SHA256SUMS.txt was not valid UTF-8: {error}"), json)
    })?;
    let entries = parse_checksums(&manifest);
    let expected = expected_digest(&entries, &file_name)
        .ok_or_else(|| {
            CommandError::fatal(
                format!(
                    "SHA256SUMS.txt does not list {file_name}; refusing to install an unverified download"
                ),
                json,
            )
        })?
        .to_owned();

    let staging_root = rbu_core::staging::staging_root().ok_or_else(|| {
        CommandError::fatal("could not resolve %LOCALAPPDATA% for update staging", json)
    })?;
    let staging = rbu_core::staging::create_staged_dir(
        &staging_root,
        &format!("rbu-update-{}", plan.version),
    )
    .map_err(|error| {
        CommandError::fatal(
            format!("could not create the update staging folder: {error}"),
            json,
        )
    })?;
    // Armed for every path below: download/hash failures, elevation rejection
    // and launch errors all drop it and remove `staging`. Only a successful
    // handoff disarms it (the installer needs its payload; the swap helper is
    // told to remove the staging folder once it is done).
    let staging_guard = rbu_win32::StagingGuard::new(staging.clone());
    let payload = staging.join(&file_name);
    let written = http_download(
        &plan.download.browser_download_url,
        &payload,
        user_agent,
        DOWNLOAD_TIMEOUT,
        MAX_ASSET_BYTES,
    )
    .map_err(|error| {
        CommandError::fatal(format!("could not download {file_name}: {error}"), json)
    })?;

    let digest = sha256_file(&payload).map_err(|error| {
        CommandError::fatal(format!("could not hash {file_name}: {error}"), json)
    })?;
    if digest != expected {
        return Err(CommandError::fatal(
            format!(
                "SHA-256 mismatch for {file_name}: expected {expected}, got {digest} after {written} bytes. \
                 The download was deleted and nothing was installed."
            ),
            json,
        ));
    }

    let elevated = Win32Elevation::new().is_elevated();
    match plan.kind {
        AssetKind::Installer => {
            rbu_win32::launch_installer_checked(&payload, target.scope, elevated).map_err(
                |error| {
                    CommandError::fatal(
                        format!("could not start the update installer: {error}"),
                        json,
                    )
                },
            )?;
            staging_guard.keep();
            Ok(Applied {
                digest,
                message:
                    "update installer started; RBU will exit so Inno Setup can replace the binaries"
                        .into(),
            })
        }
        AssetKind::Portable => {
            // The file swap writes next to the running executable; a copy under
            // Program Files needs the same elevation the GUI asks for.
            if target.scope == InstallScope::Machine && !Win32Elevation::new().is_elevated() {
                return Err(CommandError::fatal(
                    "this copy lives under Program Files; restart RBU as administrator to update it",
                    json,
                ));
            }
            // The helper re-verifies the archive from a private folder and only
            // then replaces files; `None` because the CLI must not relaunch
            // itself after the swap.
            let handoff = rbu_win32::prepare_portable_swap(
                &payload,
                &digest,
                &target.dir,
                None,
                vec![staging.clone()],
                elevated,
            )
            .map_err(|error| {
                CommandError::fatal(format!("could not stage the file update: {error}"), json)
            })?;
            handoff.launch().map_err(|error| {
                CommandError::fatal(format!("could not start the file update: {error}"), json)
            })?;
            staging_guard.keep();
            Ok(Applied {
                digest,
                message: "file update queued; the swap runs after this process exits".into(),
            })
        }
    }
}

/// The release asset name becomes a file name, so it must not carry a path.
fn asset_file_name(plan: &UpdatePlan, json: bool) -> Result<String, CommandError> {
    let name = plan.download.name.as_str();
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.chars().any(char::is_control)
    {
        return Err(CommandError::fatal(
            format!("unexpected asset name {name:?}"),
            json,
        ));
    }
    Ok(name.to_owned())
}

fn kind_label(kind: AssetKind) -> &'static str {
    match kind {
        AssetKind::Installer => "installer",
        AssetKind::Portable => "portable",
    }
}

fn scope_label(scope: InstallScope) -> &'static str {
    match scope {
        InstallScope::PerUser => "per-user",
        InstallScope::Machine => "machine",
    }
}

fn print_up_to_date(current: Version, json: bool) -> Result<(), CommandError> {
    if json {
        return output::print_json(
            &UpdateOutput {
                current: current.to_string(),
                up_to_date: true,
                latest: None,
                url: None,
                notes: None,
                asset: None,
                kind: None,
                arch: None,
                scope: None,
                sha256: None,
                applied: false,
            },
            true,
        );
    }
    output::print_text(&format!("rbu {current} is up to date\n"))
}

fn render(out: &UpdateOutput, json: bool) -> Result<(), CommandError> {
    if json {
        return output::print_json(out, true);
    }
    let mut text = format!(
        "rbu {} -> {}\n",
        out.current,
        out.latest.as_deref().unwrap_or("?")
    );
    if let Some(url) = &out.url {
        text.push_str(&format!("  release: {url}\n"));
    }
    if let Some(asset) = &out.asset {
        text.push_str(&format!(
            "  asset:   {asset} ({}, {}, {})\n",
            out.kind.unwrap_or("?"),
            out.arch.unwrap_or("?"),
            out.scope.unwrap_or("?")
        ));
    }
    if let Some(notes) = out.notes.as_deref().filter(|notes| !notes.is_empty()) {
        text.push_str(&format!("  notes:   {}\n", output::cell(notes)));
    }
    if let Some(digest) = &out.sha256 {
        text.push_str(&format!("  sha256:  {digest}\n"));
    }
    if !out.applied {
        text.push_str("\napply with: rbu update --apply\n");
    }
    output::print_text(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbu_core::update::ReleaseAsset;

    fn asset(name: &str) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_owned(),
            browser_download_url: format!(
                "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/download/v0.5.0/{name}"
            ),
        }
    }

    fn info() -> UpdateInfo {
        UpdateInfo {
            latest: Version::parse("0.5.0").unwrap(),
            html_url: "https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/tag/v0.5.0"
                .into(),
            notes: "Fixes".into(),
            assets: vec![
                asset("rbu-0.5.0-x86_64-setup.exe"),
                asset("rbu-0.5.0-aarch64-setup.exe"),
                asset("rbu-0.5.0-x86_64-pc-windows-msvc.zip"),
                asset("rbu-0.5.0-aarch64-pc-windows-msvc.zip"),
                asset("SHA256SUMS.txt"),
            ],
        }
    }

    fn target(arch: Arch, mode: InstallMode, scope: InstallScope) -> LocalTarget {
        LocalTarget {
            arch,
            mode,
            scope,
            dir: PathBuf::from(r"C:\RBU"),
        }
    }

    #[test]
    fn picks_the_installer_for_an_installed_x64_copy() {
        let plan = plan_for(
            &info(),
            &target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser),
        )
        .expect("plan");
        assert_eq!(plan.download.name, "rbu-0.5.0-x86_64-setup.exe");
        assert_eq!(plan.kind, AssetKind::Installer);
        assert_eq!(plan.checksums.name, "SHA256SUMS.txt");
    }

    #[test]
    fn picks_the_portable_archive_for_a_portable_arm64_copy() {
        let plan = plan_for(
            &info(),
            &target(Arch::Aarch64, InstallMode::Portable, InstallScope::Machine),
        )
        .expect("plan");
        assert_eq!(plan.download.name, "rbu-0.5.0-aarch64-pc-windows-msvc.zip");
        assert_eq!(plan.kind, AssetKind::Portable);
    }

    #[test]
    fn a_release_without_the_expected_asset_is_an_error() {
        let mut release = info();
        release
            .assets
            .retain(|asset| asset.name != "rbu-0.5.0-x86_64-setup.exe");
        let error = plan_for(
            &release,
            &target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser),
        )
        .unwrap_err();
        assert!(error.contains("has no asset"), "{error}");
    }

    #[test]
    fn a_release_without_checksums_is_refused() {
        let mut release = info();
        release
            .assets
            .retain(|asset| asset.name != "SHA256SUMS.txt");
        let error = plan_for(
            &release,
            &target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser),
        )
        .unwrap_err();
        assert!(error.contains("SHA256SUMS.txt"), "{error}");
    }

    fn bad_asset_plan() -> UpdatePlan {
        UpdatePlan {
            version: "0.5.0".into(),
            arch: Arch::X86_64,
            kind: AssetKind::Installer,
            download: ReleaseAsset {
                name: "../rbu-setup.exe".into(),
                browser_download_url: String::new(),
            },
            checksums: asset("SHA256SUMS.txt"),
        }
    }

    #[test]
    fn asset_names_with_a_path_are_refused() {
        let plan = bad_asset_plan();
        assert!(asset_file_name(&plan, false).is_err());
    }

    #[test]
    fn asset_file_name_json_error_carries_the_json_flag() {
        let error = asset_file_name(&bad_asset_plan(), true).unwrap_err();
        assert!(error.json);
        assert!(!error.usage);
        assert!(
            error.message.contains("unexpected asset name"),
            "{}",
            error.message
        );
    }

    #[test]
    fn apply_with_invalid_asset_and_json_reports_a_json_error() {
        let target = target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser);
        // `apply` validates the asset name before any network or Win32 I/O.
        let error = apply(&bad_asset_plan(), &target, "RBU/test", true)
            .err()
            .expect("invalid asset name must fail");
        assert!(error.json);
        assert!(!error.usage);
        assert!(
            error.message.contains("unexpected asset name"),
            "{}",
            error.message
        );
    }

    #[test]
    fn apply_with_invalid_asset_without_json_reports_a_plain_error() {
        let target = target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser);
        let error = apply(&bad_asset_plan(), &target, "RBU/test", false)
            .err()
            .expect("invalid asset name must fail");
        assert!(!error.json);
        assert!(!error.usage);
        assert!(
            error.message.contains("unexpected asset name"),
            "{}",
            error.message
        );
    }

    #[test]
    fn json_keeps_the_documented_shape() {
        let plan = plan_for(
            &info(),
            &target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser),
        )
        .expect("plan");
        let out = plan_output(
            Version::parse("0.4.0").unwrap(),
            &info(),
            &target(Arch::X86_64, InstallMode::Installed, InstallScope::PerUser),
            &plan,
        );
        let value = serde_json::to_value(out).unwrap();
        assert_eq!(value["current"], "0.4.0");
        assert_eq!(value["latest"], "0.5.0");
        assert_eq!(value["up_to_date"], false);
        assert_eq!(value["asset"], "rbu-0.5.0-x86_64-setup.exe");
        assert_eq!(value["kind"], "installer");
        assert_eq!(value["arch"], "x64");
        assert_eq!(value["scope"], "per-user");
        assert_eq!(value["applied"], false);
    }

    #[test]
    fn stable_labels_match_docs() {
        assert_eq!(kind_label(AssetKind::Installer), "installer");
        assert_eq!(kind_label(AssetKind::Portable), "portable");
        assert_eq!(scope_label(InstallScope::PerUser), "per-user");
        assert_eq!(scope_label(InstallScope::Machine), "machine");
    }
}
