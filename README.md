<div align="center">
  <img src="assets/rbu-icon.svg" alt="RBU icon" width="112">
  <h1>RBU — Rust Bulk Uninstaller</h1>
  <p><strong>Bulk-uninstall Windows software, clean up leftovers, and keep your PC clean.</strong></p>
  <p>A fast, native Rust rewrite of Bulk Crap Uninstaller for Windows 10 and 11 (x64 &amp; Arm64).</p>
</div>

---

RBU is an independent, clean-room Rust rewrite of [Bulk Crap Uninstaller (BCU)](https://github.com/Klocman/Bulk-Crap-Uninstaller). It ships as self-contained native binaries (no .NET runtime, no WebView2, no background service, no telemetry) with both a Fluent-styled `egui` desktop app and a scriptable CLI sharing one engine.

> [!NOTE]
> RBU is inspired by BCU but is not affiliated with or endorsed by Klocman or the BCU project.

## Screenshots

| Dark | Light |
| --- | --- |
| ![RBU v0.6.0 Dark Theme](assets/screenshot-dark.png) | ![RBU v0.6.0 Light Theme](assets/screenshot-light.png) |

</details>

### RBU vs BCU comparison

https://github.com/user-attachments/assets/6d4133b4-62cc-4216-a092-bf14dd74c99d

## Highlights

- **12-Source Parallel Discovery:** Scans Registry (HKLM/HKCU 32- and 64-bit), MSI, Microsoft Store/MSIX, Winget, Scoop, Chocolatey, Steam, Epic, GOG, EA App, Ubisoft Connect, orphaned folders, and custom portable app folders.
- **Modern 4-Zone Fluent UI:** Collapsible filter sidebar, grouped virtualized table (`Source`, `Publisher`, `Certificate`, `Install date`, `Size`), resizable **Disk Footprint** treemap with hover sync, slide-over **Inspector**, Dark/Light/System themes, and opt-in Classic BCU row tinting.
- **Smart Bulk & Force Uninstall:** Runs interactive installers before quiet ones, supports opt-in parallel non-MSI execution (with serialized MSI), Chromium-aware exit verification, manual **Retry** / **Terminate Hung**, pre/post hooks, and **Force Uninstall** for broken uninstallers.
- **Safe Leftover & Registry Cleanup:** Confidence-scored cleanup (`VeryGood` to `Bad`) for leftover folders, AppData/ProgramData, shortcuts, registry keys, scheduled tasks, dead uninstall entries, and unclaimed Program Files folders.
- **Fast Triage & Power Tools:** Background signature verification and folder sizing, persistent cross-search selection + **Selected Apps** popover, field/regex search, local tags (`Safe`, `Bloatware`, `Caution`), **Target Window** crosshair + `.lnk`/folder drag-and-drop matching, reusable `.rbul` presets (GUI & CLI), Startup Manager with inline toggles, default-browser web search, uninstall history, and SHA-256 verified in-app updates.

## Safety First

- **Starts unelevated** by design—elevate only when removing all-users apps, HKLM keys, or creating restore points.
- **Backups & Recycle Bin:** Registry keys are always exported to `.reg` backups before deletion, and files go to the Recycle Bin by default.
- **Recycle Bin or nothing:** Leftover files are recycled on their own volume with a real, restorable entry. What cannot be recycled safely — network shares, volumes without `$RECYCLE.BIN`, reparse points (junctions and symlinks) and anything behind them — is refused and reported, never deleted permanently instead. Deleting on reboot (`--schedule-reboot-delete`) is disabled.
- **Registry and uninstallers:** Registry keys are removed through handles that follow no symbolic link; a `REG_LINK` inside a tree stops the removal. An uninstaller given as a bare name (`uninstall.exe`) is started only from the Windows directory or from the folder of the package manager that owns the entry, never from the current directory or an arbitrary `PATH` folder.
- **Installer and `PATH`:** The installer records the `PATH` entry it added and the hive it added it to, and only ever removes that entry. Entries you added yourself are left alone, including on update and uninstall.
- **Hard guardrails:** System-path denylist, shared-leftover protection, generic-name guards, and strict Force Uninstall blocks for Protected, system, Store/AppX, game-launcher, MSI, and system-root entries.
- **Memory safety:** `rbu-core`, `rbu-cli`, and `rbu-gui` enforce `#![forbid(unsafe_code)]`; all Win32/WinRT FFI is isolated in `rbu-win32`.

## Installation

Download the latest release from [GitHub Releases](https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller/releases/latest):

| Platform | Installer | Portable ZIP |
| --- | --- | --- |
| Windows x64 | `rbu-<version>-x86_64-setup.exe` | `rbu-<version>-x86_64-pc-windows-msvc.zip` |
| Windows Arm64 | `rbu-<version>-aarch64-setup.exe` | `rbu-<version>-aarch64-pc-windows-msvc.zip` |

- **Installer:** Supports per-user (no admin) or all-users installs, optional shortcuts, and adding `rbu` to `PATH`.
- **Portable:** Extract and run `rbu-gui.exe` or `rbu.exe`.
- **Updates:** Built-in updater verifies every download against `SHA256SUMS.txt` over HTTPS.

> [!WARNING]
> Release binaries are not code-signed yet, so Windows SmartScreen may warn on first run. Verify the download hash against `SHA256SUMS.txt` before proceeding.

## Quick Start

### GUI

Run `rbu-gui.exe`. Use the sidebar to search, filter, group, or tag apps, select everything you want to remove across searches, and click **Uninstall** (or **Uninstall Quietly** / **Force Uninstall**).

| Shortcut | Action |
| --- | --- |
| `Ctrl+F` | Focus search |
| `F5` | Rescan apps |
| `Ctrl+A` | Select all visible apps |
| `Up` / `Down` / `Space` | Navigate rows / toggle checkbox (or capture armed **Target Window**) |
| `Delete` | Open uninstall wizard for selection |
| `Esc` | Cancel **Target Window** or close active modal |

### CLI

Run `rbu --help` or `rbu <command> --help` for full options.

```powershell
# List and filter installed apps
rbu list --source winget --filter git

# Preview an uninstall without making changes
rbu uninstall "winget:Git.Git" --dry-run

# Quiet uninstall with restore point and leftover cleanup
rbu uninstall "winget:Git.Git" --quiet --restore-point --remove-junk good

# Run a reusable .rbul preset (preview first)
rbu uninstall --preset .\cleanup.rbul --dry-run --json

# Maintenance utilities
rbu scan-junk "winget:Git.Git"
rbu dead-registry --dry-run
rbu program-files --remove --dry-run
rbu startup list
rbu export apps.json
rbu restore-point create --description "before cleanup"
rbu update --check
```

**Exit codes:** `0` success · `1` failure/aborted · `2` usage error · `3` partial success — also when a `.rbul` preset does not resolve completely, in `--dry-run` included · `4` reboot required.

> [!NOTE]
> `--schedule-reboot-delete` is refused with a usage error in this build; leftovers held open by a running process are skipped and listed instead. `export` to `.csv` holds the application list only — provider failures are printed as warnings and kept in `.json` exports.

## Building from Source

Requires Windows 10/11, Rust 1.92+ (MSVC), Visual Studio 2022 C++ Build Tools + Windows SDK, and Inno Setup 6.3+ (optional, for installers).

```powershell
git clone https://github.com/5wi5wi/RBU-Rust-Bulk-Uninstaller.git
cd RBU-Rust-Bulk-Uninstaller

cargo build --release
cargo test --workspace
```

Binaries are written to `target\release\rbu-gui.exe` and `target\release\rbu.exe`. To build release packages into `dist\`:

```powershell
.\scripts\package.ps1 -Target x86_64-pc-windows-msvc
.\scripts\build-installer.ps1 -Target x86_64-pc-windows-msvc
```

The `PATH` logic of the installer is plain Pascal in `installer\path_logic.inc`, shared with string-model tests that need [Free Pascal](https://www.freepascal.org/): `fpc -B installer\tests\path_logic_test.pas` followed by `installer\tests\path_logic_test.exe`. `.\scripts\test-installer.ps1 -Installer <setup.exe>` installs, updates and uninstalls silently and checks `PATH` around each step (run it on a disposable account).

---

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
