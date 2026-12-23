## [Unreleased]

### Fixed

- *(core,cli,gui)* Resolve case-insensitive search and filters with Unicode case folding instead of ASCII-only lowering
- *(core,cli,gui)* Exit with code `3` when a `.rbul` preset does not resolve completely, in `--dry-run` as well; an ambiguous preset entry is listed by name and blocks automatic execution in the CLI and the GUI
- *(core,cli)* Export the whole report to JSON, provider failures included; CSV keeps the application list and warns about failures it cannot hold
- *(core,win32)* Delete registry keys through handles that follow no symbolic link, refuse a `REG_LINK` inside a tree, and keep registry backups raw
- *(core,win32,cli,gui)* Delete leftover files through handles pinned against parent substitution, recycle them with a real Restorable entry, refuse reparse points, shares and volumes without a Recycle Bin instead of falling back to permanent deletion, and disable deletion on reboot (`--schedule-reboot-delete`)
- *(core,win32)* Start a bare uninstaller name only from the Windows directory or from the folder of the package manager that owns the entry
- *(win32,cli,gui)* Replace the PowerShell portable update with a Rust helper that journals the swap, re-hashes the locked payload, rolls back on failure or interruption, and reports the outcome at the next start
- *(installer)* Add to and remove from `PATH` only the entry the installer itself added, keep the `PATH` value type, and cover the logic with Free Pascal model tests and a silent install/update/uninstall check

## [0.6.2] - 2026-12-23

### ⚡ Performance

- *(gui)* Precompute case-folded search fields, cache compiled `SearchQuery` and non-search candidate sets, replace `HashSet<String>` visible membership with `Vec<bool>` + O(1) id index, and cache folded name sort keys (**18.32x** geometric-mean search speedup across 60 scenarios; 5,000-app active typing frames **5.56x** faster at 1.68 ms)
- *(core)* Replace linear `InstallOwnerIndex` prefix scan with an ancestor-walk `HashMap` (**29.72x** faster at 5,000 apps) and index orphan discovery name/claimed-path matching (**13.05x** faster at 5,000 directories)

### 🐛 Bug Fixes

- *(core,gui)* Fix false-positive `bad` leftover classification on nested `Software\<vendor>\<app>` registry keys (e.g., publisher suffixes like `Inc`), separate `hard_blocked` system paths from risky candidates, and add an explicit `Unlock risky items` toggle with inline block reasons in the Bulk Uninstall Leftovers step

### 🧪 Testing

- *(core,gui)* Add 500/5,000-app Criterion search, frame, startup-owner, and mocked orphan discovery benchmarks alongside cache-invalidation and leftover-classification regression tests

### ⚙️ Miscellaneous Tasks

- *(release)* Bump workspace, Cargo.lock, and installer version to 0.6.2

## [0.6.1] - 2026-12-22

### 🚀 Features

- *(gui)* Add color-coded compact pills across Source, Certificate, and Quiet columns synced with sidebar Sources, Quick Filters, and Your Tags
- *(gui)* Add quick `Tag` submenu (`Safe`, `Bloatware`, `Caution`, `Clear tag`) to the Applications right-click menu and inline tag counts with contextual empty states
- *(gui)* Add 3-state vector Boot column icon (green when enabled, red when disabled) and Theme selector in Settings

### 🐛 Bug Fixes

- *(gui)* Fix single right-click on table rows opening the Inspector drawer and dismissing the context menu
- *(gui)* Fix delayed/half-themed frame when switching Dark and Light modes with atomic frame-start theme application
- *(gui)* Unify all remaining wizard, popover, and modal checkboxes onto RBU's Fluent checkbox and clean up `0 B` unknown-size headers in Bulk Uninstall
- *(gui)* Exclude `Orphaned` folders from the `Invalid uninstallers` quick filter and move the `Orphaned` pill into the `Source` column
- *(gui)* Bound the Preset modal missing-app list inside a scroll area so large `.rbul` imports never clip footer actions
- *(gui,core)* Reject unclosed quotes in pre/post-uninstall hook commands and prevent invalid hook drafts from persisting on Settings close
- *(gui,core)* Silence taskbar flash and completion chime when a queue is manually aborted, deduplicate `SILENT_FLAGS`, and remove unused `QueueAborted` event variant

### 🎨 Styling

- *(gui)* Overhaul Light theme contrast, surface hierarchy, treemap fills, semantic badges, and vibrant status rails

### ⚙️ Miscellaneous Tasks

- *(github)* Add structured Bug Report and Uninstaller Quirk issue templates
- *(release)* Bump workspace, Cargo.lock, and installer version to 0.6.1

## [0.6.0] - 2026-12-22

### 🚀 Features

- *(gui)* Add modern 4-zone Fluent BCU workstation: collapsible filter sidebar, grouped applications table, resizable Disk Footprint treemap with bidirectional hover sync, animated slide-over Inspector with pinned quick actions and split Uninstall CTA, and enriched status bar with live Quiet / Restore Point / Admin pills
- *(gui,core)* Add background non-blocking digital signature verification and bounded folder-size estimation
- *(gui)* Add collapsible grouping by Source, Publisher, Certificate, Install date, and Size, header right-click column chooser, Boot startup-presence column, 3px status rails, and opt-in Classic BCU row tinting
- *(gui)* Add persistent cross-search selection and Fluent Selected Apps popover with Show selected only, per-app deselect, and Clear all
- *(gui)* Add advanced search (Any / Name / Publisher / Path / Registry, Contains / Exact / Regex, Invert) plus local AppTag (Safe, Bloatware, Caution) notes and sidebar filters
- *(gui,core)* Add Force / manual uninstall with explicit confirmation, hard safety blocks for Protected, system, Store/AppX, game-launcher, MSI, and shared/system-root targets, and mandatory `.reg` backups
- *(gui)* Add Target Window crosshair picker and `.lnk` / folder drag-and-drop app matching without auto-uninstall
- *(gui,core,win32)* Add custom portable app folders, loud-first queue ordering, opt-in parallel non-MSI execution with serialized MSI, manual Retry and Terminate Hung controls, pre/post-uninstall hooks, Chromium-aware exit handling and post-exit verification, auto-rescan on close, and taskbar flash / completion chime
- *(core,cli,gui)* Add reusable `.rbul` v1 JSON presets in the GUI (Tools -> Save preset… / Load preset…) and CLI (`rbu uninstall --preset <path> [--dry-run] [--json]`)
- *(gui,win32)* Add default-browser web search dispatch with configurable engine override, three-step first-run onboarding, and Startup Manager animated inline toggle switches with balanced columns

### 🚜 Refactor

- *(gui)* Rework the desktop shell into the modern Fluent 4-zone BCU workstation and refresh the Dark and Light captures for v0.6.0

### 🐛 Bug Fixes

- *(gui)* Fix treemap/table hover synchronization, tooltip flicker, grouped-row allocations, and idle repaint overhead

### 📚 Documentation

- *(docs)* Update README feature reference for v0.6.0

### ⚙️ Miscellaneous Tasks

- *(release)* Bump workspace, Cargo.lock, and installer version to 0.6.0

## [0.5.7] - 2026-12-18

### 🐛 Bug Fixes

- *(gui)* Wrap long paths in export modal so CI runner temp paths never clip

### 🧪 Testing

- *(gui)* Include test_support editable-clip helpers for export modal tests
## [0.5.6] - 2026-12-18

### ⚡ Performance

- Optimize release size, core hot paths, and GUI idle/frame performance

### ⚙️ Miscellaneous Tasks

- *(release)* Prepare v0.5.6
## [0.5.5] - 2026-12-17

### 🚀 Features

- *(gui,win32)* Batch startup mutations, add native export picker with KnownFolder Desktop, and unify modal chrome

### 🐛 Bug Fixes

- *(core,win32,cli)* Fix appdata matching, reboot error handling, process leak, CLI portable update, and shared byte formatting
- *(gui,win32)* Prevent stuck worker states, eliminate startup double-load, validate monitors, and fix select-all/F5/history commits
- *(gui)* Stabilize Source filter popup ID and keep filter pills on row 1

### 🚜 Refactor

- *(core,win32,gui)* Unify GUI updater on WinHTTP and share DiscoveryEngine default builder

### ⚙️ Miscellaneous Tasks

- *(release)* Prepare v0.5.5
## [0.5.2] - 2026-12-15

### 🐛 Bug Fixes

- *(gui)* Make Startup Command column flex on resize and remove unused category_pill
- *(core,win32,cli)* Resolve UTF-8 path panic, HRESULT reboot fallback, regedit, startup scope, and CLI JSON errors
- *(gui)* Decode UTF-16 task XML, harden updater, preserve wizard state, and block export modal shortcuts
- *(gui)* Move history/dead-registry I/O off UI thread, make settings save atomic, and reconcile startup confirm

### ⚙️ Miscellaneous Tasks

- *(release)* Prepare v0.5.2
## [0.5.1] - 2026-12-13

### 🚀 Features

- *(gui)* Unify Startup Manager layout, icons, inspector, and shortcuts with Applications

### ⚙️ Miscellaneous Tasks

- Untrack local config and documentation files
- Restore deny.toml
## [0.5.0] - 2026-12-13

### 🚀 Features

- *(gui)* Persist all wizard options and harden settings flush (closes #2)
## [0.4.0] - 2026-12-11

### 🐛 Bug Fixes

- *(core,win32,cli)* Harden Win32 soundness, path safety, and CLI
- *(core,win32)* Sanitize dead-registry backup paths and request KEY_SET_VALUE on delete_tree

### ⚡ Performance

- *(core,gui,assets)* Cut hotpath allocations, frame scans, and icon size

### 🚜 Refactor

- *(gui)* Polish theme contrast, focus rings, UX, and split monoliths

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.4.0
## [0.3.3] - 2026-12-11

### 🚀 Features

- *(gui,win32,core)* Add table keyboard nav, triage actions, UAC updater handoff, and modal audit
- *(core,gui)* Add persistent uninstall history modal with reclaimed-space summary

### 📚 Documentation

- *(assets)* Replace legacy screenshot with Dark and Light v0.3.2 captures

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.3.3
## [0.3.2] - 2026-12-11

### 🚀 Features

- *(gui)* Redesign Fluent surface hierarchy, titlebar, table layout, and badges

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.3.2
## [0.3.1] - 2026-12-10

### 🚀 Features

- *(core,gui)* Add dead-registry removal, hidden apps tab, copy submenu, and saved window placement
- *(gui)* Redesign startup manager with column sorting, filters, and Fluent styling
- *(core,win32,gui)* Add SHA-256 verified in-app updater for installer and portable builds

### 📚 Documentation

- *(readme)* Embed comparison video and update screenshot and icon

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.3.1
## [0.3.0] - 2026-12-09

### 🚀 Features

- *(core,gui,win32)* Add disk footprint treemap, tools menu, new icon, and UI fixes

### 🐛 Bug Fixes

- *(gui)* Use sort_unstable_by_key in treemap to satisfy clippy

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.3.0
## [0.2.3] - 2026-12-09

### ⚡ Performance

- *(core,win32)* Parallelize registry/msi/orphan scans and cache signatures

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.2.3
## [0.2.2] - 2026-12-08

### 🚀 Features

- *(gui)* Preserve state across admin restart and add startup update checker

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.2.2
## [0.2.1] - 2026-12-08

### 🐛 Bug Fixes

- *(installer)* Enforce Inno Setup 6.3+ via ISPP VER guard in rbu.iss
- *(core,gui)* Handle unelevated quiet MSI failures and auto-rescan after uninstall

### 📚 Documentation

- *(readme)* Rewrite README with BCU Rust rewrite overview, logo, and screenshot

### ⚙️ Miscellaneous Tasks

- *(release)* Bump version to 0.2.1
## [0.2.0] - 2026-12-07

### 🐛 Bug Fixes

- *(installer)* Detect Inno Setup version via --version and bump to 0.2.0
- *(installer)* Enforce Inno Setup 6.3+ via ISPP VER guard in rbu.iss

### ⚡ Performance

- *(core,win32)* Add tracing/benches, parallelize heuristics & AppX, index safety paths
## [0.1.0] - 2026-12-07

### 🚀 Features

- Complete phase 1 discovery engine
- Complete phase 2 heuristics and uninstall queue
- Complete phase 3 leftover scanner and safety engine
- Complete phase 5 native egui desktop gui
- Complete phase 6 release hardening, resources, elevation, packaging, and CI
- *(installer)* Add x64 and ARM64 Inno Setup installers to release workflow

### 🐛 Bug Fixes

- Resolve live smoke-test issues across appx, msi, orphans, heuristics, and startup
- *(ci)* Resolve clippy 1.100 lint, workspace metadata, checkout v5, and untrack local agent files
- *(ci)* Replace remaining chunks_exact calls with as_chunks for rust 1.100 clippy
- *(tests)* Make junk integration tests independent of runner temp paths
- *(ci)* Pass --repo to gh release create
- *(installer)* Prefer real ISCC.exe over Chocolatey shim in version check

### 🚜 Refactor

- Rebrand project, crates, CLI, assets, and docs to RBU - Rust Bulk Uninstaller

### 🎨 Styling

- *(gui)* Add DESIGN.md token system, Windows fonts, and egui UI polish
- *(gui)* Integrating the top bar and a UI improvments
- *(gui)* Modernize rbu-gui with Fluent/Linear tokens, dividers, and ghost controls
- *(gui)* Modernize rbu-gui with Fluent/Linear tokens, dividers, and ghost controls

### ⚙️ Miscellaneous Tasks

- Initial bcu-rs setup, skills, and commands
- Exclude generated graph and tooling from github language stats
- Ignore graphify-out and opencode.json
