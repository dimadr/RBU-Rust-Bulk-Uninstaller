#![forbid(unsafe_code)]

//! Native desktop frontend for Rust Bulk Uninstaller.

pub mod app;
pub mod persist;
pub mod state;
#[cfg(test)]
pub(crate) mod test_support;
pub mod theme;
pub mod ui;
mod update;
pub mod worker;

pub use app::RbuApp;

/// Opt-in tracing: silent unless `RUST_LOG` is set.
fn init_tracing() {
    let Some(raw) = std::env::var("RUST_LOG").ok() else {
        return;
    };
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::prelude::*;

    let mut filter = Targets::new().with_default(LevelFilter::ERROR);
    for directive in raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        if let Ok(level) = directive.parse::<LevelFilter>() {
            filter = filter.with_default(level);
        } else if let Ok(parsed) = directive.parse::<Targets>() {
            filter.extend(parsed);
        }
    }
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE),
        )
        .with(filter)
        .try_init();
}

pub fn run() -> eframe::Result {
    init_tracing();
    // A portable update is finished by a helper once this process is gone; an
    // unfinished one is handed back to a helper before the window opens.
    let note = match rbu_win32::portable_swap_startup() {
        Ok(rbu_win32::Startup::Helper) => return Ok(()),
        Ok(rbu_win32::Startup::Resume(message)) => {
            eprintln!("{message}");
            return Ok(());
        }
        Ok(rbu_win32::Startup::Blocked(message)) => Some(message),
        Ok(rbu_win32::Startup::Nothing) => None,
        Err(error) => Some(format!(
            "Could not check for an interrupted update: {error}"
        )),
    };
    if let Some(note) = note {
        update::stash_swap_note(format!("Warning: {note}"));
    }
    if let Some(result) = rbu_win32::take_swap_result() {
        update::stash_swap_note(format!("Portable update: {}", result.message));
    }
    rbu_win32::cleanup_stale_update_temp();
    rbu_win32::cleanup_stale_machine_swaps();
    let restore = state::restart::restore_path_from_args(std::env::args_os().skip(1))
        .and_then(|path| state::restart::load_once(&path));
    // The window is created before the engine worker exists, so its placement is
    // read here and applied to the viewport builder. The rest of the saved UI
    // state is read here too and handed to `RbuApp`, so the first frame already
    // shows the user's choices instead of waiting for the worker thread.
    let saved = state::settings::load_state(&state::settings::state_path()).state;
    let window = saved
        .window
        .and_then(state::settings::WindowPlacement::sanitized);
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/rbu-256.png"))
        .expect("bundled app icon is valid PNG");
    let size = window.map_or([1280.0, 800.0], |window| [window.width, window.height]);
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size(size)
        .with_min_inner_size([960.0, 600.0])
        .with_maximized(window.is_some_and(|window| window.maximized))
        .with_decorations(false)
        .with_icon(icon);
    if let Some(window) = window {
        viewport = viewport.with_position([window.x, window.y]);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "RBU - Rust Bulk Uninstaller",
        options,
        Box::new(move |cc| Ok(Box::new(RbuApp::new(cc, restore, window, saved)))),
    )
}
