//! Review a loaded `.rbul` preset before applying its matched apps to the list.
//! Applying only changes the GUI selection/view; it never starts an uninstall.

use egui::{Align, Context, Id, Layout, RichText};
use rbu_core::{AppEntry, PresetResolution, RbulPreset};

use crate::theme;
use crate::ui::{modal, notice, primary_button, secondary_button, section_title, Tone};

pub const PRESETS_MODAL_ID: &str = "rbu.presets.modal";
pub const PRESETS_MODAL_WIDTH: f32 = 520.0;

#[derive(Debug, Clone, Default)]
pub struct PresetModalState {
    pub open: bool,
    pub loaded: Option<LoadedPreset>,
}

#[derive(Debug, Clone)]
pub struct LoadedPreset {
    pub preset: RbulPreset,
    pub resolution: PresetResolution,
}

#[derive(Debug, Clone, Default)]
pub struct PresetModalOutput {
    pub apply: Option<LoadedPreset>,
}

impl PresetModalState {
    pub fn open_loaded(&mut self, preset: RbulPreset, resolution: PresetResolution) {
        self.open = true;
        self.loaded = Some(LoadedPreset { preset, resolution });
    }

    pub fn close(&mut self) {
        self.open = false;
        self.loaded = None;
    }
}

/// Renders the preset review modal. Returns `apply` only on explicit confirm.
pub fn show(ctx: &Context, state: &mut PresetModalState, apps: &[AppEntry]) -> PresetModalOutput {
    if !state.open {
        return PresetModalOutput::default();
    }
    let dark = ctx.style_of(ctx.theme()).visuals.dark_mode;
    let tokens = *theme::tokens_for(dark);
    let Some(loaded) = state.loaded.as_ref() else {
        state.open = false;
        return PresetModalOutput::default();
    };
    let mut apply = false;
    let mut cancel = false;
    let preset = &loaded.preset;
    let resolution = &loaded.resolution;
    let matched_names: Vec<String> = {
        let mut seen = std::collections::BTreeSet::new();
        resolution
            .selected
            .iter()
            .filter(|index| seen.insert(**index))
            .filter_map(|index| apps.get(*index).map(|app| app.display_name.clone()))
            .collect()
    };
    let has_matches = !resolution.selected.is_empty();
    // An entry that fits several installed apps selects none of them. Picking
    // one for the user would be a guess about what to uninstall, so the
    // preset has to be made explicit first.
    let ambiguous = !resolution.ambiguous.is_empty();

    let keys = modal::show_with_keys(
        ctx,
        Id::new(PRESETS_MODAL_ID),
        "Load preset",
        PRESETS_MODAL_WIDTH,
        false,
        false,
        |_| {},
        |ui| {
            if let Some(name) = preset
                .name
                .as_deref()
                .map(str::trim)
                .filter(|name| !name.is_empty())
            {
                ui.label(RichText::new(name).size(12.0).color(tokens.text_muted));
                ui.add_space(6.0);
            }
            ui.label(
                RichText::new(format!(
                    "{} app reference(s) in preset \u{00b7} {} matched installed app(s)",
                    preset.apps.len(),
                    resolution.selected.len()
                ))
                .size(12.0)
                .color(tokens.text),
            );
            ui.add_space(8.0);
            if has_matches {
                section_title(ui, "Matched apps");
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .max_height(170.0)
                    .show(ui, |ui| {
                        for name in &matched_names {
                            ui.label(RichText::new(name).size(12.0).color(tokens.text));
                        }
                    });
            } else {
                notice(
                    ui,
                    Tone::Warning,
                    "No installed apps match this preset. Nothing will be selected.",
                );
            }
            if !resolution.missing.is_empty() {
                ui.add_space(8.0);
                section_title(ui, "Missing from this PC");
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("preset-missing-apps")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for name in &resolution.missing {
                            ui.label(RichText::new(name).size(11.5).color(tokens.warning));
                        }
                    });
            }
            if ambiguous {
                ui.add_space(8.0);
                section_title(ui, "Ambiguous \u{2014} name the app exactly");
                ui.add_space(4.0);
                for entry in &resolution.ambiguous {
                    let candidates: Vec<String> = entry
                        .candidates
                        .iter()
                        .filter_map(|index| apps.get(*index))
                        .map(|app| format!("{} [{}]", app.display_name, app.id))
                        .collect();
                    ui.label(
                        RichText::new(format!(
                            "{} matches several installed apps: {}",
                            entry.reference,
                            candidates.join(", ")
                        ))
                        .size(11.5)
                        .color(tokens.warning),
                    );
                }
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new(
                    "Applying selects the matched apps and updates view filters. It never starts an uninstall.",
                )
                .size(11.0)
                .color(tokens.text_faint),
            );
            modal::footer(ui, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let can_apply = has_matches && !ambiguous;
                    let apply_button = ui
                        .add_enabled_ui(can_apply, |ui| primary_button(ui, "Apply preset"))
                        .inner;
                    let apply_button = if ambiguous {
                        apply_button.on_disabled_hover_text(
                            "Some preset entries match more than one installed app. Use their exact application ids.",
                        )
                    } else if !has_matches {
                        apply_button
                            .on_disabled_hover_text("No installed apps match this preset")
                    } else {
                        apply_button
                    };
                    if apply_button.clicked() {
                        apply = true;
                    }
                    if secondary_button(ui, "Cancel").clicked() {
                        cancel = true;
                    }
                });
            });
        },
    );

    if keys.close_requested {
        cancel = true;
    }
    if cancel {
        state.close();
        return PresetModalOutput::default();
    }
    if apply {
        let applied = state.loaded.clone();
        state.close();
        return PresetModalOutput { apply: applied };
    }
    PresetModalOutput::default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{paint, texts, THEMES};
    use rbu_core::{AppSource, PresetApp, PresetFilters};

    fn app(name: &str) -> AppEntry {
        AppEntry::new(name, name, AppSource::Registry)
    }

    fn loaded() -> LoadedPreset {
        LoadedPreset {
            preset: RbulPreset {
                version: 1,
                name: Some("My preset".into()),
                filters: PresetFilters::default(),
                apps: vec![
                    PresetApp {
                        id: "alpha".into(),
                        name: "Alpha".into(),
                        publisher: None,
                        source: None,
                    },
                    PresetApp {
                        id: "missing".into(),
                        name: "Missing App".into(),
                        publisher: None,
                        source: None,
                    },
                ],
            },
            resolution: PresetResolution {
                explicit: vec![0],
                matched: Vec::new(),
                missing: vec!["Missing App".into()],
                ambiguous: Vec::new(),
                selected: vec![0],
            },
        }
    }

    #[test]
    fn an_ambiguous_preset_is_shown_and_cannot_be_applied() {
        for theme in THEMES {
            let apps = vec![app("Alpha"), app("Beta")];
            let mut loaded = loaded();
            loaded.resolution = PresetResolution {
                explicit: Vec::new(),
                matched: Vec::new(),
                missing: Vec::new(),
                ambiguous: vec![rbu_core::PresetAmbiguity {
                    reference: "Shared".into(),
                    candidates: vec![0, 1],
                }],
                selected: vec![0],
            };
            let mut state = PresetModalState {
                open: true,
                loaded: Some(loaded),
            };
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(960.0, 720.0),
                )),
                ..Default::default()
            };
            let mut out = PresetModalOutput::default();
            let ctx = Context::default();
            crate::theme::install_fonts(&ctx);
            let _ = ctx.run_ui(input, |ui| {
                out = show(ui.ctx(), &mut state, &apps);
            });
            assert!(out.apply.is_none(), "an ambiguous preset cannot be applied");
            assert!(state.open);
            let shapes = paint(960.0, 720.0, theme, |ui| {
                let _ = show(ui.ctx(), &mut state, &apps);
            });
            let labels: Vec<String> = texts(&shapes).into_iter().map(|(text, _)| text).collect();
            let shown = labels.join(" ");
            assert!(shown.contains("Ambiguous"), "{theme:?}: {shown}");
            assert!(
                shown.contains("Shared matches several installed apps"),
                "{shown}"
            );
            assert!(
                shown.contains("Alpha [Alpha]") && shown.contains("Beta [Beta]"),
                "{shown}"
            );
        }
    }

    #[test]
    fn preset_modal_lists_matches_and_missing_apps_in_both_themes() {
        for theme in THEMES {
            let apps = vec![app("Alpha")];
            let mut state = PresetModalState {
                open: true,
                loaded: Some(loaded()),
            };
            let shapes = paint(960.0, 720.0, theme, |ui| {
                let _ = show(ui.ctx(), &mut state, &apps);
            });
            let labels: Vec<String> = texts(&shapes).into_iter().map(|(text, _)| text).collect();
            for expected in [
                "Load preset",
                "My preset",
                "Alpha",
                "Missing App",
                "Apply preset",
                "Cancel",
            ] {
                assert!(
                    labels.iter().any(|label| label.contains(expected)),
                    "{theme:?}: missing {expected:?} in {labels:?}"
                );
            }
        }
    }

    #[test]
    fn applying_is_explicit_and_reports_the_preset() {
        let ctx = Context::default();
        crate::theme::install_fonts(&ctx);
        let apps = vec![app("Alpha")];
        let mut state = PresetModalState {
            open: true,
            loaded: Some(loaded()),
        };
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(960.0, 720.0),
            )),
            ..Default::default()
        };
        let mut out = PresetModalOutput::default();
        let _ = ctx.run_ui(input, |ui| {
            out = show(ui.ctx(), &mut state, &apps);
        });
        assert!(out.apply.is_none(), "opening the modal must not apply");
        assert!(state.open);
    }

    #[test]
    fn preset_modal_with_many_missing_apps_keeps_footer_inside_viewport() {
        use crate::test_support::{paint, texts, THEMES};

        for theme in THEMES {
            let apps = vec![app("Alpha")];
            let mut state = PresetModalState {
                open: true,
                loaded: Some(loaded()),
            };
            state
                .loaded
                .as_mut()
                .expect("loaded preset")
                .resolution
                .missing = (0..60)
                .map(|index| format!("Missing Application With A Long Vendor Name {index:02}"))
                .collect();
            let shapes = paint(960.0, 600.0, theme, |ui| {
                let _ = show(ui.ctx(), &mut state, &apps);
            });
            let labels = texts(&shapes);
            for expected in ["Apply preset", "Cancel"] {
                let (_, rect) = labels
                    .iter()
                    .find(|(text, _)| text == expected)
                    .unwrap_or_else(|| panic!("{theme:?}: missing footer button {expected:?}"));
                assert!(
                    rect.left() >= 0.0
                        && rect.top() >= 0.0
                        && rect.right() <= 960.0
                        && rect.bottom() <= 600.0,
                    "{theme:?}: {expected} escaped the viewport: {rect:?}"
                );
            }
        }
    }
}
