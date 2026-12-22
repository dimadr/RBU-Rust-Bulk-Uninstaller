//! Done state: the result statistic grid and closing actions.

use super::*;

fn stat(ui: &mut Ui, label: &str, value: usize, tone: Tone) {
    let tokens = *theme::tokens(ui);
    egui::Frame::new()
        .fill(tokens.sunken)
        .stroke(egui::Stroke::new(1.0, tokens.border))
        .corner_radius(6)
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(120.0);
            ui.label(
                RichText::new(value.to_string())
                    .font(egui::FontId::new(18.0, theme::semibold_family()))
                    .color(crate::ui::tone_color(ui, tone)),
            );
            ui.label(RichText::new(label).size(11.0).color(tokens.text_muted));
        });
}

pub(super) fn show(
    ui: &mut Ui,
    wizard: &mut WizardState,
    commands: &Sender<GuiCommand>,
    _elevated: bool,
    dead: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let tokens = *theme::tokens(ui);
    let mut remove_dead = None;
    // Cloned: the opt-in action below mutates the wizard while the report is
    // still being rendered.
    if let Some(report) = wizard.cleanup.clone() {
        let recycled = report
            .results
            .iter()
            .filter(|result| result.status == CleanupStatus::Recycled)
            .count();
        let cleaned = report
            .results
            .iter()
            .filter(|result| result.status == CleanupStatus::Cleaned)
            .count();
        let scheduled = report.scheduled_for_reboot();
        let failed = report
            .results
            .iter()
            .filter(|result| result.status == CleanupStatus::Failed)
            .count();
        section_title(ui, "Cleanup report");
        ui.add_space(6.0);
        ui.columns(4, |columns| {
            stat(&mut columns[0], "Deleted", cleaned, Tone::Success);
            stat(&mut columns[1], "Recycled", recycled, Tone::Success);
            stat(
                &mut columns[2],
                "On reboot",
                scheduled,
                if scheduled > 0 {
                    Tone::Warning
                } else {
                    Tone::Neutral
                },
            );
            stat(
                &mut columns[3],
                "Failed",
                failed,
                if failed > 0 {
                    Tone::Danger
                } else {
                    Tone::Neutral
                },
            );
        });
        if let Some(directory) = &report.backup_directory {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Registry backup: {}", directory.display()))
                        .size(11.0)
                        .color(tokens.text_muted),
                );
                if secondary_button(ui, "Open backup folder")
                    .on_hover_text("Open the backup folder in Explorer")
                    .clicked()
                {
                    let _ = commands.send(GuiCommand::OpenFolder {
                        path: directory.clone(),
                    });
                }
            });
        }
        if report.aborted {
            ui.add_space(6.0);
            notice(
                ui,
                Tone::Danger,
                "Cleanup aborted before deleting candidates. Check the backup directory and permissions.",
            );
        }
        ui.add_space(8.0);
        // Locked leftovers are kept. A delete scheduled for reboot follows
        // whatever sits at a path when the machine restarts, so this build
        // offers no such action; closing the program and cleaning up again is
        // the safe way.
        let locked = wizard.locked_leftovers();
        if !locked.is_empty() {
            ui.add_space(6.0);
            let text = format!(
                "{} leftover(s) are held open by a running process, so they were kept. Close that program and run the cleanup again. Deleting locked files on reboot is disabled in this build.",
                locked.len()
            );
            notice(ui, Tone::Warning, &text);
        }
        if !report.results.is_empty() {
            card(ui, |ui| {
                ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    egui::Grid::new("cleanup-results")
                        .num_columns(3)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            for result in &report.results {
                                badge(
                                    ui,
                                    cleanup_status_label(result.status),
                                    cleanup_status_tone(result.status),
                                    &result.message,
                                );
                                ui.label(
                                    RichText::new(result.kind.label())
                                        .size(11.0)
                                        .color(tokens.text_muted),
                                );
                                ui.label(&result.display);
                                ui.end_row();
                            }
                        });
                });
            });
        }
    } else {
        let succeeded = wizard
            .results
            .iter()
            .filter(|result| {
                matches!(
                    result.status,
                    QueueItemStatus::Succeeded | QueueItemStatus::RebootRequired
                )
            })
            .count();
        let failed = wizard
            .results
            .iter()
            .filter(|result| {
                matches!(
                    result.status,
                    QueueItemStatus::Failed | QueueItemStatus::TimedOut | QueueItemStatus::Skipped
                )
            })
            .count();
        section_title(ui, "Uninstall summary");
        ui.add_space(6.0);
        ui.columns(2, |columns| {
            stat(&mut columns[0], "Succeeded", succeeded, Tone::Success);
            stat(
                &mut columns[1],
                "Failed",
                failed,
                if failed > 0 {
                    Tone::Danger
                } else {
                    Tone::Neutral
                },
            );
        });
        if wizard.aborted {
            ui.add_space(6.0);
            notice(ui, Tone::Warning, "The queue was aborted.");
        }
        let failures: Vec<_> = wizard
            .results
            .iter()
            .filter(|result| {
                matches!(
                    result.status,
                    QueueItemStatus::Failed | QueueItemStatus::TimedOut | QueueItemStatus::Skipped
                )
            })
            .collect();
        if !failures.is_empty() {
            ui.add_space(8.0);
            card(ui, |ui| {
                for result in failures {
                    ui.label(
                        RichText::new(format!(
                            "{}: {}",
                            result.display_name,
                            result.message.as_deref().unwrap_or("failed")
                        ))
                        .size(12.0)
                        .color(tokens.danger),
                    );
                }
            });
        }
    }
    ui.add_space(10.0);
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        if primary_button(ui, "Close").clicked() {
            wizard.close();
        }
        let dead_failed = wizard.dead_registry_failed_ids(dead);
        if !dead_failed.is_empty() {
            let label = dead_action_label(dead_failed.len());
            if secondary_button(ui, label).clicked() {
                wizard.close();
                remove_dead = Some(dead_failed);
            }
        }
    });
    remove_dead
}
