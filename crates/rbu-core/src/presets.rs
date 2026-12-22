//! Reusable `.rbul` JSON presets.
//!
//! Presets contain only app references and matching filters. They can never
//! carry hook commands, arbitrary command lines, or executable paths, and
//! resolving one never modifies the machine.

use serde::{Deserialize, Serialize};

use crate::model::{AppEntry, AppSource, InstallerType};

pub const RBUL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbulPreset {
    pub version: u32,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub filters: PresetFilters,
    #[serde(default)]
    pub apps: Vec<PresetApp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetFilters {
    #[serde(default)]
    pub ids: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub publishers: Vec<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub installer_types: Vec<String>,
}

impl PresetFilters {
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
            && self.names.is_empty()
            && self.publishers.is_empty()
            && self.sources.is_empty()
            && self.installer_types.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresetApp {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresetResolution {
    /// Indices into the supplied app list matched by explicit references.
    pub explicit: Vec<usize>,
    /// Indices matched by `PresetFilters` when no explicit apps are present.
    pub matched: Vec<usize>,
    /// Explicit references that no installed app matched.
    pub missing: Vec<String>,
    /// Explicit references that match more than one installed app. They are
    /// never selected: choosing one of several identically named installations
    /// would depend on list order, so the preset has to name an explicit id.
    pub ambiguous: Vec<PresetAmbiguity>,
    /// Final selection: explicit matches followed by filter matches, deduped.
    pub selected: Vec<usize>,
}

/// An explicit preset reference that fits more than one installed app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresetAmbiguity {
    /// The reference as written in the preset: its name, or its id when nameless.
    pub reference: String,
    /// Indices into the supplied app list that all match the reference.
    pub candidates: Vec<usize>,
}

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn normalized_source(source: AppSource) -> &'static str {
    match source {
        AppSource::Registry => "registry",
        AppSource::Msi => "msi",
        AppSource::AppX => "appx",
        AppSource::Winget => "winget",
        AppSource::Scoop => "scoop",
        AppSource::Chocolatey => "chocolatey",
        AppSource::Steam => "steam",
        AppSource::Epic => "epic",
        AppSource::Gog => "gog",
        AppSource::Ea => "ea",
        AppSource::Ubisoft => "ubisoft",
        AppSource::Orphaned => "orphaned",
    }
}

fn normalized_installer_type(installer_type: InstallerType) -> &'static str {
    match installer_type {
        InstallerType::Msi => "msi",
        InstallerType::InnoSetup => "innosetup",
        InstallerType::Nsis => "nsis",
        InstallerType::InstallShield => "installshield",
        InstallerType::Squirrel => "squirrel",
        InstallerType::Burn => "burn",
        InstallerType::AppX => "appx",
        InstallerType::Steam => "steam",
        InstallerType::Scoop => "scoop",
        InstallerType::Chocolatey => "chocolatey",
        InstallerType::Winget => "winget",
        InstallerType::Portable => "portable",
        InstallerType::Unknown => "unknown",
    }
}

fn source_matches(expected: &str, app: &AppEntry) -> bool {
    let wanted = compact(expected);
    wanted == compact(normalized_source(app.source))
        || wanted == compact(&format!("{:?}", app.source))
        || (wanted == "store" && matches!(app.source, AppSource::AppX))
}

fn matches_filters(filters: &PresetFilters, app: &AppEntry) -> bool {
    if filters.is_empty() {
        return false;
    }
    let ids_ok = filters.ids.is_empty()
        || filters
            .ids
            .iter()
            .any(|id| id.trim().eq_ignore_ascii_case(app.id.trim()));
    let names_ok = filters.names.is_empty()
        || filters.names.iter().any(|name| {
            let wanted = compact(name);
            !wanted.is_empty() && compact(&app.display_name).contains(&wanted)
        });
    let publishers_ok = filters.publishers.is_empty()
        || filters.publishers.iter().any(|publisher| {
            let wanted = compact(publisher);
            !wanted.is_empty()
                && app
                    .publisher
                    .as_deref()
                    .is_some_and(|actual| compact(actual).contains(&wanted))
        });
    let sources_ok = filters.sources.is_empty()
        || filters
            .sources
            .iter()
            .any(|source| source_matches(source, app));
    let installer_ok = filters.installer_types.is_empty()
        || filters.installer_types.iter().any(|installer| {
            let wanted = compact(installer);
            wanted == compact(normalized_installer_type(app.installer_type))
                || wanted == compact(&format!("{:?}", app.installer_type))
        });
    ids_ok && names_ok && publishers_ok && sources_ok && installer_ok
}

fn explicit_matches(reference: &PresetApp, app: &AppEntry) -> bool {
    if !reference.id.trim().is_empty() {
        if reference.id == app.id {
            return true;
        }
        if reference.id.eq_ignore_ascii_case(&app.id) {
            return true;
        }
    }
    if compact(&reference.name).is_empty() || compact(&reference.name) != compact(&app.display_name)
    {
        return false;
    }
    if let Some(publisher) = reference.publisher.as_deref() {
        let wanted = compact(publisher);
        if !wanted.is_empty()
            && !app
                .publisher
                .as_deref()
                .is_some_and(|actual| compact(actual) == wanted)
        {
            return false;
        }
    }
    if let Some(source) = reference.source.as_deref() {
        if !source.trim().is_empty() && !source_matches(source, app) {
            return false;
        }
    }
    true
}

/// Indices of every app `matches` accepts, or `None` when there is no match.
fn matching(apps: &[AppEntry], matches: impl Fn(&AppEntry) -> bool) -> Option<Vec<usize>> {
    let found: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, app)| matches(app))
        .map(|(index, _)| index)
        .collect();
    (!found.is_empty()).then_some(found)
}

/// Resolve explicit app references and filter rules against installed apps.
///
/// Explicit refs match by stable id first, then by normalized name plus any
/// supplied publisher/source. A reference that fits more than one installed app
/// is reported as ambiguous and never selected: the choice would otherwise
/// depend on list order. Filter-derived matches only contribute when there are
/// no explicit apps. Missing refs are reported; nothing is deleted or run.
pub fn resolve_preset(preset: &RbulPreset, apps: &[AppEntry]) -> PresetResolution {
    let mut resolution = PresetResolution::default();
    if !preset.apps.is_empty() {
        for reference in &preset.apps {
            let found = matching(apps, |app| app.id == reference.id)
                .or_else(|| matching(apps, |app| app.id.eq_ignore_ascii_case(&reference.id)))
                .or_else(|| matching(apps, |app| explicit_matches(reference, app)));
            let label = || {
                if reference.name.trim().is_empty() {
                    reference.id.clone()
                } else {
                    reference.name.clone()
                }
            };
            match found {
                Some(found) if found.len() == 1 => {
                    if !resolution.explicit.contains(&found[0]) {
                        resolution.explicit.push(found[0]);
                    }
                }
                Some(candidates) => resolution.ambiguous.push(PresetAmbiguity {
                    reference: label(),
                    candidates,
                }),
                None => resolution.missing.push(label()),
            }
        }
        resolution.selected = resolution.explicit.clone();
        return resolution;
    }

    if !preset.filters.is_empty() {
        resolution.matched = apps
            .iter()
            .enumerate()
            .filter(|(_, app)| matches_filters(&preset.filters, app))
            .map(|(index, _)| index)
            .collect();
        resolution.selected = resolution.matched.clone();
    }
    resolution
}

/// Parse JSON v1 `.rbul` content. Newer, older, and malformed files are
/// rejected with a clear error. Unknown fields are ignored by serde and never
/// executed.
pub fn parse_preset_json(input: &str) -> Result<RbulPreset, String> {
    let value: serde_json::Value =
        serde_json::from_str(input).map_err(|error| format!("Invalid .rbul JSON: {error}"))?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "Preset is missing a numeric version".to_string())?;
    if version != u64::from(RBUL_VERSION) {
        return Err(format!(
            "Unsupported .rbul preset version {version}; this build supports version {RBUL_VERSION}"
        ));
    }
    serde_json::from_value::<RbulPreset>(value)
        .map_err(|error| format!("Invalid .rbul preset: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppSource;

    fn app(id: &str, name: &str, publisher: &str, source: AppSource) -> AppEntry {
        let mut app = AppEntry::new(id, name, source);
        app.publisher = Some(publisher.into());
        app
    }

    fn apps() -> Vec<AppEntry> {
        vec![
            app(
                "adobe-reader",
                "Adobe Acrobat Reader",
                "Adobe Inc.",
                AppSource::Registry,
            ),
            app(
                "steam-game",
                "Example Game",
                "Example Studio",
                AppSource::Steam,
            ),
            app("contoso-tool", "Contoso Tool", "Contoso", AppSource::Msi),
        ]
    }

    #[test]
    fn roundtrip_and_strict_json_version() {
        let preset = RbulPreset {
            version: 1,
            name: Some("My preset".into()),
            filters: PresetFilters::default(),
            apps: vec![PresetApp {
                id: "adobe-reader".into(),
                name: "Adobe Acrobat Reader".into(),
                publisher: Some("Adobe Inc.".into()),
                source: Some("registry".into()),
            }],
        };
        let json = serde_json::to_string(&preset).unwrap();
        assert_eq!(parse_preset_json(&json).unwrap(), preset);
        assert!(parse_preset_json(r#"{"version":2}"#).is_err());
        assert!(parse_preset_json(r#"{"version":0}"#).is_err());
        assert!(parse_preset_json(r#"{"version":1,"hooks":{"pre":"calc"}}"#).is_ok());
        let value = serde_json::to_value(&preset).unwrap();
        assert!(value.get("hooks").is_none());
        assert!(value.get("commands").is_none());
    }

    #[test]
    fn explicit_apps_match_by_id_then_fallback_and_report_missing() {
        let preset = RbulPreset {
            version: 1,
            name: None,
            filters: PresetFilters::default(),
            apps: vec![
                PresetApp {
                    id: "adobe-reader".into(),
                    name: "Wrong old name".into(),
                    publisher: None,
                    source: None,
                },
                PresetApp {
                    id: "old-id".into(),
                    name: "  contoso   tool ".into(),
                    publisher: Some("Contoso".into()),
                    source: Some("msi".into()),
                },
                PresetApp {
                    id: "gone".into(),
                    name: "Gone App".into(),
                    publisher: None,
                    source: None,
                },
            ],
        };
        let resolution = resolve_preset(&preset, &apps());
        assert_eq!(resolution.explicit, vec![0, 2]);
        assert_eq!(resolution.selected, vec![0, 2]);
        assert_eq!(resolution.missing, vec!["Gone App".to_string()]);
        assert!(resolution.matched.is_empty());
    }

    #[test]
    fn filters_resolve_with_and_across_fields_and_or_within_lists() {
        let preset = RbulPreset {
            version: 1,
            name: None,
            filters: PresetFilters {
                names: vec!["example".into(), "contoso".into()],
                sources: vec!["steam".into(), "msi".into()],
                ..PresetFilters::default()
            },
            apps: Vec::new(),
        };
        let resolution = resolve_preset(&preset, &apps());
        assert_eq!(resolution.matched, vec![1, 2]);
        assert_eq!(resolution.selected, vec![1, 2]);
        assert!(resolution.missing.is_empty());
    }

    #[test]
    fn fallback_requires_matching_publisher_and_source_when_supplied() {
        let preset = RbulPreset {
            version: 1,
            name: None,
            filters: PresetFilters::default(),
            apps: vec![PresetApp {
                id: "old".into(),
                name: "Example Game".into(),
                publisher: Some("Wrong Studio".into()),
                source: Some("steam".into()),
            }],
        };
        assert_eq!(
            resolve_preset(&preset, &apps()).selected,
            Vec::<usize>::new()
        );
        assert_eq!(resolve_preset(&preset, &apps()).missing.len(), 1);
    }

    fn demo(id: &str, publisher: &str) -> AppEntry {
        app(id, "Demo", publisher, AppSource::Registry)
    }

    #[test]
    fn an_ambiguous_name_fallback_is_reported_and_never_selected_in_either_order() {
        let preset = RbulPreset {
            version: 1,
            name: None,
            filters: PresetFilters::default(),
            apps: vec![PresetApp {
                id: "old".into(),
                name: "Demo".into(),
                publisher: None,
                source: None,
            }],
        };
        // Reversing the list must not change the outcome: neither app is chosen.
        for list in [
            vec![demo("one", "Vendor"), demo("two", "Vendor")],
            vec![demo("two", "Vendor"), demo("one", "Vendor")],
        ] {
            let resolution = resolve_preset(&preset, &list);
            assert!(resolution.selected.is_empty(), "{:?}", resolution.selected);
            assert!(resolution.explicit.is_empty());
            assert!(resolution.missing.is_empty());
            assert_eq!(resolution.ambiguous.len(), 1);
            assert_eq!(resolution.ambiguous[0].reference, "Demo");
            let mut ids: Vec<&str> = resolution.ambiguous[0]
                .candidates
                .iter()
                .map(|&index| list[index].id.as_str())
                .collect();
            ids.sort_unstable();
            assert_eq!(ids, ["one", "two"]);
        }
    }

    #[test]
    fn an_exact_id_wins_over_same_named_apps_and_a_unique_fallback_still_selects() {
        let list = [demo("one", "Vendor"), demo("two", "Other")];
        let reference = |id: &str, publisher: Option<&str>| RbulPreset {
            version: 1,
            name: None,
            filters: PresetFilters::default(),
            apps: vec![PresetApp {
                id: id.into(),
                name: "Demo".into(),
                publisher: publisher.map(str::to_owned),
                source: None,
            }],
        };

        let by_id = resolve_preset(&reference("two", None), &list);
        assert_eq!(by_id.selected, [1]);
        assert!(by_id.ambiguous.is_empty());

        // Publisher narrows the fallback to one installation.
        let unique = resolve_preset(&reference("old", Some("Other")), &list);
        assert_eq!(unique.selected, [1]);
        assert!(unique.ambiguous.is_empty());
    }

    #[test]
    fn an_ambiguous_reference_is_not_missing_and_does_not_hide_other_references() {
        let list = [
            demo("one", "Vendor"),
            demo("two", "Vendor"),
            app("three", "Other", "X", AppSource::Registry),
        ];
        let preset = RbulPreset {
            version: 1,
            name: None,
            filters: PresetFilters::default(),
            apps: vec![
                PresetApp {
                    id: "old".into(),
                    name: "Demo".into(),
                    publisher: None,
                    source: None,
                },
                PresetApp {
                    id: "three".into(),
                    name: "Other".into(),
                    publisher: None,
                    source: None,
                },
                PresetApp {
                    id: "gone".into(),
                    name: "Gone".into(),
                    publisher: None,
                    source: None,
                },
            ],
        };
        let resolution = resolve_preset(&preset, &list);
        assert_eq!(resolution.selected, [2]);
        assert_eq!(resolution.missing, ["Gone"]);
        assert_eq!(resolution.ambiguous.len(), 1);
    }
}
