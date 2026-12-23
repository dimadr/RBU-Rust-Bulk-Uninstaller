use std::cmp::Ordering;

use rbu_core::ports::FileSystem;
use rbu_core::util::{fold_case, format_bytes};
use rbu_core::{AppEntry, CertificateStatus, DiscoveryReport};

use crate::cli::{ListArgs, SortField};
use crate::commands::{installer_name, source_name};
use crate::context::Context;
use crate::exit::{CommandError, ExitStatus};
use crate::output;

pub fn run(args: ListArgs, context: &Context) -> Result<ExitStatus, CommandError> {
    // Filtering by signature status is only honest when verification ran, and
    // failing before discovery keeps the usage error cheap and deterministic.
    if args.unsigned_only && !context.verifies_signatures() {
        return Err(CommandError::usage(
            "--unsigned-only requires --verify-signatures (without it every signature stays unchecked)",
        ));
    }

    let report = context.discovery().discover();
    for failure in &report.failures {
        eprintln!("warning: {}: {}", failure.provider, failure.message);
    }

    let query = fold_case(args.filter.as_deref().unwrap_or_default());
    let fs = context.fs.as_ref();
    let mut apps: Vec<_> = report
        .apps
        .into_iter()
        .filter(|app| keep_app(app, &args, fs, &query))
        .collect();

    if let Some(field) = args.sort {
        sort_apps(&mut apps, field, args.desc);
    }

    if args.json {
        return output::print_json(
            &DiscoveryReport {
                apps,
                failures: report.failures,
            },
            true,
        )
        .map(|()| ExitStatus::Success);
    }

    let mut text = String::from("ID\tNAME\tVERSION\tSOURCE\tINSTALLER\tSIZE\n");
    for app in &apps {
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            output::cell(&app.id),
            output::cell(&app.display_name),
            output::cell(output::optional(app.version.as_deref())),
            source_name(app.source),
            installer_name(app.installer_type),
            app.estimated_size_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "-".into()),
        ));
    }
    text.push_str(&format!(
        "\n{} application(s), {} provider failure(s)\n",
        apps.len(),
        report.failures.len()
    ));
    output::print_text(&text).map(|()| ExitStatus::Success)
}

/// Decide whether one discovered app survives the filters. `query` is the
/// user's filter, already case-folded; names are folded the same way, so a
//  match does not depend on the alphabet's capital forms.
fn keep_app(app: &AppEntry, args: &ListArgs, fs: &dyn FileSystem, query: &str) -> bool {
    if !args.all && app.is_system_component {
        return false;
    }
    if args.source.is_some_and(|source| app.source != source) {
        return false;
    }
    if args.dead_only && !rbu_core::is_dead_registry_entry(app, fs) {
        return false;
    }
    if args.unsigned_only && app.certificate_status != CertificateStatus::Unsigned {
        return false;
    }
    query.is_empty()
        || fold_case(&app.id).contains(query)
        || fold_case(&app.display_name).contains(query)
        || app
            .publisher
            .as_deref()
            .is_some_and(|publisher| fold_case(publisher).contains(query))
}

/// Order the filtered list. Entries missing the sort field always sort last,
/// in both directions, so `--desc` never promotes unknown data to the top.
fn sort_apps(apps: &mut [AppEntry], field: SortField, desc: bool) {
    apps.sort_by(|left, right| {
        let ordering = match field {
            SortField::Name => text_order(left.display_name.as_str(), &right.display_name, desc),
            SortField::Publisher => match (left.publisher.as_deref(), right.publisher.as_deref()) {
                (Some(left), Some(right)) => text_order(left, right, desc),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            },
            SortField::Size => {
                option_order(left.estimated_size_bytes, right.estimated_size_bytes, desc)
            }
            SortField::Date => option_order(left.install_date, right.install_date, desc),
        };
        ordering.then_with(|| left.id.cmp(&right.id))
    });
}

/// Case-insensitive text order with ascending id as the stable tiebreak.
fn text_order(left: &str, right: &str, desc: bool) -> Ordering {
    let ordering = left.to_lowercase().cmp(&right.to_lowercase());
    if desc {
        ordering.reverse()
    } else {
        ordering
    }
}

/// Compare optional keys; a missing key is always ordered last.
fn option_order<T: Ord>(left: Option<T>, right: Option<T>, desc: bool) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => {
            if desc {
                right.cmp(&left)
            } else {
                left.cmp(&right)
            }
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use super::{keep_app, option_order, sort_apps};
    use crate::cli::{ListArgs, SortField};
    use rbu_core::ports::FileSystem;
    use rbu_core::util::fold_case;
    use rbu_core::util::format_bytes;
    use rbu_core::{
        AppEntry, AppSource, CertificateStatus, DirEntryInfo, RegistryHive, RegistryKey,
        RegistryView,
    };
    use std::io;
    use std::path::Path;

    fn app(id: &str, name: &str) -> AppEntry {
        AppEntry::new(id, name, AppSource::Registry)
    }

    fn ids(apps: &[AppEntry]) -> Vec<&str> {
        apps.iter().map(|app| app.id.as_str()).collect()
    }

    fn args() -> ListArgs {
        ListArgs {
            source: None,
            filter: None,
            all: false,
            dead_only: false,
            unsigned_only: false,
            sort: None,
            desc: false,
            json: false,
        }
    }

    /// Every path is missing, which is what a deleted uninstaller looks like.
    struct MissingFileSystem;

    impl FileSystem for MissingFileSystem {
        fn read_dir(&self, _path: &Path) -> io::Result<Vec<DirEntryInfo>> {
            Ok(Vec::new())
        }

        fn read_to_string(&self, _path: &Path) -> io::Result<String> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }

        fn read_prefix(&self, _path: &Path, _limit: usize) -> io::Result<Vec<u8>> {
            Err(io::Error::from(io::ErrorKind::NotFound))
        }

        fn exists(&self, _path: &Path) -> bool {
            false
        }

        fn is_dir(&self, _path: &Path) -> bool {
            false
        }

        fn file_size(&self, _path: &Path) -> Option<u64> {
            None
        }

        fn is_reparse_point(&self, _path: &Path) -> bool {
            false
        }

        fn canonicalize(&self, path: &Path) -> io::Result<std::path::PathBuf> {
            Ok(path.to_path_buf())
        }
    }

    fn registry_key() -> RegistryKey {
        RegistryKey::new(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Dead",
        )
    }

    #[test]
    fn a_filter_matches_in_any_case_in_any_alphabet() {
        let greek = app("sisyphos", "ΣΊΣΥΦΟΣ Editors");
        let cyrillic = app("demo", "Пример приложения");
        let german = app("strasse", "Straße Tools");
        let turkish = app("diyar", "Diyarbakır SDK");
        for (app, query) in [
            (&greek, "σίσυφος"),
            (&greek, "ΣΊΣΥΦΟΣ"),
            (&greek, "ΊΣΥΦΟΣ edi"),
            (&cyrillic, "ПРИМЕР"),
            (&cyrillic, "приложЕНИЯ"),
            (&german, "STRAßE"),
            (&german, "straße TOOLS"),
            (&turkish, "DIYARBAKıR"),
        ] {
            assert!(
                keep_app(app, &args(), &MissingFileSystem, &fold_case(query)),
                "{query:?} must find {}",
                app.display_name
            );
        }
        assert!(!keep_app(&cyrillic, &args(), &MissingFileSystem, "примера"));
        assert!(!keep_app(&greek, &args(), &MissingFileSystem, "editors 2"));
        // Folding is Unicode's default one, not Turkic: accents stay and the
        // dotless ı is not the dotted i.
        assert!(!keep_app(&greek, &args(), &MissingFileSystem, "σισυφος"));
        assert!(!keep_app(
            &turkish,
            &args(),
            &MissingFileSystem,
            "diyarbakir"
        ));
    }

    #[test]
    fn dead_only_keeps_registry_entries_with_a_missing_uninstaller() {
        let mut dead = app("dead", "Dead");
        dead.registry_key = Some(registry_key());
        dead.uninstall_string = Some(r"C:\Apps\Gone\uninstall.exe /S".into());

        let alive = app("alive", "Alive");
        let options = ListArgs {
            dead_only: true,
            ..args()
        };
        assert!(keep_app(&dead, &options, &MissingFileSystem, ""));
        assert!(!keep_app(&alive, &options, &MissingFileSystem, ""));
    }

    #[test]
    fn unsigned_only_keeps_only_unsigned_apps() {
        let mut unsigned = app("unsigned", "Unsigned");
        unsigned.certificate_status = CertificateStatus::Unsigned;
        let mut invalid = app("invalid", "Invalid");
        invalid.certificate_status = CertificateStatus::Invalid;

        let options = ListArgs {
            unsigned_only: true,
            ..args()
        };
        assert!(keep_app(&unsigned, &options, &MissingFileSystem, ""));
        assert!(
            !keep_app(&invalid, &options, &MissingFileSystem, ""),
            "the GUI filter is exactly CertificateStatus::Unsigned"
        );
    }

    #[test]
    fn the_text_filter_matches_id_name_and_publisher() {
        let mut publisher = app("id-1", "Name");
        publisher.publisher = Some("Acme".into());
        assert!(keep_app(&publisher, &args(), &MissingFileSystem, "acme"));
        assert!(keep_app(&publisher, &args(), &MissingFileSystem, "id-1"));
        assert!(keep_app(&publisher, &args(), &MissingFileSystem, "name"));
        assert!(!keep_app(&publisher, &args(), &MissingFileSystem, "other"));
    }

    #[test]
    fn system_components_are_hidden_unless_all() {
        let mut system = app("sys", "System");
        system.is_system_component = true;
        assert!(!keep_app(&system, &args(), &MissingFileSystem, ""));
        assert!(keep_app(
            &system,
            &ListArgs {
                all: true,
                ..args()
            },
            &MissingFileSystem,
            ""
        ));
    }

    fn sample() -> Vec<AppEntry> {
        let mut alpha = app("alpha", "Alpha");
        alpha.estimated_size_bytes = Some(300);
        alpha.publisher = Some("Zeta Corp".into());

        let mut beta = app("beta", "beta");
        beta.estimated_size_bytes = Some(100);
        beta.publisher = Some("acme".into());

        // Missing size and publisher on purpose.
        let gamma = app("gamma", "Gamma");

        vec![alpha, beta, gamma]
    }

    #[test]
    fn sorts_by_name_case_insensitively() {
        let mut apps = sample();
        sort_apps(&mut apps, SortField::Name, false);
        assert_eq!(ids(&apps), ["alpha", "beta", "gamma"]);

        sort_apps(&mut apps, SortField::Name, true);
        assert_eq!(ids(&apps), ["gamma", "beta", "alpha"]);
    }

    #[test]
    fn sorts_by_size_and_keeps_unknown_sizes_last() {
        let mut apps = sample();
        sort_apps(&mut apps, SortField::Size, false);
        assert_eq!(ids(&apps), ["beta", "alpha", "gamma"]);

        sort_apps(&mut apps, SortField::Size, true);
        assert_eq!(ids(&apps), ["alpha", "beta", "gamma"]);
    }

    #[test]
    fn sorts_by_publisher_and_keeps_missing_publishers_last() {
        let mut apps = sample();
        sort_apps(&mut apps, SortField::Publisher, false);
        assert_eq!(ids(&apps), ["beta", "alpha", "gamma"]);

        sort_apps(&mut apps, SortField::Publisher, true);
        assert_eq!(ids(&apps), ["alpha", "beta", "gamma"]);
    }

    #[test]
    fn optional_keys_sort_missing_last_in_both_directions() {
        assert_eq!(
            [
                option_order(Some(1u64), Some(2), false),
                option_order(Some(1), None, false),
                option_order(None, Some(1), true),
            ],
            [
                std::cmp::Ordering::Less,
                std::cmp::Ordering::Less,
                std::cmp::Ordering::Greater
            ]
        );
    }

    #[test]
    fn orders_equal_names_by_id_for_a_deterministic_list() {
        let mut apps = vec![app("b", "Same"), app("a", "same")];
        sort_apps(&mut apps, SortField::Name, false);
        assert_eq!(ids(&apps), ["a", "b"]);
    }

    #[test]
    fn formats_human_readable_sizes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(13_500_000), "12.9 MB");
        assert_eq!(format_bytes(1_500_000_000), "1.4 GB");
    }
}
