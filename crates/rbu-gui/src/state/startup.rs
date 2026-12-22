//! Deterministic sorting, search and chip filtering for the Startup Manager.
//!
//! Everything here is pure so the table's ordering and row set can be tested
//! without a window; [`StartupView`] memoizes the result for the repaint loop.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rbu_core::util::InstallOwnerIndex;
use rbu_core::{StartupEntry, StartupListing, StartupScope, StartupSource};

use crate::state::sort::SortDirection;
use crate::state::table_nav::{range_bounds, RangeSelection};

/// Sortable columns of the Startup table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StartupSortColumn {
    /// The `Status` column: ascending puts enabled entries first.
    Enabled,
    #[default]
    Name,
    Command,
    Source,
    Scope,
}

impl StartupSortColumn {
    pub fn label(self) -> &'static str {
        match self {
            Self::Enabled => "Status",
            Self::Name => "Name",
            Self::Command => "Command",
            Self::Source => "Source",
            Self::Scope => "Scope",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartupSort {
    pub column: StartupSortColumn,
    pub direction: SortDirection,
}

impl StartupSort {
    /// Re-selecting the active column reverses it; a new column starts ascending.
    pub fn toggle(&mut self, column: StartupSortColumn) {
        if self.column == column {
            self.direction = self.direction.toggled();
        } else {
            self.column = column;
            self.direction = SortDirection::Asc;
        }
    }
}

/// Quick-filter chips. `enabled` is `Some(true)` for the Enabled chip and
/// `Some(false)` for Disabled; `scope` narrows to one startup scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartupFilters {
    pub enabled: Option<bool>,
    pub scope: Option<StartupScope>,
}

impl StartupFilters {
    /// Active chips, for the "Clear filters" affordance.
    pub fn active_count(self) -> usize {
        usize::from(self.enabled.is_some()) + usize::from(self.scope.is_some())
    }

    pub fn matches(self, entry: &StartupEntry) -> bool {
        self.enabled.is_none_or(|enabled| entry.enabled == enabled)
            && self.scope.is_none_or(|scope| entry.scope == scope)
    }
}

pub fn scope_label(scope: StartupScope) -> &'static str {
    match scope {
        StartupScope::User => "User",
        StartupScope::Machine => "Machine",
    }
}

/// Compact pill label: the full [`StartupSource::label`] overflows its column.
pub fn source_label(source: StartupSource) -> &'static str {
    match source {
        StartupSource::Run => "Run",
        StartupSource::RunOnce => "RunOnce",
        StartupSource::StartupFolder => "Folder",
        StartupSource::ScheduledTask => "Task",
    }
}

fn compare(left: &StartupEntry, right: &StartupEntry, column: StartupSortColumn) -> Ordering {
    match column {
        // Ascending puts enabled entries first.
        StartupSortColumn::Enabled => right.enabled.cmp(&left.enabled),
        StartupSortColumn::Name => rbu_core::util::cmp_ignore_case(&left.name, &right.name),
        StartupSortColumn::Command => {
            rbu_core::util::cmp_ignore_case(&left.command, &right.command)
        }
        StartupSortColumn::Source => {
            rbu_core::util::cmp_ignore_case(source_label(left.source), source_label(right.source))
        }
        StartupSortColumn::Scope => {
            rbu_core::util::cmp_ignore_case(scope_label(left.scope), scope_label(right.scope))
        }
    }
}

/// Sorts entry indices in place.
///
/// Only the column comparison is reversed for `Desc`; the case-insensitive
/// name and the stable id always break ties, so equal rows never swap between
/// frames.
pub fn sort_indices(entries: &[StartupEntry], indices: &mut [usize], sort: StartupSort) {
    indices.sort_by(|left, right| {
        let left = &entries[*left];
        let right = &entries[*right];
        let ordering = compare(left, right, sort.column);
        let ordering = if sort.direction.is_ascending() {
            ordering
        } else {
            ordering.reverse()
        };
        ordering
            .then_with(|| rbu_core::util::cmp_ignore_case(&left.name, &right.name))
            .then_with(|| left.id.cmp(&right.id))
    });
}

/// Whitespace-separated terms, all of which must appear in the entry.
fn search_terms(query: &str) -> Vec<String> {
    query
        .split_whitespace()
        .map(rbu_core::util::fold_case)
        .collect()
}

fn matches_search(entry: &StartupEntry, terms: &[String]) -> bool {
    if terms.is_empty() {
        return true;
    }
    // Everything the row shows is searchable, including the pill labels.
    let haystack = format!(
        "{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        entry.name,
        entry.command,
        entry.location,
        source_label(entry.source),
        scope_label(entry.scope)
    );
    let haystack = rbu_core::util::fold_case(&haystack);
    terms.iter().all(|term| haystack.contains(term))
}

/// Filtered, then sorted, row indices for one query/chip/sort combination.
pub fn view_indices(
    entries: &[StartupEntry],
    query: &str,
    filters: StartupFilters,
    sort: StartupSort,
) -> Vec<usize> {
    let terms = search_terms(query);
    let mut indices: Vec<usize> = (0..entries.len())
        .filter(|index| {
            let entry = &entries[*index];
            filters.matches(entry) && matches_search(entry, &terms)
        })
        .collect();
    sort_indices(entries, &mut indices, sort);
    indices
}

/// Whether an installed app is referenced by any effective startup entry.
/// `Enabled(n)` counts the enabled entries linked to the app when at least one
/// is enabled; otherwise linked entries aggregate to `Disabled`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StartupPresence {
    #[default]
    None,
    Disabled,
    Enabled(usize),
}

/// App id -> aggregated startup presence, rendered by the table's Boot column.
pub type StartupPresenceIndex = BTreeMap<String, StartupPresence>;

/// Resolve the installed app that owns the executable a startup command runs.
/// Thin wrapper so the table and the presence index share one linking rule.
pub fn owner_app_id<'a>(owners: &'a InstallOwnerIndex, command: &str) -> Option<&'a str> {
    owners.owner_of_command(command).map(|(app_id, _)| app_id)
}

/// Aggregate startup entries into one presence value per owning app.
pub fn presence_for_entries(
    entries: &[StartupEntry],
    owners: &InstallOwnerIndex,
) -> StartupPresenceIndex {
    let mut presence = StartupPresenceIndex::new();
    for entry in entries {
        let Some(app_id) = owner_app_id(owners, &entry.command) else {
            continue;
        };
        let slot = presence
            .entry(app_id.to_owned())
            .or_insert(StartupPresence::None);
        match (*slot, entry.enabled) {
            (StartupPresence::Enabled(count), true) => {
                *slot = StartupPresence::Enabled(count.saturating_add(1));
            }
            (_, true) => *slot = StartupPresence::Enabled(1),
            (StartupPresence::None, false) => *slot = StartupPresence::Disabled,
            _ => {}
        }
    }
    presence
}

/// [`presence_for_entries`] over a full startup listing.
pub fn presence_by_app(
    listing: &StartupListing,
    owners: &InstallOwnerIndex,
) -> StartupPresenceIndex {
    presence_for_entries(&listing.entries, owners)
}

/// Multi-select over the Startup table's visible rows.
///
/// The anchor is the fixed end of a `Shift+Click` range and mirrors the
/// Applications table: a plain toggle re-seats it, a range keeps it so repeated
/// Shift+Clicks pivot on the same row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupSelection {
    selected: BTreeSet<String>,
    anchor: Option<String>,
}

impl StartupSelection {
    pub fn contains(&self, id: &str) -> bool {
        self.selected.contains(id)
    }

    pub fn count(&self) -> usize {
        self.selected.len()
    }

    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    /// Selected ids in stable order, for the bulk commands.
    pub fn ids(&self) -> impl Iterator<Item = &String> {
        self.selected.iter()
    }

    /// Plain click: toggle one row and re-seat the range anchor.
    pub fn toggle(&mut self, id: &str) {
        self.anchor = Some(id.to_owned());
        if !self.selected.remove(id) {
            self.selected.insert(id.to_owned());
        }
    }

    /// `Shift+Click`: select every visible row between the anchor and `id`.
    ///
    /// `visible` is the current row order, so a filtered view only ever selects
    /// what the user can see. A missing anchor or row degrades to a plain toggle,
    /// reported through [`RangeSelection`].
    pub fn extend_to(&mut self, id: &str, visible: &[String]) -> RangeSelection {
        let Some(target) = visible.iter().position(|candidate| candidate == id) else {
            return RangeSelection::Ignored;
        };
        let anchor = self
            .anchor
            .as_deref()
            .and_then(|anchor| visible.iter().position(|candidate| candidate == anchor));
        let Some(bounds) = range_bounds(anchor, target, visible.len()) else {
            self.toggle(id);
            return RangeSelection::Single;
        };
        for row in bounds {
            self.selected.insert(visible[row].clone());
        }
        RangeSelection::Range
    }

    /// `Ctrl+A`: every row the filters and search left on screen.
    pub fn select_all(&mut self, visible: &[String]) {
        self.selected.extend(visible.iter().cloned());
    }

    pub fn clear(&mut self) {
        self.selected.clear();
        self.anchor = None;
    }

    /// Drops ids that a refresh or a filter change removed from the view.
    ///
    /// Returns `true` when something was pruned, so the caller can skip the
    /// work on the common repaint.
    pub fn retain_visible(&mut self, visible: &[String]) -> bool {
        let before = self.selected.len();
        self.selected.retain(|id| visible.contains(id));
        if self
            .anchor
            .as_deref()
            .is_some_and(|anchor| !visible.iter().any(|id| id == anchor))
        {
            self.anchor = None;
        }
        self.selected.len() != before
    }
}

/// One bulk action offered by the selection bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkAction {
    Enable,
    Disable,
    Delete,
}

impl BulkAction {
    /// Past tense, for the status summary.
    pub fn done(self) -> &'static str {
        match self {
            Self::Enable => "Enabled",
            Self::Disable => "Disabled",
            Self::Delete => "Deleted",
        }
    }
}

/// Which selected entries a bulk action may change, and what it must skip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BulkPlan {
    /// Entries the action may mutate, in listing order.
    pub ids: Vec<String>,
    /// Machine-wide entries an unelevated RBU cannot touch.
    pub skipped: usize,
}

impl BulkPlan {
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// Status line for the click that ran this plan.
    pub fn summary(&self, action: BulkAction, elevated: bool) -> String {
        let changed = format!("{} {}", action.done(), self.ids.len());
        if self.skipped == 0 {
            return changed;
        }
        let skipped = if self.skipped == 1 {
            "1 machine-wide entry".to_owned()
        } else {
            format!("{} machine-wide entries", self.skipped)
        };
        if elevated {
            changed
        } else {
            format!("{changed} · skipped {skipped}, restart as administrator to change them")
        }
    }
}

/// Splits the selected entries into what an action may change and what it must
/// skip because RBU is not elevated.
///
/// Every startup mutation writes outside the current user's profile, so an
/// unelevated RBU can only reach `User` entries. The rule lives here rather than
/// in the table so the row controls and the bulk bar can never disagree about
/// what is reachable.
pub fn plan_bulk<'a>(
    entries: impl IntoIterator<Item = &'a StartupEntry>,
    selected: &StartupSelection,
    elevated: bool,
) -> BulkPlan {
    let mut plan = BulkPlan::default();
    for entry in entries {
        if !selected.contains(&entry.id) {
            continue;
        }
        if !elevated && entry.scope == StartupScope::Machine {
            plan.skipped += 1;
        } else {
            plan.ids.push(entry.id.clone());
        }
    }
    plan
}

/// Drops delete-confirmation targets that a refresh removed from the listing.
///
/// Matching is case-insensitive, mirroring `StartupManager::find` in rbu-core,
/// and survivor order is preserved. Returns `true` when anything was removed.
pub fn retain_present_delete_targets(targets: &mut Vec<String>, entries: &[StartupEntry]) -> bool {
    let before = targets.len();
    targets.retain(|id| {
        entries
            .iter()
            .any(|entry| entry.id.eq_ignore_ascii_case(id))
    });
    targets.len() != before
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupViewKey {
    revision: u64,
    query: String,
    filters: StartupFilters,
    sort: StartupSort,
}

/// Memoized row indices for the Startup table.
///
/// [`StartupView::sync`] rebuilds only when the listing revision, the query,
/// the chips or the sort change, so a repaint never re-sorts.
#[derive(Debug, Default)]
pub struct StartupView {
    indices: Vec<usize>,
    key: Option<StartupViewKey>,
}

impl StartupView {
    pub fn indices(&self) -> &[usize] {
        &self.indices
    }

    /// Returns `true` when the cached indices were rebuilt.
    pub fn sync(
        &mut self,
        revision: u64,
        entries: &[StartupEntry],
        query: &str,
        filters: StartupFilters,
        sort: StartupSort,
    ) -> bool {
        let key = StartupViewKey {
            revision,
            query: query.to_owned(),
            filters,
            sort,
        };
        if self.key.as_ref() == Some(&key) {
            return false;
        }
        self.indices = view_indices(entries, query, filters, sort);
        self.key = Some(key);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        plan_bulk, presence_by_app, presence_for_entries, retain_present_delete_targets,
        sort_indices, source_label, view_indices, BulkAction, StartupFilters, StartupPresence,
        StartupSelection, StartupSort, StartupSortColumn, StartupView,
    };
    use crate::state::sort::SortDirection;
    use crate::state::table_nav::RangeSelection;
    use rbu_core::util::InstallOwnerIndex;
    use rbu_core::{StartupEntry, StartupListing, StartupScope, StartupSource};

    fn entry(
        name: &str,
        command: &str,
        source: StartupSource,
        scope: StartupScope,
        enabled: bool,
    ) -> StartupEntry {
        let location = format!("{}:{}", source.tag(), name);
        StartupEntry::new(name, command, source, scope, enabled, location)
    }

    fn sample() -> Vec<StartupEntry> {
        vec![
            entry(
                "zeta",
                "C:\\Tools\\zeta.exe --tray",
                StartupSource::Run,
                StartupScope::User,
                false,
            ),
            entry(
                "Alpha",
                "C:\\Program Files\\App\\alpha.exe",
                StartupSource::StartupFolder,
                StartupScope::Machine,
                true,
            ),
            entry(
                "beta",
                "rundll32.exe beta.dll,Run",
                StartupSource::RunOnce,
                StartupScope::User,
                true,
            ),
            entry(
                "alpha",
                "C:\\Windows\\system32\\schtasks.exe",
                StartupSource::ScheduledTask,
                StartupScope::Machine,
                false,
            ),
        ]
    }

    fn names(entries: &[StartupEntry], indices: &[usize]) -> Vec<String> {
        indices
            .iter()
            .map(|index| rbu_core::util::fold_case(&entries[*index].name))
            .collect()
    }

    fn sorted(
        entries: &[StartupEntry],
        column: StartupSortColumn,
        direction: SortDirection,
    ) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..entries.len()).collect();
        sort_indices(entries, &mut indices, StartupSort { column, direction });
        indices
    }

    #[test]
    fn enabled_column_puts_enabled_first_ascending() {
        let entries = sample();
        let ascending = sorted(&entries, StartupSortColumn::Enabled, SortDirection::Asc);
        let enabled: Vec<bool> = ascending
            .iter()
            .map(|index| entries[*index].enabled)
            .collect();
        assert_eq!(enabled, vec![true, true, false, false]);
        // Ties inside each group fall back to the case-insensitive name.
        assert_eq!(
            names(&entries, &ascending),
            vec!["alpha", "beta", "alpha", "zeta"]
        );

        let descending = sorted(&entries, StartupSortColumn::Enabled, SortDirection::Desc);
        let enabled: Vec<bool> = descending
            .iter()
            .map(|index| entries[*index].enabled)
            .collect();
        assert_eq!(enabled, vec![false, false, true, true]);
        assert_eq!(
            names(&entries, &descending),
            vec!["alpha", "zeta", "alpha", "beta"]
        );
    }

    #[test]
    fn name_column_is_case_insensitive_both_directions() {
        let entries = sample();
        let ascending = sorted(&entries, StartupSortColumn::Name, SortDirection::Asc);
        assert_eq!(
            names(&entries, &ascending),
            vec!["alpha", "alpha", "beta", "zeta"]
        );
        let descending = sorted(&entries, StartupSortColumn::Name, SortDirection::Desc);
        assert_eq!(
            names(&entries, &descending),
            vec!["zeta", "beta", "alpha", "alpha"]
        );
    }

    #[test]
    fn command_column_is_case_insensitive_both_directions() {
        let entries = sample();
        let ascending = sorted(&entries, StartupSortColumn::Command, SortDirection::Asc);
        let commands: Vec<&str> = ascending
            .iter()
            .map(|index| entries[*index].command.as_str())
            .collect();
        assert_eq!(
            commands,
            vec![
                "C:\\Program Files\\App\\alpha.exe",
                "C:\\Tools\\zeta.exe --tray",
                "C:\\Windows\\system32\\schtasks.exe",
                "rundll32.exe beta.dll,Run",
            ]
        );

        let descending = sorted(&entries, StartupSortColumn::Command, SortDirection::Desc);
        let commands: Vec<&str> = descending
            .iter()
            .map(|index| entries[*index].command.as_str())
            .collect();
        assert_eq!(
            commands,
            vec![
                "rundll32.exe beta.dll,Run",
                "C:\\Windows\\system32\\schtasks.exe",
                "C:\\Tools\\zeta.exe --tray",
                "C:\\Program Files\\App\\alpha.exe",
            ]
        );
    }

    #[test]
    fn source_and_scope_columns_sort_by_their_labels() {
        let entries = sample();
        let by_source = sorted(&entries, StartupSortColumn::Source, SortDirection::Asc);
        let labels: Vec<&str> = by_source
            .iter()
            .map(|index| source_label(entries[*index].source))
            .collect();
        // Folder < Run < RunOnce < Task.
        assert_eq!(labels, vec!["Folder", "Run", "RunOnce", "Task"]);

        let by_scope = sorted(&entries, StartupSortColumn::Scope, SortDirection::Asc);
        assert_eq!(entries[by_scope[0]].scope, StartupScope::Machine);
        assert_eq!(entries[*by_scope.last().unwrap()].scope, StartupScope::User);
        let by_scope = sorted(&entries, StartupSortColumn::Scope, SortDirection::Desc);
        assert_eq!(entries[by_scope[0]].scope, StartupScope::User);
    }

    #[test]
    fn equal_names_keep_a_stable_order() {
        let entries = vec![
            entry(
                "same",
                "b.exe",
                StartupSource::Run,
                StartupScope::User,
                true,
            ),
            entry(
                "same",
                "a.exe",
                StartupSource::Run,
                StartupScope::User,
                true,
            ),
        ];
        let first = sorted(&entries, StartupSortColumn::Name, SortDirection::Asc);
        let second = sorted(&entries, StartupSortColumn::Name, SortDirection::Asc);
        assert_eq!(first, second, "identical rows must not swap between sorts");
        // Different commands prove these really are two distinct rows.
        assert_ne!(entries[first[0]].command, entries[first[1]].command);
    }

    #[test]
    fn toggling_a_column_reverses_and_switching_resets() {
        let mut sort = StartupSort::default();
        assert_eq!(sort.column, StartupSortColumn::Name);
        assert_eq!(sort.direction, SortDirection::Asc);
        sort.toggle(StartupSortColumn::Name);
        assert_eq!(sort.direction, SortDirection::Desc);
        sort.toggle(StartupSortColumn::Command);
        assert_eq!(sort.column, StartupSortColumn::Command);
        assert_eq!(sort.direction, SortDirection::Asc);
    }

    #[test]
    fn chips_filter_enabled_disabled_and_scope() {
        let entries = sample();
        let all = StartupFilters::default();
        assert_eq!(all.active_count(), 0);
        assert_eq!(
            view_indices(&entries, "", all, StartupSort::default()).len(),
            4
        );

        let enabled = StartupFilters {
            enabled: Some(true),
            ..StartupFilters::default()
        };
        assert_eq!(enabled.active_count(), 1);
        let rows = view_indices(&entries, "", enabled, StartupSort::default());
        assert_eq!(names(&entries, &rows), vec!["alpha", "beta"]);

        let disabled_machine = StartupFilters {
            enabled: Some(false),
            scope: Some(StartupScope::Machine),
        };
        assert_eq!(disabled_machine.active_count(), 2);
        let rows = view_indices(&entries, "", disabled_machine, StartupSort::default());
        assert_eq!(names(&entries, &rows), vec!["alpha"]);

        let user_scope = StartupFilters {
            enabled: None,
            scope: Some(StartupScope::User),
        };
        let rows = view_indices(&entries, "", user_scope, StartupSort::default());
        assert_eq!(names(&entries, &rows), vec!["beta", "zeta"]);

        let machine_scope = StartupFilters {
            enabled: None,
            scope: Some(StartupScope::Machine),
        };
        let rows = view_indices(&entries, "", machine_scope, StartupSort::default());
        assert_eq!(names(&entries, &rows), vec!["alpha", "alpha"]);
    }

    #[test]
    fn search_matches_name_command_and_location_case_insensitively() {
        let entries = sample();
        let rows = view_indices(
            &entries,
            "SCHTASKS",
            StartupFilters::default(),
            StartupSort::default(),
        );
        assert_eq!(names(&entries, &rows), vec!["alpha"]);

        let rows = view_indices(
            &entries,
            "zeta",
            StartupFilters::default(),
            StartupSort::default(),
        );
        assert_eq!(names(&entries, &rows), vec!["zeta"]);

        // The location is searchable too.
        let rows = view_indices(
            &entries,
            "scheduled_task",
            StartupFilters::default(),
            StartupSort::default(),
        );
        assert_eq!(names(&entries, &rows), vec!["alpha"]);

        // Terms are AND-ed across the whole entry, like the Applications search.
        let rows = view_indices(
            &entries,
            "rundll32 user",
            StartupFilters::default(),
            StartupSort::default(),
        );
        assert_eq!(names(&entries, &rows), vec!["beta"]);

        let rows = view_indices(
            &entries,
            "rundll32 machine",
            StartupFilters::default(),
            StartupSort::default(),
        );
        assert!(rows.is_empty());
    }

    #[test]
    fn search_and_chips_compose() {
        let entries = sample();
        let filters = StartupFilters {
            enabled: Some(true),
            ..StartupFilters::default()
        };
        let rows = view_indices(&entries, "alpha", filters, StartupSort::default());
        assert_eq!(names(&entries, &rows), vec!["alpha"]);
        let rows = view_indices(&entries, "zeta", filters, StartupSort::default());
        assert!(rows.is_empty(), "the disabled zeta row is filtered out");
    }

    #[test]
    fn view_rebuilds_only_when_its_inputs_change() {
        let entries = sample();
        let mut view = StartupView::default();
        assert!(view.sync(
            1,
            &entries,
            "",
            StartupFilters::default(),
            StartupSort::default()
        ));
        assert_eq!(view.indices().len(), 4);
        // Repeated repaints with identical inputs do no work.
        assert!(!view.sync(
            1,
            &entries,
            "",
            StartupFilters::default(),
            StartupSort::default()
        ));
        assert!(!view.sync(
            1,
            &entries,
            "",
            StartupFilters::default(),
            StartupSort::default()
        ));

        // A refresh bumps the revision even when the query and chips are unchanged.
        assert!(view.sync(
            2,
            &entries,
            "",
            StartupFilters::default(),
            StartupSort::default()
        ));
        assert!(view.sync(
            2,
            &entries,
            "zeta",
            StartupFilters::default(),
            StartupSort::default()
        ));
        assert_eq!(view.indices().len(), 1);

        let disabled = StartupFilters {
            enabled: Some(false),
            ..StartupFilters::default()
        };
        assert!(view.sync(2, &entries, "zeta", disabled, StartupSort::default()));

        let mut sort = StartupSort::default();
        sort.toggle(StartupSortColumn::Name);
        assert!(view.sync(2, &entries, "zeta", disabled, sort));
        assert!(!view.sync(2, &entries, "zeta", disabled, sort));
    }

    fn pick(visible: &[String], rows: &[usize]) -> Vec<String> {
        rows.iter().map(|row| visible[*row].clone()).collect()
    }

    fn visible_ids(entries: &[StartupEntry]) -> Vec<String> {
        entries.iter().map(|entry| entry.id.clone()).collect()
    }

    #[test]
    fn shift_click_selects_the_visible_range_from_the_anchor() {
        let entries = sample();
        let visible = visible_ids(&entries);
        let mut selection = StartupSelection::default();
        assert!(selection.is_empty());

        selection.toggle(&visible[1]);
        assert_eq!(selection.count(), 1);

        // Rows 1..=3, not just the clicked row.
        assert_eq!(
            selection.extend_to(&visible[3], &visible),
            RangeSelection::Range
        );
        assert_eq!(selection.count(), 3);
        assert!(
            !selection.contains(&visible[0]),
            "the range starts at the anchor"
        );
        for id in &visible[1..] {
            assert!(selection.contains(id), "{id}");
        }
    }

    #[test]
    fn shift_click_degrades_when_the_anchor_or_row_is_hidden() {
        let entries = sample();
        let visible = visible_ids(&entries);
        let mut selection = StartupSelection::default();

        // No anchor yet: the click is a plain toggle.
        assert_eq!(
            selection.extend_to(&visible[0], &visible),
            RangeSelection::Single
        );
        assert_eq!(selection.count(), 1);

        selection.toggle(&visible[2]);
        // A filter that hides every other row leaves no range to extend.
        let alone = pick(&visible, &[2]);
        assert_eq!(
            selection.extend_to(&visible[0], &alone),
            RangeSelection::Ignored
        );
        assert_eq!(selection.count(), 2, "an ignored click changes nothing");
    }

    #[test]
    fn select_all_covers_only_the_visible_rows_and_clear_resets() {
        let entries = sample();
        let visible = visible_ids(&entries);
        let mut selection = StartupSelection::default();
        // A filtered view: two of the four rows are on screen.
        let filtered = pick(&visible, &[0, 2]);
        selection.select_all(&filtered);
        assert_eq!(selection.count(), 2);
        assert!(!selection.contains(&visible[1]));

        selection.select_all(&visible);
        assert_eq!(selection.count(), 4);

        selection.clear();
        assert!(selection.is_empty());
        assert_eq!(selection.ids().count(), 0);
    }

    #[test]
    fn stale_selection_is_pruned_when_a_row_leaves_the_view() {
        let entries = sample();
        let visible = visible_ids(&entries);
        let mut selection = StartupSelection::default();
        selection.toggle(&visible[0]);
        selection.toggle(&visible[2]);

        // A refresh or a chip that keeps only another row drops both selected ids
        // and releases the anchor the last of them held, so the bar can never act
        // on an entry the user cannot see.
        assert!(selection.retain_visible(&pick(&visible, &[1])));
        assert_eq!(selection.count(), 0);
        assert_eq!(
            selection.extend_to(&visible[1], &pick(&visible, &[1])),
            RangeSelection::Single,
            "the pruned anchor degrades the next Shift+Click"
        );

        // Nothing pruned: the common repaint does no work.
        assert!(!selection.retain_visible(&pick(&visible, &[1])));
        assert_eq!(selection.count(), 1);
    }

    #[test]
    fn bulk_plan_skips_machine_entries_without_elevation() {
        let entries = sample();
        let mut selection = StartupSelection::default();
        for entry in &entries {
            selection.toggle(&entry.id);
        }

        let unelevated = plan_bulk(&entries, &selection, false);
        assert_eq!(unelevated.ids.len(), 2, "the two User entries");
        assert_eq!(unelevated.skipped, 2, "the two Machine entries");
        assert_eq!(
            unelevated.summary(BulkAction::Enable, false),
            "Enabled 2 · skipped 2 machine-wide entries, restart as administrator to change them"
        );

        // Elevated reaches everything and never mentions a skip.
        let elevated = plan_bulk(&entries, &selection, true);
        assert_eq!(elevated.ids.len(), 4);
        assert_eq!(elevated.skipped, 0);
        assert_eq!(elevated.summary(BulkAction::Delete, true), "Deleted 4");
    }

    #[test]
    fn bulk_summary_agrees_with_the_number_of_skipped_entries() {
        let entries = sample();
        let machine = entries
            .iter()
            .find(|entry| entry.scope == StartupScope::Machine)
            .expect("the sample has a machine entry");
        let mut selection = StartupSelection::default();
        selection.toggle(&machine.id);

        let plan = plan_bulk(&entries, &selection, false);
        assert!(plan.is_empty());
        assert_eq!(plan.skipped, 1);
        assert_eq!(
            plan.summary(BulkAction::Disable, false),
            "Disabled 0 · skipped 1 machine-wide entry, restart as administrator to change them"
        );
    }

    #[test]
    fn retain_present_delete_targets_keeps_survivors_in_order_case_insensitively() {
        let entries = sample();
        let mut targets = vec![
            entries[2].id.clone(),
            "run:gone".to_owned(),
            entries[0].id.to_uppercase(),
            entries[1].id.clone(),
        ];
        assert!(retain_present_delete_targets(&mut targets, &entries));
        assert_eq!(
            targets,
            vec![
                entries[2].id.clone(),
                entries[0].id.to_uppercase(),
                entries[1].id.clone(),
            ],
            "partial survival keeps the survivors in target order, case-insensitively"
        );
        // Nothing left to prune on a second pass.
        assert!(!retain_present_delete_targets(&mut targets, &entries));
    }

    #[test]
    fn retain_present_delete_targets_clears_all_for_an_empty_listing() {
        let entries = sample();
        let mut targets = vec![entries[0].id.clone(), entries[1].id.clone()];
        assert!(retain_present_delete_targets(&mut targets, &[]));
        assert!(targets.is_empty());

        // An empty target list is already reconciled.
        assert!(!retain_present_delete_targets(&mut targets, &entries));
    }

    fn owners() -> InstallOwnerIndex {
        InstallOwnerIndex::build(vec![
            (
                "app-acme".to_owned(),
                "Acme".to_owned(),
                Some(std::path::PathBuf::from(r"C:\Program Files\Acme")),
            ),
            (
                "app-other".to_owned(),
                "Other".to_owned(),
                Some(std::path::PathBuf::from(r"C:\Program Files\Other")),
            ),
        ])
    }

    #[test]
    fn presence_aggregates_enabled_and_disabled_entries_per_owner() {
        let entries = vec![
            entry(
                "Acme disabled",
                r#""C:\Program Files\Acme\acme.exe" --tray"#,
                StartupSource::Run,
                StartupScope::User,
                false,
            ),
            entry(
                "Acme enabled",
                r"C:\Program Files\Acme\updater.exe /background",
                StartupSource::StartupFolder,
                StartupScope::User,
                true,
            ),
            entry(
                "Other disabled",
                r"C:\Program Files\Other\other.exe",
                StartupSource::Run,
                StartupScope::User,
                false,
            ),
            entry(
                "Unlinked",
                r"C:\Tools\unlinked.exe",
                StartupSource::Run,
                StartupScope::User,
                true,
            ),
        ];
        let presence = presence_for_entries(&entries, &owners());
        assert_eq!(
            presence.get("app-acme"),
            Some(&StartupPresence::Enabled(1)),
            "one enabled entry is counted alongside the disabled sibling"
        );
        assert_eq!(presence.get("app-other"), Some(&StartupPresence::Disabled));
        assert_eq!(presence.len(), 2, "unlinked entries add no app presence");
    }

    #[test]
    fn presence_counts_every_enabled_entry_for_one_owner() {
        let entries = vec![
            entry(
                "Acme one",
                r#"C:\Program Files\Acme\acme.exe"#,
                StartupSource::Run,
                StartupScope::User,
                true,
            ),
            entry(
                "Acme two",
                r#"C:\Program Files\Acme\updater.exe"#,
                StartupSource::StartupFolder,
                StartupScope::User,
                true,
            ),
            entry(
                "Acme three",
                r#"C:\Program Files\Acme\tray.exe"#,
                StartupSource::Run,
                StartupScope::Machine,
                false,
            ),
        ];
        let presence = presence_for_entries(&entries, &owners());
        assert_eq!(presence.get("app-acme"), Some(&StartupPresence::Enabled(2)));
    }

    #[test]
    fn presence_by_app_reads_listings_and_missing_owners_report_none() {
        let listing = StartupListing {
            entries: vec![entry(
                "Acme",
                r"C:\Program Files\Acme\acme.exe",
                StartupSource::Run,
                StartupScope::Machine,
                false,
            )],
            failures: Vec::new(),
        };
        let owners = owners();
        assert_eq!(
            presence_by_app(&listing, &owners).get("app-acme"),
            Some(&StartupPresence::Disabled)
        );
        assert_eq!(StartupPresence::default(), StartupPresence::None);
        assert_eq!(super::owner_app_id(&owners, "not a command"), None);
    }
}
