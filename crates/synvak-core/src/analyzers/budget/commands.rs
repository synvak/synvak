//! Command-excerpt cache methods for [`super::JsonCache`] (ADR-0009).

use std::cmp::Ord;

use synvak_db::schema::Entry;

use super::JsonCache;
use crate::analyzers::commands::{extract, extract_first_new};
use crate::finding::CommandMark;
use crate::parsers::{JsonMode, JsonNode};

impl<Id: Ord> JsonCache<Id> {
    /// Returns the bounded command summary for `entry` in `root`, memoized per
    /// `(id, mode, entry)` so deduplicated paths scan one blob once.
    pub(crate) fn commands_for_entry(
        &mut self,
        id: &Id,
        mode: JsonMode,
        entry: &Entry,
        root: &JsonNode,
    ) -> Option<CommandMark>
    where
        Id: Clone,
    {
        if entry.script_ref_fields.is_empty() {
            return None;
        }
        let per_blob = self.commands.entry((id.clone(), mode)).or_default();
        if let Some(cached) = per_blob.get(entry.id.as_str()) {
            return cached.clone();
        }
        self.command_evaluations = self.command_evaluations.saturating_add(1);
        let found = extract(entry, root);
        per_blob.insert(entry.id.clone(), found.clone());
        found
    }

    /// Returns the first head excerpt whose selected item base did not have,
    /// memoized per `(base_id, head_id, entry)` so repeated paths scan one blob
    /// pair once.
    pub(crate) fn new_commands_for_entry(
        &mut self,
        base_id: &Id,
        head_id: &Id,
        entry: &Entry,
        head_root: &JsonNode,
        base_root: &JsonNode,
    ) -> Option<CommandMark>
    where
        Id: Clone,
    {
        let key = (base_id.clone(), head_id.clone(), entry.id.clone());
        if let Some(cached) = self.new_commands.get(&key) {
            return cached.clone();
        }
        self.command_evaluations = self.command_evaluations.saturating_add(1);
        let found = extract_first_new(entry, head_root, base_root);
        self.new_commands.insert(key, found.clone());
        found
    }

    /// Number of uncached command extractions performed by
    /// [`Self::commands_for_entry`] and [`Self::new_commands_for_entry`].
    #[must_use]
    pub const fn command_evaluations(&self) -> u64 {
        self.command_evaluations
    }
}
