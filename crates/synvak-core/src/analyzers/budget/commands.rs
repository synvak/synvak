//! Command-excerpt cache methods for [`super::JsonCache`] (ADR-0009).

use std::cmp::Ord;

use synvak_db::schema::Entry;

use super::JsonCache;
use crate::analyzers::commands::{extract_all, summarize};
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
        let all = self.all_commands_for_entry(id, mode, entry, root);
        summarize(&all)
    }

    /// Returns every bounded excerpt `entry` selects in `root`, in document
    /// order, memoized like [`Self::commands_for_entry`].
    pub(crate) fn all_commands_for_entry(
        &mut self,
        id: &Id,
        mode: JsonMode,
        entry: &Entry,
        root: &JsonNode,
    ) -> Vec<CommandMark>
    where
        Id: Clone,
    {
        if entry.script_ref_fields.is_empty() {
            return Vec::new();
        }
        let per_blob = self.commands.entry((id.clone(), mode)).or_default();
        if let Some(cached) = per_blob.get(entry.id.as_str()) {
            return cached.clone();
        }
        self.command_evaluations = self.command_evaluations.saturating_add(1);
        let found = extract_all(entry, root);
        per_blob.insert(entry.id.clone(), found.clone());
        found
    }

    /// Number of uncached command extractions performed by [`Self::commands_for_entry`].
    #[must_use]
    pub const fn command_evaluations(&self) -> u64 {
        self.command_evaluations
    }
}
