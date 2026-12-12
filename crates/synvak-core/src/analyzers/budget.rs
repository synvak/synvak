//! Deterministic DoS budgets and per-blob JSON/JSONC memoization (ADR-0008 §2).

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use synvak_db::schema::Entry;

use super::matcher::matches_json;
use super::signals::{SVK_UNANALYZED_FILE, simple_finding};
use super::tree::MAX_CONFIG_BYTES;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{Blob, TreeStore};
use crate::parsers::{JsonDocument, JsonMode, JsonNode, parse_json};
use crate::path::RepoPath;

/// Maximum `SVK5001` duplicate-key findings emitted per file before failing
/// closed with a summary `SVK9002` finding.
pub const MAX_DUPLICATE_KEYS_PER_FILE: usize = 64;

/// Maximum total findings retained per analysis run before failing closed with
/// a deterministic summary `SVK9002` finding (matches ADR-0009 §2 cap).
pub const MAX_FINDINGS: usize = 5_000;

/// Maximum total unique JSON/JSONC bytes parsed per analysis run (32 MiB).
pub const MAX_TOTAL_PARSED_BYTES: u64 = 32 * 1024 * 1024;

/// Bounded, deterministic finding collector that caps memory and output size.
#[derive(Clone, Debug, Default)]
pub struct FindingSink {
    findings: BTreeSet<Finding>,
    truncated: bool,
}

impl FindingSink {
    /// Creates an empty sink capped at [`MAX_FINDINGS`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            findings: BTreeSet::new(),
            truncated: false,
        }
    }

    /// Returns `true` once [`MAX_FINDINGS`] distinct findings have been recorded.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.findings.len() >= MAX_FINDINGS
    }

    /// Returns `true` once at least one finding has been dropped due to [`MAX_FINDINGS`].
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Inserts `finding` if under [`MAX_FINDINGS`]; otherwise marks truncation
    /// and evicts a strictly lower-severity finding when one is present so
    /// Tier-2 `Low` floods can never displace higher-severity Tier-1 findings.
    pub fn insert(&mut self, finding: Finding) -> bool {
        if self.findings.contains(&finding) {
            return true;
        }
        if self.findings.len() < MAX_FINDINGS {
            self.findings.insert(finding);
            return true;
        }
        self.truncated = true;
        if let Some(lowest) = self.findings.first()
            && finding.severity > lowest.severity
        {
            self.findings.pop_first();
            self.findings.insert(finding);
            return true;
        }
        false
    }

    /// Inserts all findings from highest to lowest severity so caps past
    /// [`MAX_FINDINGS`] retain the most severe and fail-closed entries first.
    pub(crate) fn insert_desc(&mut self, findings: BTreeSet<Finding>) {
        for finding in findings.into_iter().rev() {
            self.insert(finding);
        }
    }

    /// Consumes the sink and appends a fail-closed `SVK9002` summary finding
    /// when any findings were dropped due to [`MAX_FINDINGS`].
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] only if constructing the synthetic sentinel path
    /// fails (infallible for `<repository>`).
    pub fn finish(mut self) -> Result<BTreeSet<Finding>, EngineError> {
        if self.truncated {
            let sentinel = RepoPath::new(b"<repository>".to_vec())?;
            self.findings.insert(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                sentinel,
                "findings exceed analysis reporting budget",
            ));
        }
        Ok(self.findings)
    }
}

/// Cached outcome of reading and parsing a single `(blob_id, JsonMode)` pair.
#[derive(Clone, Debug)]
pub enum CachedJson {
    /// Successfully parsed JSON/JSONC document shared across paths and passes.
    Parsed(Rc<JsonDocument>),
    /// Parse error with 1-based source location.
    ParseError {
        /// 1-based line number of the syntax error.
        line: u32,
        /// 1-based column number of the syntax error.
        column: u32,
    },
    /// Blob exceeded [`MAX_CONFIG_BYTES`].
    TooLarge,
    /// Global [`MAX_TOTAL_PARSED_BYTES`] budget was exhausted before parsing.
    BudgetExceeded,
}

/// Deterministic memoization cache for Tier 1 JSON/JSONC blobs keyed by object id.
///
/// Prevents O(paths * blob_size) parse amplification when git deduplicates the
/// same config blob across many paths and avoids parsing each config twice
/// (once in `analyze_tree` and once in `X25` indirection). Matcher outcomes
/// are memoized per `(blob, mode, entry)` too, so one large blob deduplicated
/// across many catalog paths is walked once, not once per path.
#[derive(Clone, Debug)]
pub struct JsonCache<Id> {
    entries: BTreeMap<(Id, JsonMode), CachedJson>,
    parsed_bytes: u64,
    matches: BTreeMap<(Id, JsonMode), BTreeMap<String, bool>>,
    matcher_evaluations: u64,
}

impl<Id: Ord> Default for JsonCache<Id> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Id: Ord> JsonCache<Id> {
    /// Creates an empty cache with zero parsed bytes.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            parsed_bytes: 0,
            matches: BTreeMap::new(),
            matcher_evaluations: 0,
        }
    }

    /// Returns whether any matcher of `entry` holds in `root`, the document
    /// parsed from `(id, mode)`, evaluating it at most once per triple.
    pub fn matches_entry(&mut self, id: &Id, mode: JsonMode, entry: &Entry, root: &JsonNode) -> bool
    where
        Id: Clone,
    {
        let per_blob = self.matches.entry((id.clone(), mode)).or_default();
        if let Some(&hit) = per_blob.get(entry.id.as_str()) {
            return hit;
        }
        self.matcher_evaluations = self.matcher_evaluations.saturating_add(1);
        let hit = entry.matchers.iter().any(|m| matches_json(m, root));
        per_blob.insert(entry.id.clone(), hit);
        hit
    }

    /// Number of uncached matcher evaluations performed by [`Self::matches_entry`].
    #[must_use]
    pub const fn matcher_evaluations(&self) -> u64 {
        self.matcher_evaluations
    }

    /// Returns the cached parse result for `(id, mode)`, reading and parsing
    /// from `store` at most once while enforcing [`MAX_TOTAL_PARSED_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`EngineError`] if reading the blob from `store` fails.
    pub fn get_or_parse<S: TreeStore<Id = Id>>(
        &mut self,
        store: &S,
        id: &Id,
        mode: JsonMode,
    ) -> Result<CachedJson, EngineError>
    where
        Id: Clone,
    {
        let key = (id.clone(), mode);
        if let Some(cached) = self.entries.get(&key) {
            return Ok(cached.clone());
        }

        // Check declared size and global parse budget BEFORE inflating the blob,
        // and memoize negative outcomes so repeated paths cannot amplify CPU.
        let size = store.blob_size(id)?;
        if size > MAX_CONFIG_BYTES {
            self.entries.insert(key, CachedJson::TooLarge);
            return Ok(CachedJson::TooLarge);
        }
        if self.parsed_bytes.saturating_add(size) > MAX_TOTAL_PARSED_BYTES {
            self.entries.insert(key, CachedJson::BudgetExceeded);
            return Ok(CachedJson::BudgetExceeded);
        }

        let Blob::Full(bytes) = store.read_blob(id, MAX_CONFIG_BYTES)? else {
            self.entries.insert(key, CachedJson::TooLarge);
            return Ok(CachedJson::TooLarge);
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.parsed_bytes = self.parsed_bytes.saturating_add(len);

        let outcome = match parse_json(&bytes, mode) {
            Ok(doc) => CachedJson::Parsed(Rc::new(doc)),
            Err(err) => CachedJson::ParseError {
                line: err.span.line,
                column: err.span.column,
            },
        };
        self.entries.insert(key, outcome.clone());
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use synvak_db::Db;

    use super::JsonCache;
    use crate::analyzers::snapshot::TreeSnapshot;
    use crate::analyzers::tree::analyze_snapshot_with_cache;
    use crate::git::{MemTreeStore, RawEntry, ResolveBudget};

    #[test]
    fn matcher_runs_once_per_blob_across_deduplicated_paths() {
        let db = Db::embedded().expect("db");
        let mut store = MemTreeStore::new();
        // Many script names, none a Composer lifecycle event: no finding, so
        // the findings cap never stops the per-path loop early.
        let names: Vec<String> = (0..2_000).map(|i| format!(r#""s{i}":"x""#)).collect();
        let doc = format!(r#"{{"scripts":{{{}}}}}"#, names.join(","));
        let blob = store.add_blob(doc.into_bytes());
        let leaf = store.add_tree(vec![RawEntry {
            name: b"composer.json".to_vec(),
            mode: 0o100_644,
            id: blob,
        }]);
        let root = store.add_tree(
            (0..500)
                .map(|i| RawEntry {
                    name: format!("d{i:03}").into_bytes(),
                    mode: 0o040_000,
                    id: leaf,
                })
                .collect(),
        );
        let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
        let mut cache = JsonCache::new();
        let mut resolve_budget = ResolveBudget::new();

        let analysis =
            analyze_snapshot_with_cache(&store, &snap, db, &mut cache, &mut resolve_budget)
                .expect("analysis");

        assert!(analysis.findings.is_empty());
        assert_eq!(cache.matcher_evaluations(), 1);
    }
}
