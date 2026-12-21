//! Bounded, `Id`-memoized `.gitattributes` blob loader, symlink resolver, and rule cache.

use std::collections::BTreeMap;
use std::rc::Rc;

use super::classify::{ExtractedRules, extract_dangerous_rules};
use super::macros::MacroTable;
use crate::analyzers::signals::{SVK_UNANALYZED_FILE, located_finding, simple_finding};
use crate::analyzers::snapshot::TreeSnapshot;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{Blob, EntryKind, Resolution, ResolveBudget, TreeStore, WalkEntry};
use crate::parsers::{
    GitAttributesDoc, GitAttributesError, MAX_GITATTRIBUTES_BYTES, parse_gitattributes,
};

/// Global unique `.gitattributes` byte budget per tree (4 MiB, decoupled base vs head).
pub const MAX_TOTAL_GITATTRIBUTES_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
enum CachedGitAttr {
    Parsed(Rc<GitAttributesDoc>),
    Error(GitAttributesError),
    BudgetExceeded,
}

/// Per-tree memoization cache keyed by blob `Id` to prevent `O(paths * blob_size)`
/// parse and extraction amplification across deduplicated git blobs.
pub(super) struct GitAttrCache<Id> {
    entries: BTreeMap<Id, CachedGitAttr>,
    extracted: BTreeMap<(Id, bool), Rc<ExtractedRules>>,
    parsed_bytes: u64,
}

impl<Id: Ord + Clone> GitAttrCache<Id> {
    pub(super) const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            extracted: BTreeMap::new(),
            parsed_bytes: 0,
        }
    }

    pub(super) fn get_or_extract(
        &mut self,
        id: &Id,
        doc: &GitAttributesDoc,
        root_macros: &MacroTable,
        is_root: bool,
    ) -> Rc<ExtractedRules> {
        let key = (id.clone(), is_root);
        if let Some(cached) = self.extracted.get(&key) {
            return Rc::clone(cached);
        }
        let rules = Rc::new(extract_dangerous_rules(doc, root_macros, is_root));
        self.extracted.insert(key, Rc::clone(&rules));
        rules
    }

    fn get_or_parse<S: TreeStore<Id = Id>>(
        &mut self,
        store: &S,
        id: &Id,
    ) -> Result<CachedGitAttr, EngineError> {
        if let Some(cached) = self.entries.get(id) {
            return Ok(cached.clone());
        }
        let size = store.blob_size(id)?;
        if size > MAX_GITATTRIBUTES_BYTES {
            let outcome = CachedGitAttr::Error(GitAttributesError::TooLarge);
            self.entries.insert(id.clone(), outcome.clone());
            return Ok(outcome);
        }
        if self.parsed_bytes.saturating_add(size) > MAX_TOTAL_GITATTRIBUTES_BYTES {
            self.entries
                .insert(id.clone(), CachedGitAttr::BudgetExceeded);
            return Ok(CachedGitAttr::BudgetExceeded);
        }
        let Blob::Full(bytes) = store.read_blob(id, MAX_GITATTRIBUTES_BYTES)? else {
            let outcome = CachedGitAttr::Error(GitAttributesError::TooLarge);
            self.entries.insert(id.clone(), outcome.clone());
            return Ok(outcome);
        };
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.parsed_bytes = self.parsed_bytes.saturating_add(len);
        let outcome = match parse_gitattributes(&bytes) {
            Ok(doc) => CachedGitAttr::Parsed(Rc::new(doc)),
            Err(err) => CachedGitAttr::Error(err),
        };
        self.entries.insert(id.clone(), outcome.clone());
        Ok(outcome)
    }
}

/// Parsed `.gitattributes` blob with its resolved git object `Id`, or a fail-closed finding.
pub(super) type ParsedBlob<Id> = Result<(Id, Rc<GitAttributesDoc>), Finding>;

/// Resolves `entry` (following in-repo symlinks under `resolve_budget`) and
/// returns `(resolved_blob_id, doc)` or a fail-closed `SVK9002` finding.
pub(super) fn resolve_and_parse<S: TreeStore>(
    store: &S,
    snap: &TreeSnapshot<S::Id>,
    entry: &WalkEntry<S::Id>,
    cache: &mut GitAttrCache<S::Id>,
    resolve_budget: &mut ResolveBudget,
) -> Result<ParsedBlob<S::Id>, EngineError> {
    let blob_id = match entry.kind {
        kind if kind.is_checkout_file() => entry.id.clone(),
        EntryKind::Symlink => match snap.index.resolve_with_budget(&entry.path, resolve_budget) {
            Resolution::Path(target) => match snap.entry(&target) {
                Some(t) if t.kind.is_checkout_file() => t.id.clone(),
                _ => {
                    return Ok(Err(simple_finding(
                        Severity::High,
                        SVK_UNANALYZED_FILE,
                        entry.path.clone(),
                        ".gitattributes symlink target is not a regular file",
                    )));
                }
            },
            _ => {
                return Ok(Err(simple_finding(
                    Severity::High,
                    SVK_UNANALYZED_FILE,
                    entry.path.clone(),
                    ".gitattributes symlink could not be resolved",
                )));
            }
        },
        _ => {
            return Ok(Err(simple_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                entry.path.clone(),
                ".gitattributes entry is not a regular file",
            )));
        }
    };

    match cache.get_or_parse(store, &blob_id)? {
        CachedGitAttr::Parsed(doc) => Ok(Ok((blob_id, doc))),
        CachedGitAttr::BudgetExceeded => Ok(Err(simple_finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            entry.path.clone(),
            ".gitattributes parse byte budget exceeded",
        ))),
        CachedGitAttr::Error(GitAttributesError::TooLarge) => Ok(Err(simple_finding(
            Severity::High,
            SVK_UNANALYZED_FILE,
            entry.path.clone(),
            ".gitattributes exceeds size budget",
        ))),
        CachedGitAttr::Error(GitAttributesError::BudgetExceeded { line }) => {
            Ok(Err(located_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                entry.path.clone(),
                Some(line),
                None,
                ".gitattributes exceeds rule or token budget",
                None,
            )))
        }
        CachedGitAttr::Error(GitAttributesError::InvalidSyntax { line }) => {
            Ok(Err(located_finding(
                Severity::High,
                SVK_UNANALYZED_FILE,
                entry.path.clone(),
                Some(line),
                None,
                ".gitattributes parse failure",
                None,
            )))
        }
    }
}
