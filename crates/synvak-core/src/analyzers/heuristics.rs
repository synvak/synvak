//! Mode-transition (A7c) and sensitive-filename (D2a) heuristics.

use std::collections::{BTreeMap, BTreeSet};

use super::signals::{
    SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE, is_sensitive_filename, simple_finding,
};
use super::snapshot::TreeSnapshot;
use super::tree::MAX_CONFIG_BYTES;
use crate::error::EngineError;
use crate::finding::{Finding, Severity};
use crate::git::{Blob, EntryKind, TreeStore, WalkEntry};
use crate::path::RepoPath;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryCategory {
    File,
    Symlink,
    Gitlink,
    Unknown,
}

impl EntryCategory {
    const fn of(kind: EntryKind) -> Self {
        match kind {
            EntryKind::Regular | EntryKind::Executable => Self::File,
            EntryKind::Symlink => Self::Symlink,
            EntryKind::Gitlink => Self::Gitlink,
            EntryKind::Unknown(_) => Self::Unknown,
        }
    }
}

/// Reports git entry type transitions between `base` and `head` (A7c).
///
/// Switching an existing path between a regular/executable file and a symlink
/// or gitlink changes how git and downstream tools interpret that path.
/// Returns an empty set when `base` is `None` or empty, preserving
/// `audit(T) == diff(empty_tree, T)`.
#[must_use]
pub fn mode_transition_findings<Id>(
    base: Option<&TreeSnapshot<Id>>,
    head: &TreeSnapshot<Id>,
) -> BTreeSet<Finding> {
    let Some(base_snap) = base else {
        return BTreeSet::new();
    };
    if base_snap.walk.entries.is_empty() {
        return BTreeSet::new();
    }

    let base_kinds: BTreeMap<&RepoPath, EntryKind> = base_snap
        .walk
        .entries
        .iter()
        .map(|e| (&e.path, e.kind))
        .collect();

    let mut findings = BTreeSet::new();
    for entry in &head.walk.entries {
        let Some(&prev_kind) = base_kinds.get(&entry.path) else {
            continue;
        };
        let prev = EntryCategory::of(prev_kind);
        let curr = EntryCategory::of(entry.kind);
        if prev == curr || curr == EntryCategory::Unknown {
            continue;
        }
        match (prev, curr) {
            (_, EntryCategory::Symlink) => {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_SUSPICIOUS_MODE,
                    entry.path.clone(),
                    "git entry changed type to symlink",
                ));
            }
            (_, EntryCategory::Gitlink) => {
                findings.insert(simple_finding(
                    Severity::High,
                    SVK_SUSPICIOUS_MODE,
                    entry.path.clone(),
                    "git entry changed type to gitlink",
                ));
            }
            (EntryCategory::Symlink | EntryCategory::Gitlink, EntryCategory::File) => {
                findings.insert(simple_finding(
                    Severity::Medium,
                    SVK_SUSPICIOUS_MODE,
                    entry.path.clone(),
                    "git entry changed type from symlink or gitlink to regular file",
                ));
            }
            _ => {}
        }
    }
    findings
}

/// Maximum cumulative bytes read by Tier 2 heuristics (e.g. `*.pem` inspection)
/// per tree before failing closed without inflating additional blobs (16 MiB).
pub const MAX_TIER2_READ_BYTES: u64 = 16 * 1024 * 1024;

/// Per-tree memoization cache for `*.pem` classification keyed by blob object id.
#[derive(Clone, Debug)]
pub(crate) struct PemCache<Id> {
    entries: BTreeMap<Id, PemKind>,
    read_bytes: u64,
}

impl<Id: Ord> Default for PemCache<Id> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Id: Ord> PemCache<Id> {
    pub(crate) const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            read_bytes: 0,
        }
    }

    fn classify<S: TreeStore<Id = Id>>(
        &mut self,
        store: &S,
        id: &Id,
    ) -> Result<PemKind, EngineError>
    where
        Id: Clone,
    {
        if let Some(&kind) = self.entries.get(id) {
            return Ok(kind);
        }
        let size = store.blob_size(id)?;
        if size > MAX_CONFIG_BYTES || self.read_bytes.saturating_add(size) > MAX_TIER2_READ_BYTES {
            self.entries.insert(id.clone(), PemKind::Unknown);
            return Ok(PemKind::Unknown);
        }
        let kind = match store.read_blob(id, MAX_CONFIG_BYTES)? {
            Blob::Full(bytes) => {
                let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                self.read_bytes = self.read_bytes.saturating_add(len);
                classify_pem(&bytes)
            }
            Blob::TooLarge { .. } => PemKind::Unknown,
        };
        self.entries.insert(id.clone(), kind);
        Ok(kind)
    }
}

/// Evaluates a walked entry for sensitive or credential filenames (D2, D2a).
///
/// For `*.pem` blobs, inspects PEM block headers within [`MAX_CONFIG_BYTES`]:
/// public certificates/keys without private key blocks are omitted to avoid
/// false positives on CA bundles, private key blocks are elevated to `High`,
/// and unrecognized or oversized `.pem` files fail closed as `Medium`.
/// Entries under test or fixture directories are downgraded to `Low`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading a `*.pem` blob from `store` fails.
pub fn sensitive_filename_finding<S: TreeStore>(
    store: &S,
    entry: &WalkEntry<S::Id>,
) -> Result<Option<Finding>, EngineError> {
    let mut cache = PemCache::new();
    sensitive_filename_finding_cached(store, entry, &mut cache)
}

/// Same as [`sensitive_filename_finding`], reusing a per-tree [`PemCache`] to
/// deduplicate `*.pem` blob reads by object id and enforce [`MAX_TIER2_READ_BYTES`].
pub(crate) fn sensitive_filename_finding_cached<S: TreeStore>(
    store: &S,
    entry: &WalkEntry<S::Id>,
    pem_cache: &mut PemCache<S::Id>,
) -> Result<Option<Finding>, EngineError> {
    let name = entry.path.file_name();
    if !is_sensitive_filename(name) {
        return Ok(None);
    }
    let in_test = is_test_or_fixture_path(&entry.path);

    // Legacy modes such as `100664` are checked out as files, so their PEM
    // content is classified too (same rule as the autorun analyzers, G-05).
    if is_pem_filename(name) && entry.kind.is_checkout_file() {
        match pem_cache.classify(store, &entry.id)? {
            PemKind::PublicOnly => return Ok(None),
            PemKind::PrivateKey => {
                let severity = if in_test {
                    Severity::Low
                } else {
                    Severity::High
                };
                return Ok(Some(simple_finding(
                    severity,
                    SVK_SENSITIVE_FILENAME,
                    entry.path.clone(),
                    "private key material in PEM file",
                )));
            }
            PemKind::Unknown => {}
        }
    }

    let severity = if in_test {
        Severity::Low
    } else {
        Severity::Medium
    };
    Ok(Some(simple_finding(
        severity,
        SVK_SENSITIVE_FILENAME,
        entry.path.clone(),
        "sensitive or credential filename present",
    )))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PemKind {
    PrivateKey,
    PublicOnly,
    Unknown,
}

fn is_pem_filename(name: &[u8]) -> bool {
    name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".pem")
}

/// Returns `true` when any parent directory segment indicates test or fixture data.
fn is_test_or_fixture_path(path: &RepoPath) -> bool {
    let mut parts = path.as_bytes().split(|&b| b == b'/');
    // Drop the filename itself so a root-level `test.env` is not downgraded.
    let _ = parts.next_back();
    parts.any(|seg| {
        let lower: Vec<u8> = seg.iter().map(u8::to_ascii_lowercase).collect();
        matches!(
            lower.as_slice(),
            b"test"
                | b"tests"
                | b"spec"
                | b"specs"
                | b"fixture"
                | b"fixtures"
                | b"testdata"
                | b"__tests__"
                | b"mocks"
                | b"examples"
        )
    })
}

fn classify_pem(bytes: &[u8]) -> PemKind {
    const BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
    const SUFFIX: &[u8] = b"-----";

    let mut saw_public = false;
    let mut saw_unknown = false;

    for raw_line in bytes.split(|&b| b == b'\n') {
        let line = raw_line.trim_ascii();
        let Some(rest) = line.strip_prefix(BEGIN_PREFIX) else {
            continue;
        };
        let Some(label) = rest.strip_suffix(SUFFIX) else {
            continue;
        };
        if label.is_empty() {
            continue;
        }
        if contains_subslice(label, b"PRIVATE KEY") {
            return PemKind::PrivateKey;
        }
        if is_public_pem_label(label) {
            saw_public = true;
        } else {
            saw_unknown = true;
        }
    }

    if saw_public && !saw_unknown {
        PemKind::PublicOnly
    } else {
        PemKind::Unknown
    }
}

fn is_public_pem_label(label: &[u8]) -> bool {
    matches!(
        label,
        b"CERTIFICATE"
            | b"TRUSTED CERTIFICATE"
            | b"X509 CERTIFICATE"
            | b"PUBLIC KEY"
            | b"RSA PUBLIC KEY"
            | b"EC PUBLIC KEY"
            | b"CERTIFICATE REQUEST"
            | b"NEW CERTIFICATE REQUEST"
            | b"X509 CRL"
            | b"PKCS7"
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
