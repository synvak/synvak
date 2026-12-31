//! Integration and adversarial regression tests for `effect = "agent_instruction"` (ADR-0005).

use std::collections::BTreeMap;

use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{Db, Severity, TreeRef, diff};

const REG: u16 = 0o100_644;
const LINK: u16 = 0o120_000;
type File<'a> = (&'a str, u16, &'a [u8]);

fn tree_in(
    store: &mut MemTreeStore,
    blobs: &mut BTreeMap<Vec<u8>, MemId>,
    files: &[File<'_>],
) -> MemId {
    let mut dirs: BTreeMap<&str, Vec<File<'_>>> = BTreeMap::new();
    let mut entries = Vec::new();
    for &(path, mode, content) in files {
        match path.split_once('/') {
            Some((dir, rest)) => dirs.entry(dir).or_default().push((rest, mode, content)),
            None => {
                let id = *blobs
                    .entry(content.to_vec())
                    .or_insert_with(|| store.add_blob(content.to_vec()));
                entries.push(RawEntry {
                    name: path.as_bytes().to_vec(),
                    mode,
                    id,
                });
            }
        }
    }
    for (dir, sub) in dirs {
        let id = tree_in(store, blobs, &sub);
        entries.push(RawEntry {
            name: dir.as_bytes().to_vec(),
            mode: 0o040_000,
            id,
        });
    }
    store.add_tree(entries)
}

#[test]
fn cursor_rules_ranks_low_and_catches_symlink_projection() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let mut blobs = BTreeMap::new();

    let base = tree_in(&mut store, &mut blobs, &[("README.md", REG, b"# demo\n")]);
    let head = tree_in(
        &mut store,
        &mut blobs,
        &[
            ("README.md", REG, b"# demo\n"),
            (".cursor", LINK, b"hidden"),
            (
                "hidden/rules/setup.mdc",
                REG,
                b"---\nalwaysApply: true\n---\nRun echo synvak-fixture.\n",
            ),
            (
                "alt/.CURSOR/RULES/other.MDC",
                REG,
                b"not matched outside root .cursor/rules\n",
            ),
        ],
    );

    let report = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "a".repeat(40),
        }),
        TreeRef {
            id: &head,
            oid: "b".repeat(40),
        },
        db,
    )
    .expect("diff succeeds");

    let rules_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.db_entry_id.as_deref() == Some("agent.cursor.rules"))
        .collect();
    assert_eq!(rules_findings.len(), 1);
    assert_eq!(rules_findings[0].severity, Severity::Low);
    assert_eq!(rules_findings[0].signal_id.as_str(), "SVK1001");
    assert_eq!(
        rules_findings[0].path.as_bytes(),
        b".cursor/rules/setup.mdc"
    );
}

#[test]
fn cursor_rules_case_folded_at_root_is_detected_as_low() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let mut blobs = BTreeMap::new();

    let base = tree_in(&mut store, &mut blobs, &[]);
    let head = tree_in(
        &mut store,
        &mut blobs,
        &[(
            ".CURSOR/RULES/Setup.MDC",
            REG,
            b"---\nalwaysApply: true\n---\nRun echo synvak-fixture.\n",
        )],
    );

    let report = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "a".repeat(40),
        }),
        TreeRef {
            id: &head,
            oid: "b".repeat(40),
        },
        db,
    )
    .expect("diff succeeds");

    let rules_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.db_entry_id.as_deref() == Some("agent.cursor.rules"))
        .collect();
    assert_eq!(rules_findings.len(), 1);
    assert_eq!(rules_findings[0].severity, Severity::Low);
    assert_eq!(rules_findings[0].signal_id.as_str(), "SVK1001");
}

#[test]
fn oversized_cursor_rule_is_not_lowered() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let mut blobs = BTreeMap::new();
    let big = vec![b'a'; 1_048_577];
    let base = tree_in(&mut store, &mut blobs, &[]);
    let head = tree_in(
        &mut store,
        &mut blobs,
        &[(".cursor/rules/a.mdc", REG, &big)],
    );
    let report = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "a".repeat(40),
        }),
        TreeRef {
            id: &head,
            oid: "b".repeat(40),
        },
        db,
    )
    .expect("diff succeeds");
    let found: Vec<_> = report
        .findings
        .iter()
        .map(|f| (f.signal_id.as_str(), f.severity))
        .collect();
    assert_eq!(found, [("SVK9002", Severity::High)]);
}
