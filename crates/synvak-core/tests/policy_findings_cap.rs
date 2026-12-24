#![forbid(unsafe_code)]

//! Adversarial regression tests: a findings flood must never push the policy
//! findings (`SVK9004`, `SVK9005`) out of a capped report.

use std::collections::BTreeSet;

use synvak_core::analyzers::budget::{FindingSink, MAX_FINDINGS};
use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CONFIG_EXPIRY, SVK_CONFIG_TAMPER, SVK_UNANALYZED_FILE, simple_finding,
};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{Db, Finding, RepoPath, Severity, TreeRef, diff_with_policy};

const JUN_02_2026: i64 = 1_780_358_400;

fn entry(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode,
        id,
    }
}

/// Diffs a `base` holding `policy` against a `head` holding `head_policy` plus
/// more `.envrc` files than the report can keep.
fn flooded_diff(policy: &str, head_policy: &str) -> BTreeSet<Finding> {
    let mut store = MemTreeStore::new();
    let old = store.add_blob(policy.as_bytes().to_vec());
    let new = store.add_blob(head_policy.as_bytes().to_vec());
    let blob = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let leaf = store.add_tree(vec![entry(b".envrc", 0o100_644, blob)]);
    let base = store.add_tree(vec![
        entry(b"README.md", 0o100_644, blob),
        entry(b"synvak.toml", 0o100_644, old),
    ]);
    let mut children: Vec<_> = (0..=MAX_FINDINGS)
        .map(|i| entry(format!("d{i:05}").as_bytes(), 0o040_000, leaf))
        .collect();
    children.push(entry(b"README.md", 0o100_644, blob));
    children.push(entry(b"synvak.toml", 0o100_644, new));
    let head = store.add_tree(children);
    let tref = |id, oid: &str| TreeRef {
        id,
        oid: oid.into(),
    };
    diff_with_policy(
        &store,
        Some(tref(&base, "base")),
        tref(&head, "head"),
        Db::embedded().expect("db"),
        None,
        Some(JUN_02_2026),
    )
    .expect("diff")
    .findings
}

fn sentinel(findings: &BTreeSet<Finding>) -> Option<Severity> {
    findings
        .iter()
        .find(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE && f.path.as_bytes() == b"<repository>"
        })
        .map(|f| f.severity)
}

fn has(findings: &BTreeSet<Finding>, svk: &str) -> bool {
    findings.iter().any(|f| f.signal_id.as_str() == svk)
}

fn finding(severity: Severity, svk: &'static str, path: &str) -> Finding {
    let path = RepoPath::new(path.as_bytes().to_vec()).expect("path");
    simple_finding(severity, svk, path, "test")
}

fn flood(severity: Severity) -> impl Iterator<Item = Finding> {
    (0..=MAX_FINDINGS).map(move |i| finding(severity, SVK_AUTORUN_MATCH, &format!("f{i:05}")))
}

fn retained(findings: impl Iterator<Item = Finding>) -> BTreeSet<Finding> {
    let mut sink = FindingSink::new();
    for f in findings {
        sink.insert(f);
    }
    sink.finish().expect("finish")
}

#[test]
fn flood_in_diff_keeps_svk9004() {
    let findings = flooded_diff("fail_on = \"high\"\n", "fail_on = \"none\"\n");
    assert_eq!(sentinel(&findings), Some(Severity::High));
    assert_eq!(findings.len(), MAX_FINDINGS + 1);
    assert!(has(&findings, SVK_CONFIG_TAMPER));
}

#[test]
fn flood_in_diff_keeps_svk9005() {
    let policy = "[[ignore]]\ndb_entry_id = \"shell.direnv.envrc\"\n\
expires = \"2026-06-01\"\nreason = \"temporary\"\n";
    let findings = flooded_diff(policy, policy);
    assert_eq!(sentinel(&findings), Some(Severity::High));
    assert_eq!(findings.len(), MAX_FINDINGS + 1);
    assert!(has(&findings, SVK_CONFIG_EXPIRY));
}

#[test]
fn critical_flood_keeps_policy_findings_and_critical_sentinel() {
    let policy = [
        finding(Severity::High, SVK_CONFIG_TAMPER, "synvak.toml"),
        finding(Severity::Medium, SVK_CONFIG_EXPIRY, "synvak.toml"),
    ];
    let findings = retained(flood(Severity::Critical).chain(policy));
    assert_eq!(sentinel(&findings), Some(Severity::Critical));
    assert_eq!(findings.len(), MAX_FINDINGS + 1);
    assert!(has(&findings, SVK_CONFIG_TAMPER));
    assert!(has(&findings, SVK_CONFIG_EXPIRY));
}

#[test]
fn policy_retention_does_not_depend_on_insert_order() {
    let policy = [
        finding(Severity::High, SVK_CONFIG_TAMPER, "synvak.toml"),
        finding(Severity::Medium, SVK_CONFIG_EXPIRY, "synvak.toml"),
    ];
    let first = retained(policy.clone().into_iter().chain(flood(Severity::High)));
    let last = retained(flood(Severity::High).chain(policy));
    assert_eq!(first, last);
    assert!(has(&first, SVK_CONFIG_TAMPER));
    assert!(has(&first, SVK_CONFIG_EXPIRY));
}

/// Every ASCII case variant of `synvak.toml`: one per subset of its 10 letters.
fn case_variants() -> Vec<Vec<u8>> {
    let mut variants = vec![Vec::new()];
    for &byte in b"synvak.toml" {
        let mut cases = vec![byte, byte.to_ascii_uppercase()];
        cases.dedup();
        variants = variants
            .iter()
            .flat_map(|prefix| cases.iter().map(move |&c| [&prefix[..], &[c]].concat()))
            .collect();
    }
    variants
}

#[test]
fn every_case_variant_takes_at_most_2048_slots_from_a_cut_report() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let envrc = store.add_tree(vec![entry(b".envrc", 0o100_644, blob)]);
    let policy = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    // A skipped `.git` next to a normal file: two `SVK9004` messages per variant.
    let variant = store.add_tree(vec![
        entry(b".git", 0o040_000, envrc),
        entry(b"file", 0o100_644, blob),
    ]);
    let base = store.add_tree(vec![
        entry(b"README.md", 0o100_644, blob),
        entry(b"synvak.toml", 0o100_644, policy),
    ]);
    let variants = case_variants();
    assert_eq!(variants.len(), 1024);
    let mut children: Vec<_> = variants
        .iter()
        .map(|name| entry(name, 0o040_000, variant))
        .chain((0..=MAX_FINDINGS).map(|i| entry(format!("d{i:05}").as_bytes(), 0o040_000, envrc)))
        .collect();
    children.push(entry(b"README.md", 0o100_644, blob));
    let head = store.add_tree(children);
    let tref = |id, oid: &str| TreeRef {
        id,
        oid: oid.into(),
    };

    let findings = diff_with_policy(
        &store,
        Some(tref(&base, "base")),
        tref(&head, "head"),
        Db::embedded().expect("db"),
        None,
        None,
    )
    .expect("diff")
    .findings;

    let count = |svk: &str| {
        findings
            .iter()
            .filter(|f| f.signal_id.as_str() == svk)
            .count()
    };
    assert_eq!(count(SVK_CONFIG_TAMPER), 2 * 1024);
    assert_eq!(count(SVK_AUTORUN_MATCH), MAX_FINDINGS - 2 * 1024);
    assert_eq!(findings.len(), MAX_FINDINGS + 1);
    assert!(sentinel(&findings).is_some());
}
