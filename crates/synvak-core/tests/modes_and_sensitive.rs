//! Integration tests for A7c git mode transitions and D2a sensitive filename heuristics.

use synvak_core::analyzers::signals::{SVK_SENSITIVE_FILENAME, SVK_SUSPICIOUS_MODE};
use synvak_core::analyzers::tree::MAX_CONFIG_BYTES;
use synvak_core::engine::{TreeRef, audit, diff};
use synvak_core::finding::Severity;
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_db::Db;

/// Builds a synthetic PEM block at runtime so the CI private-key-header grep
/// never sees a literal private-key header in tracked Rust source files.
fn pem_block(label: &str) -> Vec<u8> {
    format!("-----BEGIN {label}-----\nZmFrZS1maXh0dXJl\n-----END {label}-----\n").into_bytes()
}

fn entry(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode,
        id,
    }
}

#[test]
fn a7c_regular_to_symlink_and_gitlink_are_high() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let regular = store.add_blob(b"hello\n".to_vec());
    let target = store.add_blob(b"other.txt".to_vec());
    let other = store.add_blob(b"other\n".to_vec());

    let base = store.add_tree(vec![
        entry(b"a.txt", 0o100_644, regular),
        entry(b"b.txt", 0o100_644, regular),
        entry(b"other.txt", 0o100_644, other),
    ]);
    let head = store.add_tree(vec![
        entry(b"a.txt", 0o120_000, target),
        entry(b"b.txt", 0o160_000, regular),
        entry(b"other.txt", 0o100_644, other),
    ]);

    let rep = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "base".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("diff");

    let modes: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_SUSPICIOUS_MODE)
        .collect();
    assert_eq!(modes.len(), 2, "findings: {modes:?}");
    assert!(modes.iter().all(|f| f.severity == Severity::High));
    assert!(
        modes
            .iter()
            .any(|f| f.path.as_bytes() == b"a.txt" && f.message.contains("symlink"))
    );
    assert!(
        modes
            .iter()
            .any(|f| f.path.as_bytes() == b"b.txt" && f.message.contains("gitlink"))
    );
}

#[test]
fn a7c_symlink_to_regular_is_medium_and_chmod_only_is_ignored() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let target = store.add_blob(b"other.txt".to_vec());
    let script = store.add_blob(b"#!/bin/sh\necho hi\n".to_vec());

    let base = store.add_tree(vec![
        entry(b"link.txt", 0o120_000, target),
        entry(b"run.sh", 0o100_644, script),
    ]);
    let head = store.add_tree(vec![
        entry(b"link.txt", 0o100_644, target),
        entry(b"run.sh", 0o100_755, script),
    ]);

    let rep = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "base".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("diff");

    let modes: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_SUSPICIOUS_MODE)
        .collect();
    assert_eq!(modes.len(), 1, "findings: {modes:?}");
    assert_eq!(modes[0].path.as_bytes(), b"link.txt");
    assert_eq!(modes[0].severity, Severity::Medium);
}

#[test]
fn a7c_preserves_audit_equals_diff_from_empty_tree() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let target = store.add_blob(b"other.txt".to_vec());
    let other = store.add_blob(b"ok\n".to_vec());
    let empty = store.add_tree(Vec::new());
    let head = store.add_tree(vec![
        entry(b"link.txt", 0o120_000, target),
        entry(b"other.txt", 0o100_644, other),
    ]);

    let audited = audit(
        &store,
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    let diffed = diff(
        &store,
        Some(TreeRef {
            id: &empty,
            oid: "empty".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("diff");

    assert_eq!(audited.findings, diffed.findings);
    assert!(
        audited
            .findings
            .iter()
            .all(|f| f.signal_id.as_str() != SVK_SUSPICIOUS_MODE)
    );
}

#[test]
fn d2a_pem_distinguishes_public_cert_private_key_and_corrupt_fail_closed() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let public_cert = store.add_blob(pem_block("CERTIFICATE"));
    let private_key = store.add_blob(pem_block("RSA PRIVATE KEY"));
    let mut mixed_bytes = pem_block("CERTIFICATE");
    mixed_bytes.extend_from_slice(&pem_block("PRIVATE KEY"));
    let mixed_bundle = store.add_blob(mixed_bytes);
    let opaque = store.add_blob(b"not a pem header\n".to_vec());
    let oversized = store.add_blob(vec![
        b'A';
        usize::try_from(MAX_CONFIG_BYTES + 1).expect("fit")
    ]);

    let head = store.add_tree(vec![
        entry(b"cacert.pem", 0o100_644, public_cert),
        entry(b"server.pem", 0o100_644, private_key),
        entry(b"bundle.pem", 0o100_644, mixed_bundle),
        entry(b"opaque.pem", 0o100_644, opaque),
        entry(b"huge.pem", 0o100_644, oversized),
    ]);

    let rep = audit(
        &store,
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    let by_path: Vec<(&[u8], Severity)> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_SENSITIVE_FILENAME)
        .map(|f| (f.path.as_bytes(), f.severity))
        .collect();

    assert!(
        !by_path.iter().any(|(p, _)| *p == b"cacert.pem"),
        "{by_path:?}"
    );
    assert!(by_path.contains(&(b"server.pem", Severity::High)));
    assert!(by_path.contains(&(b"bundle.pem", Severity::High)));
    assert!(by_path.contains(&(b"opaque.pem", Severity::Medium)));
    assert!(by_path.contains(&(b"huge.pem", Severity::Medium)));
}

#[test]
fn d2a_test_and_fixture_directories_lower_severity_only_for_nested_paths() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let env_blob = store.add_blob(b"TOKEN=fake\n".to_vec());
    let key_blob = store.add_blob(pem_block("EC PRIVATE KEY"));
    let tests_dir = store.add_tree(vec![
        entry(b".env", 0o100_644, env_blob),
        entry(b"client.pem", 0o100_644, key_blob),
    ]);
    let head = store.add_tree(vec![
        entry(b"tests", 0o040_000, tests_dir),
        entry(b".env", 0o100_644, env_blob),
        entry(b".env.example", 0o100_644, env_blob),
    ]);

    let rep = audit(
        &store,
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    let by_path: Vec<(&[u8], Severity)> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_SENSITIVE_FILENAME)
        .map(|f| (f.path.as_bytes(), f.severity))
        .collect();

    assert!(by_path.contains(&(b"tests/.env", Severity::Low)));
    assert!(by_path.contains(&(b"tests/client.pem", Severity::Low)));
    assert!(by_path.contains(&(b".env", Severity::Medium)));
    assert!(!by_path.iter().any(|(p, _)| *p == b".env.example"));
}

/// R-01: git checks out `100664` as a regular file, so a PEM in that legacy
/// mode is classified by content like any other: private key -> High,
/// public-only certificate -> no finding. A non-file unknown mode (`160664`)
/// is never read and stays a fail-closed Medium, even with public-only content.
#[test]
fn d2a_pem_in_legacy_regular_mode_is_classified_by_content() {
    const LEGACY: u16 = 0o100_664;
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let public_cert = store.add_blob(pem_block("CERTIFICATE"));
    let private_key = store.add_blob(pem_block("OPENSSH PRIVATE KEY"));
    let head = store.add_tree(vec![
        entry(b"cacert.pem", LEGACY, public_cert),
        entry(b"server.pem", LEGACY, private_key),
        entry(b"odd.pem", 0o160_664, public_cert),
    ]);

    let rep = audit(
        &store,
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    let by_path: Vec<(&[u8], Severity)> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_SENSITIVE_FILENAME)
        .map(|f| (f.path.as_bytes(), f.severity))
        .collect();

    assert_eq!(
        by_path,
        vec![
            (&b"odd.pem"[..], Severity::Medium),
            (&b"server.pem"[..], Severity::High),
        ]
    );
}

#[test]
fn legacy_mode_transition_with_same_blob_is_not_subtracted_in_diff() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"#!/bin/sh\necho synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![entry(b"script.sh", 0o100_664, blob)]);
    let head = store.add_tree(vec![entry(b"script.sh", 0o100_775, blob)]);

    let rep = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "base".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head".into(),
        },
        db,
    )
    .expect("diff");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_SUSPICIOUS_MODE
                && f.path.as_bytes() == b"script.sh"),
        "legacy 100664 -> 100775 transition must not be subtracted: {:?}",
        rep.findings
    );
}
