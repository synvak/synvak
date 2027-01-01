//! Algebraic determinism and fail-closed property tests (ADR-0006 §3.1).
//!
//! Covers the properties currently enforced below; ignore antisymmetry is
//! still pending and tracked in `docs/roadmap.md` (step 0.6-A1):
//! 1. Identity: `diff(T, T) == ∅`.
//! 2. Unification: `audit(T) == diff(∅, T)`.
//! 3. Input permutation invariance: `f(perm(X)) == f(X)`.
//! 4. Thread commutativity: `f(X, threads=1) == f(X, threads=N)`.
//! 5. Canonicalization idempotency: `canon(canon(x)) == canon(x)`.
//! 6. Fail-closed monotonicity: truncating or structurally corrupting a valid
//!    exec-config always yields `>= 1` finding.
//! 7. Sticky fail-closed in `diff`: any `SVK9002`/`SVK9003` finding present in
//!    `audit(head)` is never subtracted by `diff(base, head)` when `base != head`.
//! 8. Base-independence: adding arbitrary unrelated benign files to `head` never
//!    hides a modified exec-config finding in `diff(base, head)`.

use std::collections::BTreeSet;
use std::thread;

use proptest::prelude::*;
use synvak_core::Severity;
use synvak_core::analyzers::signals::{SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY};
use synvak_core::engine::{ReportWarning, TreeRef, audit, diff};
use synvak_core::git::{MemId, MemTreeStore, RawEntry, Resolution, TreeIndex, walk};
use synvak_core::output::{TextOptions, render_json, render_text};
use synvak_core::path::RepoPath;
use synvak_db::Db;

#[derive(Clone, Debug)]
struct SpecEntry {
    name: &'static [u8],
    mode: u16,
    content: &'static [u8],
}

const CATALOG_FILES: &[SpecEntry] = &[
    SpecEntry {
        name: b".envrc",
        mode: 0o100_644,
        content: b"echo synvak-fixture\n",
    },
    SpecEntry {
        name: b"package.json",
        mode: 0o100_644,
        content: br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture"}}"#,
    },
    SpecEntry {
        name: b"package.json",
        mode: 0o100_755,
        content: br#"{"name":"x","scripts":{"test":"echo synvak-fixture"}}"#,
    },
    SpecEntry {
        name: b".mcp.json",
        mode: 0o100_644,
        content: br#"{"mcpServers":{"s":{"type":"stdio","command":"echo"}}}"#,
    },
    SpecEntry {
        name: b"setup.py",
        mode: 0o100_644,
        content: b"# echo synvak-fixture\n",
    },
    SpecEntry {
        name: b".env",
        mode: 0o100_644,
        content: b"SECRET=1\n",
    },
    SpecEntry {
        name: b"README.md",
        mode: 0o100_644,
        content: b"# fixture\n",
    },
    SpecEntry {
        name: b"link.txt",
        mode: 0o120_000,
        content: b"README.md",
    },
    SpecEntry {
        name: b"escape.txt",
        mode: 0o120_000,
        content: b"../outside",
    },
    SpecEntry {
        name: b"odd.bin",
        mode: 0o100_664,
        content: b"data",
    },
];

/// Builds a synthetic root tree from a deduplicated subset of `CATALOG_FILES`
/// in the exact order given by `indices`.
fn build_tree(store: &mut MemTreeStore, indices: &[usize]) -> MemId {
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut entries = Vec::new();
    for &idx in indices {
        let spec = &CATALOG_FILES[idx % CATALOG_FILES.len()];
        if seen.insert(spec.name) {
            let blob = store.add_blob(spec.content.to_vec());
            entries.push(RawEntry {
                name: spec.name.to_vec(),
                mode: spec.mode,
                id: blob,
            });
        }
    }
    store.add_tree(entries)
}

fn index_vec() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(0..CATALOG_FILES.len(), 0..=CATALOG_FILES.len())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Law 1: `diff(T, T) == ∅` with deterministic `BaseEqualsHead` warning.
    #[test]
    fn law_identity_diff_self_is_empty(indices in index_vec()) {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let tree = build_tree(&mut store, &indices);

        let rep = diff(
            &store,
            Some(TreeRef { id: &tree, oid: "same".into() }),
            TreeRef { id: &tree, oid: "same".into() },
            db,
        )
        .expect("diff");

        prop_assert!(rep.findings.is_empty());
        prop_assert_eq!(rep.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
    }

    /// Law 2: `audit(T)` equals `diff(empty_tree, T)` in findings and metrics,
    /// and equals `diff(None, T)` byte-for-byte.
    #[test]
    fn law_unification_audit_equals_diff_from_empty(indices in index_vec()) {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let empty = store.add_tree(Vec::new());
        let head = build_tree(&mut store, &indices);

        let audited = audit(&store, TreeRef { id: &head, oid: "h".into() }, db).expect("audit");
        let diff_none = diff(&store, None, TreeRef { id: &head, oid: "h".into() }, db).expect("diff");
        let diff_empty = diff(
            &store,
            Some(TreeRef { id: &empty, oid: "empty".into() }),
            TreeRef { id: &head, oid: "h".into() },
            db,
        )
        .expect("diff empty");

        prop_assert_eq!(render_json(&audited), render_json(&diff_none));
        let plain = TextOptions { color: false };
        prop_assert_eq!(
            render_text(&audited, plain, db),
            render_text(&diff_none, plain, db)
        );
        prop_assert_eq!(audited.findings, diff_empty.findings);
        prop_assert_eq!(audited.scope.files_scanned, diff_empty.scope.files_scanned);
        prop_assert_eq!(audited.scope.files_skipped, diff_empty.scope.files_skipped);
        prop_assert_eq!(audited.scope.db_sha256, diff_empty.scope.db_sha256);
    }

    /// Law 3: permuting tree entry order produces byte-identical JSON and text reports.
    #[test]
    fn law_input_permutation_invariance(
        base_indices in index_vec(),
        perm in Just((0..CATALOG_FILES.len()).collect::<Vec<_>>()).prop_shuffle(),
    ) {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();

        // Keep the same deduplicated subset, then insert it in permuted order.
        let mut unique: Vec<usize> = Vec::new();
        let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
        for idx in base_indices {
            if seen.insert(CATALOG_FILES[idx].name) {
                unique.push(idx);
            }
        }
        let permuted: Vec<usize> = perm.into_iter().filter(|i| unique.contains(i)).collect();

        let tree_a = build_tree(&mut store, &unique);
        let tree_b = build_tree(&mut store, &permuted);

        let rep_a = audit(&store, TreeRef { id: &tree_a, oid: "head".into() }, db).expect("a");
        let rep_b = audit(&store, TreeRef { id: &tree_b, oid: "head".into() }, db).expect("b");

        prop_assert_eq!(render_json(&rep_a), render_json(&rep_b));
        let plain = TextOptions { color: false };
        prop_assert_eq!(
            render_text(&rep_a, plain, db),
            render_text(&rep_b, plain, db)
        );
    }

    /// Law 4: running analysis across multiple threads produces byte-identical output
    /// to single-threaded execution.
    #[test]
    fn law_thread_commutativity(base_idx in index_vec(), head_idx in index_vec()) {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let base = build_tree(&mut store, &base_idx);
        let head = build_tree(&mut store, &head_idx);

        let baseline = diff(
            &store,
            Some(TreeRef { id: &base, oid: "b".into() }),
            TreeRef { id: &head, oid: "h".into() },
            db,
        )
        .expect("baseline");
        let plain = TextOptions { color: false };
        let expected_json = render_json(&baseline);
        let expected_text = render_text(&baseline, plain, db);

        thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let rep = diff(
                            &store,
                            Some(TreeRef { id: &base, oid: "b".into() }),
                            TreeRef { id: &head, oid: "h".into() },
                            db,
                        )
                        .expect("worker");
                        (render_json(&rep), render_text(&rep, plain, db))
                    })
                })
                .collect();
            for handle in handles {
                let (json, text) = handle.join().expect("thread join");
                assert_eq!(json, expected_json);
                assert_eq!(text, expected_text);
            }
        });
    }

    /// Law 5: symlink resolution and canonical finding sets are idempotent.
    #[test]
    fn law_canonicalization_idempotency(indices in index_vec()) {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let tree = build_tree(&mut store, &indices);

        let walked = walk(&store, Some(&tree)).expect("walk");
        let index = TreeIndex::from_walk(&store, &walked).expect("index");
        for entry in &walked.entries {
            if let Resolution::Path(resolved) = index.resolve(&entry.path) {
                prop_assert_eq!(index.resolve(&resolved), Resolution::Path(resolved));
            }
        }

        let rep = audit(&store, TreeRef { id: &tree, oid: "h".into() }, db).expect("audit");
        let once: Vec<_> = rep.findings.iter().cloned().collect();
        let twice: Vec<_> = once.iter().cloned().collect::<BTreeSet<_>>().into_iter().collect();
        prop_assert_eq!(once, twice);

        // RepoPath round-trip through raw bytes is idempotent.
        for entry in &walked.entries {
            let again = RepoPath::new(entry.path.as_bytes().to_vec()).expect("valid path");
            prop_assert_eq!(again, entry.path.clone());
        }
    }

    /// Law 6: truncating or structurally corrupting a valid JSON exec-config
    /// always yields `>= 1` finding (never fails open to zero findings).
    #[test]
    fn law_fail_closed_monotonicity_truncation(
        config_idx in 0usize..3,
        cut_ratio in 0usize..=100,
    ) {
        const CONFIGS: &[(&[u8], &[u8])] = &[
            (
                b"package.json",
                br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture"}}"#,
            ),
            (
                b".mcp.json",
                br#"{"mcpServers":{"s":{"type":"stdio","command":"echo"}}}"#,
            ),
            (
                b".devcontainer.json",
                br#"{"name":"x","initializeCommand":"echo synvak-fixture"}"#,
            ),
        ];

        let (path, valid_bytes) = CONFIGS[config_idx];
        let cut = (valid_bytes.len() * cut_ratio) / 100;
        let truncated = valid_bytes[..cut].to_vec();

        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let blob = store.add_blob(truncated);
        let head = store.add_tree(vec![RawEntry {
            name: path.to_vec(),
            mode: 0o100_644,
            id: blob,
        }]);

        let rep = audit(&store, TreeRef { id: &head, oid: "h".into() }, db).expect("audit");
        prop_assert!(
            !rep.findings.is_empty(),
            "truncating {:?} at {cut}/{} must fail closed with >= 1 finding",
            String::from_utf8_lossy(path),
            valid_bytes.len()
        );
    }

    /// Law 6b: injecting syntax-breaking bytes into a valid JSON exec-config
    /// always yields `>= 1` finding.
    #[test]
    fn law_fail_closed_monotonicity_corruption(
        offset in 0usize..64,
        corrupt_byte in prop_oneof![Just(0x00u8), Just(0x1fu8), Just(0xffu8), Just(b'"')],
    ) {
        let valid = br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture"}}"#;
        let pos = offset % valid.len();
        let mut mutated = valid.to_vec();
        mutated.insert(pos, corrupt_byte);

        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let blob = store.add_blob(mutated);
        let head = store.add_tree(vec![RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: blob,
        }]);

        let rep = audit(&store, TreeRef { id: &head, oid: "h".into() }, db).expect("audit");
        prop_assert!(
            !rep.findings.is_empty(),
            "corrupting package.json at {pos} with 0x{corrupt_byte:02x} must fail closed"
        );
    }

    /// Law 7 (Sticky fail-closed): when `base != head`, every `SVK9002`/`SVK9003`
    /// finding emitted by `audit(head)` must survive `diff(base, head)` even if
    /// the identical unparseable config also existed in `base`. A strict JSON
    /// syntax error survives at `medium`.
    #[test]
    fn law_sticky_fail_closed_in_diff(
        base_extra in index_vec(),
        cut_ratio in 0usize..95,
    ) {
        let valid = br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture"}}"#;
        let cut = (valid.len() * cut_ratio) / 100;
        let broken = valid[..cut].to_vec();

        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let broken_blob = store.add_blob(broken);
        let r1 = store.add_blob(b"v1\n".to_vec());
        let r2 = store.add_blob(b"v2\n".to_vec());

        // Build base and head both containing the same broken `package.json`,
        // differing in `README.md` so `base != head`.
        let mut seen: BTreeSet<&[u8]> = BTreeSet::from([b"package.json".as_slice(), b"README.md".as_slice()]);
        let mut common = vec![RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: broken_blob,
        }];
        for idx in base_extra {
            let spec = &CATALOG_FILES[idx % CATALOG_FILES.len()];
            if seen.insert(spec.name) {
                let b = store.add_blob(spec.content.to_vec());
                common.push(RawEntry {
                    name: spec.name.to_vec(),
                    mode: spec.mode,
                    id: b,
                });
            }
        }
        let mut base_entries = common.clone();
        base_entries.push(RawEntry { name: b"README.md".to_vec(), mode: 0o100_644, id: r1 });
        let mut head_entries = common;
        head_entries.push(RawEntry { name: b"README.md".to_vec(), mode: 0o100_644, id: r2 });

        let base = store.add_tree(base_entries);
        let head = store.add_tree(head_entries);

        let audited = audit(&store, TreeRef { id: &head, oid: "h".into() }, db).expect("audit");
        let diffed = diff(
            &store,
            Some(TreeRef { id: &base, oid: "b".into() }),
            TreeRef { id: &head, oid: "h".into() },
            db,
        )
        .expect("diff");

        for f in audited.findings.iter().filter(|f| {
            matches!(
                f.signal_id.as_str(),
                SVK_UNANALYZED_FILE | SVK_UNANALYZED_TREE_ENTRY
            )
        }) {
            // ADR-0009 §4: only an unchanged strict JSON syntax error is lowered.
            let mut expected = f.clone();
            if f.severity == Severity::High && f.message == "tier-1 strict JSON syntax error" {
                expected.severity = Severity::Medium;
            }
            prop_assert!(
                diffed.findings.contains(&expected),
                "diff() must never subtract fail-closed finding {:?}",
                f
            );
        }
    }

    /// Law 8 (Base-independence): adding arbitrary benign files to `head` never
    /// suppresses a modified exec-config finding in `diff(base, head)`.
    #[test]
    fn law_base_independence_benign_head_padding(
        pad_count in 1usize..16,
        prefix_byte in prop_oneof![Just(b'!'), Just(b'0'), Just(b'a'), Just(b'z')],
    ) {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let pkg_v1 = store.add_blob(
            br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture v1"}}"#.to_vec(),
        );
        let pkg_v2 = store.add_blob(
            br#"{"name":"x","scripts":{"postinstall":"echo synvak-fixture v2"}}"#.to_vec(),
        );
        let benign = store.add_blob(b"plain text\n".to_vec());

        let base = store.add_tree(vec![RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: pkg_v1,
        }]);
        let mut head_entries = vec![RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: pkg_v2,
        }];
        for i in 0..pad_count {
            let mut name = vec![prefix_byte];
            name.extend_from_slice(format!("benign_{i:02}.txt").as_bytes());
            head_entries.push(RawEntry {
                name,
                mode: 0o100_644,
                id: benign,
            });
        }
        let head = store.add_tree(head_entries);

        let rep = diff(
            &store,
            Some(TreeRef { id: &base, oid: "b".into() }),
            TreeRef { id: &head, oid: "h".into() },
            db,
        )
        .expect("diff");

        prop_assert!(
            rep.findings.iter().any(|f| f.path.as_bytes() == b"package.json"),
            "modified package.json must always be reported regardless of benign head padding"
        );
    }
}
