use std::path::PathBuf;

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_DUPLICATE_KEY, SVK_SENSITIVE_FILENAME,
    SVK_SUSPICIOUS_MODE, SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, analyze_tree};
use synvak_core::git::{MemTreeStore, RawEntry};
use synvak_core::{Severity, SignalId};
use synvak_db::Db;
use synvak_db::fixture::{Expect, Fixture};

fn has_signal(findings: &std::collections::BTreeSet<synvak_core::Finding>, svk: &str) -> bool {
    let target = SignalId::new(svk).expect("valid SVK");
    findings.iter().any(|f| f.signal_id == target)
}

#[test]
fn embedded_db_fixtures_match_expected_outcomes() {
    let db = Db::embedded().expect("embedded db");
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../db/fixtures");

    let mut tested = 0usize;
    for entry in std::fs::read_dir(&fixtures_dir).expect("read db/fixtures") {
        let dir = entry.expect("dir entry").path();
        if !dir.is_dir() {
            continue;
        }
        let entry_id = dir
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf8 entry dir");
        let toml_text =
            std::fs::read_to_string(dir.join("fixture.toml")).expect("read fixture.toml");
        let fixture = Fixture::from_toml(entry_id, &toml_text, |rel| {
            std::fs::read(dir.join(rel)).ok()
        })
        .expect("valid fixture");

        for case in &fixture.cases {
            let (store, root) = MemTreeStore::from_case(case);
            let res = analyze_tree(&store, Some(&root), db).expect("analyze_tree");
            let matched = res
                .findings
                .iter()
                .any(|f| f.db_entry_id.as_deref() == Some(entry_id));

            match case.expect {
                Expect::Match => assert!(
                    matched,
                    "expected match for {entry_id} case `{}`",
                    case.name
                ),
                Expect::NoMatch => assert!(
                    !matched,
                    "expected no_match for {entry_id} case `{}`",
                    case.name
                ),
            }
            tested += 1;
        }
    }
    assert!(tested >= 3, "expected at least 3 fixture cases");
}

#[test]
fn detects_x6_directory_and_escaping_symlinks() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let payload_blob =
        store.add_blob(br#"{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}"#.to_vec());
    let payload_dir = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: payload_blob,
    }]);
    let dir_link = store.add_blob(b"payload".to_vec());
    let escape_link = store.add_blob(b"../../etc/passwd".to_vec());
    let root = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o120_000,
            id: dir_link,
        },
        RawEntry {
            name: b"escape".to_vec(),
            mode: 0o120_000,
            id: escape_link,
        },
        RawEntry {
            name: b"payload".to_vec(),
            mode: 0o040_000,
            id: payload_dir,
        },
    ]);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze_tree");
    assert!(has_signal(&res.findings, SVK_AUTORUN_MATCH));
    assert!(has_signal(&res.findings, SVK_SYMLINK_ANOMALY));
}

#[test]
fn detects_x22_duplicates_a7_modes_d2_filenames_and_case_collisions() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let dup_pkg = store.add_blob(
        br#"{"scripts":{"build":"tsc"},"scripts":{"postinstall":"echo synvak-fixture"}}"#.to_vec(),
    );
    let env_blob = store.add_blob(b"TOKEN=redacted\n".to_vec());
    let example_blob = store.add_blob(b"TOKEN=example\n".to_vec());
    let odd_blob = store.add_blob(b"data".to_vec());
    let tasks_a = store.add_blob(b"{}".to_vec());
    let tasks_b = store.add_blob(b"{}".to_vec());
    let dir_a = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: tasks_a,
    }]);
    let dir_b = store.add_tree(vec![RawEntry {
        name: b"Tasks.json".to_vec(),
        mode: 0o100_644,
        id: tasks_b,
    }]);

    let root = store.add_tree(vec![
        RawEntry {
            name: b".VSCODE".to_vec(),
            mode: 0o040_000,
            id: dir_b,
        },
        RawEntry {
            name: b".env".to_vec(),
            mode: 0o100_644,
            id: env_blob,
        },
        RawEntry {
            name: b".env.example".to_vec(),
            mode: 0o100_644,
            id: example_blob,
        },
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: dir_a,
        },
        RawEntry {
            name: b"odd".to_vec(),
            mode: 0o100_600,
            id: odd_blob,
        },
        RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_755,
            id: dup_pkg,
        },
    ]);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze_tree");
    assert!(has_signal(&res.findings, SVK_DUPLICATE_KEY));
    assert!(has_signal(&res.findings, SVK_AUTORUN_MATCH));
    assert!(has_signal(&res.findings, SVK_SUSPICIOUS_MODE));
    assert!(has_signal(&res.findings, SVK_SENSITIVE_FILENAME));
    assert!(has_signal(&res.findings, SVK_CASE_COLLISION));
    assert!(
        !res.findings
            .iter()
            .any(|f| f.path.as_bytes() == b".env.example")
    );
}

#[test]
fn emits_high_unanalyzed_on_bad_json_oversized_blob_and_skipped_entry() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let bad_json = store.add_blob(b"{not valid json".to_vec());
    let big_len = usize::try_from(MAX_CONFIG_BYTES + 1).expect("fits usize");
    let huge_blob = store.add_blob(vec![b' '; big_len]);
    let bad_name_blob = store.add_blob(b"x".to_vec());
    let vscode_dir = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: huge_blob,
    }]);

    let root = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: vscode_dir,
        },
        RawEntry {
            name: b"bad\\name".to_vec(),
            mode: 0o100_644,
            id: bad_name_blob,
        },
        RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: bad_json,
        },
    ]);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze_tree");
    assert!(has_signal(&res.findings, SVK_UNANALYZED_FILE));
    assert!(has_signal(&res.findings, SVK_UNANALYZED_TREE_ENTRY));
    assert!(
        res.findings
            .iter()
            .filter(|f| {
                f.signal_id == SignalId::new(SVK_UNANALYZED_FILE).expect("valid")
                    || f.signal_id == SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("valid")
            })
            .all(|f| f.severity == Severity::High)
    );
}
