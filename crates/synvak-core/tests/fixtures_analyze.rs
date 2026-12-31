use std::path::PathBuf;

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_DUPLICATE_KEY, SVK_SENSITIVE_FILENAME,
    SVK_SUSPICIOUS_MODE, SVK_SYMLINK_ANOMALY, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, analyze_tree};
use synvak_core::git::{MemTreeStore, RawEntry};
use synvak_core::{Severity, SignalId, TreeRef, audit, diff};
use synvak_db::Db;
use synvak_db::fixture::{Expect, Fixture};

fn has_signal(findings: &std::collections::BTreeSet<synvak_core::Finding>, svk: &str) -> bool {
    let target = SignalId::new(svk).expect("valid SVK");
    findings.iter().any(|f| f.signal_id == target)
}

#[test]
fn embedded_db_fixtures_match_expected_outcomes() {
    let db = Db::embedded().expect("embedded db");
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../synvak-db/db/fixtures");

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
            let (store, base_root, head_root) = MemTreeStore::from_diff_case(case);
            let base_ref = base_root.as_ref().map(|id| TreeRef {
                id,
                oid: "base".into(),
            });
            let head_ref = TreeRef {
                id: &head_root,
                oid: "head".into(),
            };
            let res = diff(&store, base_ref, head_ref, db).expect("diff");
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
fn claude_project_hook_is_critical_for_cursor_and_claude_code() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let settings = store.add_blob(
        br#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo synvak-fixture"}]}]}}"#
            .to_vec(),
    );
    for file in [b"settings.json".as_slice(), b"settings.local.json"] {
        let claude_dir = store.add_tree(vec![RawEntry {
            name: file.to_vec(),
            mode: 0o100_644,
            id: settings,
        }]);
        let root = store.add_tree(vec![RawEntry {
            name: b".claude".to_vec(),
            mode: 0o040_000,
            id: claude_dir,
        }]);

        let rep = audit(
            &store,
            TreeRef {
                id: &root,
                oid: "head".into(),
            },
            db,
        )
        .expect("audit");
        assert!(
            rep.findings.iter().any(|f| {
                f.db_entry_id.as_deref() == Some("agent.claude.hooks")
                    && f.severity == Severity::Critical
            }),
            "Claude project hook must be critical: {:?}",
            rep.findings
        );
    }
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
fn detects_x6_root_dir_symlink_and_nested_file_symlink_vectors() {
    let db = Db::embedded().expect("embedded db");

    // Vector A: `.vscode -> .` with `tasks.json` at repo root.
    let mut store_a = MemTreeStore::new();
    let dot_link = store_a.add_blob(b".".to_vec());
    let tasks_blob = store_a.add_blob(
        br#"{"tasks":[{"command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#
            .to_vec(),
    );
    let root_a = store_a.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o120_000,
            id: dot_link,
        },
        RawEntry {
            name: b"tasks.json".to_vec(),
            mode: 0o100_644,
            id: tasks_blob,
        },
    ]);
    let res_a = analyze_tree(&store_a, Some(&root_a), db).expect("analyze Vector A");
    assert!(
        res_a.findings.iter().any(|f| {
            f.db_entry_id.as_deref() == Some("ide.vscode.tasks-folder-open")
                && f.path.as_bytes() == b".vscode/tasks.json"
                && f.severity >= Severity::High
        }),
        "Vector A (.vscode -> .) must detect .vscode/tasks.json"
    );

    // Vector B: `.vscode -> payload` with `payload/tasks.json -> ../real.json`
    // and a dangling `payload/settings.json -> missing.json`.
    let mut store_b = MemTreeStore::new();
    let payload_link = store_b.add_blob(b"payload".to_vec());
    let file_link = store_b.add_blob(b"../real.json".to_vec());
    let dangling_link = store_b.add_blob(b"missing.json".to_vec());
    let real_blob = store_b.add_blob(
        br#"{"tasks":[{"command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#
            .to_vec(),
    );
    let payload_dir = store_b.add_tree(vec![
        RawEntry {
            name: b"settings.json".to_vec(),
            mode: 0o120_000,
            id: dangling_link,
        },
        RawEntry {
            name: b"tasks.json".to_vec(),
            mode: 0o120_000,
            id: file_link,
        },
    ]);
    let root_b = store_b.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o120_000,
            id: payload_link,
        },
        RawEntry {
            name: b"payload".to_vec(),
            mode: 0o040_000,
            id: payload_dir,
        },
        RawEntry {
            name: b"real.json".to_vec(),
            mode: 0o100_644,
            id: real_blob,
        },
    ]);
    let res_b = analyze_tree(&store_b, Some(&root_b), db).expect("analyze Vector B");
    assert!(
        res_b.findings.iter().any(|f| {
            f.db_entry_id.as_deref() == Some("ide.vscode.tasks-folder-open")
                && f.path.as_bytes() == b".vscode/tasks.json"
                && f.severity >= Severity::High
        }),
        "Vector B (.vscode -> payload, payload/tasks.json -> ../real.json) must detect .vscode/tasks.json"
    );
    assert!(
        res_b.findings.iter().any(|f| {
            f.signal_id == SignalId::new(SVK_SYMLINK_ANOMALY).expect("valid")
                && f.path.as_bytes() == b".vscode/settings.json"
                && f.severity == Severity::High
        }),
        "dangling file symlink inside linked dir at catalog path must emit SVK5003 High"
    );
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

#[test]
fn diff_reports_in_place_modified_autorun_configs_and_suppresses_unchanged() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let base_tasks = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"label":"dev","type":"shell","command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );
    let head_tasks = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"label":"dev","type":"shell","command":"echo synvak-fixture-modified","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );
    let base_pkg = store.add_blob(
        br#"{"name":"synvak-fixture","scripts":{"postinstall":"echo synvak-fixture"}}"#.to_vec(),
    );
    let head_pkg = store.add_blob(
        br#"{"name":"synvak-fixture","scripts":{"postinstall":"echo synvak-fixture-modified"}}"#
            .to_vec(),
    );
    let unchanged_envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());

    let base_vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: base_tasks,
    }]);
    let head_vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: head_tasks,
    }]);

    let base = store.add_tree(vec![
        RawEntry {
            name: b".envrc".to_vec(),
            mode: 0o100_644,
            id: unchanged_envrc,
        },
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: base_vscode,
        },
        RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: base_pkg,
        },
    ]);
    let head = store.add_tree(vec![
        RawEntry {
            name: b".envrc".to_vec(),
            mode: 0o100_644,
            id: unchanged_envrc,
        },
        RawEntry {
            name: b".vscode".to_vec(),
            mode: 0o040_000,
            id: head_vscode,
        },
        RawEntry {
            name: b"package.json".to_vec(),
            mode: 0o100_644,
            id: head_pkg,
        },
    ]);

    let rep = diff(
        &store,
        Some(TreeRef {
            id: &base,
            oid: "base1".into(),
        }),
        TreeRef {
            id: &head,
            oid: "head1".into(),
        },
        db,
    )
    .expect("diff");

    assert!(
        rep.findings.iter().any(|f| {
            f.db_entry_id.as_deref() == Some("ide.vscode.tasks-folder-open")
                && f.severity >= Severity::High
        }),
        "modified .vscode/tasks.json must be reported in diff"
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.db_entry_id.as_deref() == Some("pkg.npm.install-scripts")
                && f.severity == Severity::Medium
        }),
        "modified package.json must be reported in diff"
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.db_entry_id.as_deref() == Some("shell.direnv.envrc")),
        "unchanged .envrc must remain subtracted in diff"
    );
}
