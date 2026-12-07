//! Regression tests for ADR-0008 §2 DoS budgets and per-blob JSON memoization.

use synvak_core::analyzers::budget::{MAX_DUPLICATE_KEYS_PER_FILE, MAX_FINDINGS};
use synvak_core::analyzers::signals::{SVK_AUTORUN_MATCH, SVK_DUPLICATE_KEY, SVK_UNANALYZED_FILE};
use synvak_core::analyzers::tree::analyze_tree;
use synvak_core::git::{MemTreeStore, RawEntry};
use synvak_core::{Severity, SignalId};
use synvak_db::Db;

#[test]
fn duplicate_keys_are_capped_per_file_with_fail_closed_summary() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    // 100 duplicate keys > MAX_DUPLICATE_KEYS_PER_FILE (64).
    let mut json = String::from("{");
    for i in 0..101 {
        if i > 0 {
            json.push(',');
        }
        json.push_str("\"k\":0");
    }
    json.push('}');

    let blob = store.add_blob(json.into_bytes());
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let root = store.add_tree(vec![RawEntry {
        name: b".vscode".to_vec(),
        mode: 0o040_000,
        id: vscode,
    }]);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    let dup_id = SignalId::new(SVK_DUPLICATE_KEY).expect("valid");
    let unanalyzed_id = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");

    let dup_count = res
        .findings
        .iter()
        .filter(|f| f.signal_id == dup_id)
        .count();
    assert_eq!(dup_count, MAX_DUPLICATE_KEYS_PER_FILE);
    assert!(
        res.findings
            .iter()
            .any(|f| f.signal_id == unanalyzed_id && f.severity == Severity::High),
        "expected High SVK9002 summary when per-file duplicate key cap is exceeded"
    );
}

#[test]
fn global_findings_cap_prevents_flood_without_starving_tier1() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    // Flood with MAX_FINDINGS + 50 sensitive `.env` files across subdirectories,
    // plus one Tier 1 `.vscode/tasks.json` placed alphabetically after `!.pad_*`.
    let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
    let tasks_blob = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );

    let mut root_entries = Vec::new();
    let total_envs = MAX_FINDINGS + 50;
    for i in 0..total_envs {
        let dir = store.add_tree(vec![RawEntry {
            name: b".env".to_vec(),
            mode: 0o100_644,
            id: env_blob,
        }]);
        root_entries.push(RawEntry {
            name: format!("!pad_{i:05}").into_bytes(),
            mode: 0o040_000,
            id: dir,
        });
    }
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: 0o100_644,
        id: tasks_blob,
    }]);
    root_entries.push(RawEntry {
        name: b".vscode".to_vec(),
        mode: 0o040_000,
        id: vscode,
    });
    let root = store.add_tree(root_entries);

    let res = analyze_tree(&store, Some(&root), db).expect("analyze");
    let autorun_id = SignalId::new(SVK_AUTORUN_MATCH).expect("valid");
    let unanalyzed_id = SignalId::new(SVK_UNANALYZED_FILE).expect("valid");

    // Capped at MAX_FINDINGS + 1 synthetic `<repository>` truncation finding.
    assert_eq!(res.findings.len(), MAX_FINDINGS + 1);
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == autorun_id
                && f.db_entry_id.as_deref() == Some("ide.vscode.tasks-folder-open")
        }),
        "Tier 1 autorun config must not be starved by Tier 2 findings flood"
    );
    assert!(
        res.findings.iter().any(|f| {
            f.signal_id == unanalyzed_id
                && f.severity == Severity::High
                && f.path.as_bytes() == b"<repository>"
        }),
        "expected fail-closed High SVK9002 truncation summary at <repository>"
    );
}
