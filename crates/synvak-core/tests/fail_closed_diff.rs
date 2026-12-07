//! Adversarial fail-closed regression tests for `diff()` and decoupled budgets.
//!
//! Guards against:
//! - Subtracting `SVK9002`/`SVK9003` sentinels when `base` and `head` both hit a budget.
//! - Treating `(None, None)` or directory symlinks as unchanged in `diff()`.
//! - Exhausting a shared `JsonCache` parse budget in `head` to blind `base` / X25.

use synvak_core::analyzers::budget::{MAX_FINDINGS, MAX_TOTAL_PARSED_BYTES};
use synvak_core::analyzers::signals::{SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY};
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, MAX_PROJECTED_SYMLINK_PATHS};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{Severity, SignalId, TreeRef, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const DIR: u16 = 0o040_000;
const LINK: u16 = 0o120_000;

fn run_diff(store: &MemTreeStore, base: MemId, head: MemId) -> synvak_core::Report {
    let db = Db::embedded().expect("embedded db");
    diff(
        store,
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
    .expect("diff")
}

/// Audit #1a: when both `base` and `head` saturate `MAX_FINDINGS`, the
/// `<repository>` `SVK9002` sentinel must NOT be subtracted in `diff()`.
#[test]
fn diff_never_subtracts_global_findings_truncation_sentinel() {
    let mut store = MemTreeStore::new();
    let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
    let readme_v1 = store.add_blob(b"v1\n".to_vec());
    let readme_v2 = store.add_blob(b"v2\n".to_vec());

    let mut base_entries = Vec::with_capacity(MAX_FINDINGS + 12);
    for i in 0..(MAX_FINDINGS + 10) {
        let dir = store.add_tree(vec![RawEntry {
            name: b".env".to_vec(),
            mode: REG,
            id: env_blob,
        }]);
        base_entries.push(RawEntry {
            name: format!("pad_{i:05}").into_bytes(),
            mode: DIR,
            id: dir,
        });
    }
    let mut head_entries = base_entries.clone();
    base_entries.push(RawEntry {
        name: b"README.md".to_vec(),
        mode: REG,
        id: readme_v1,
    });
    head_entries.push(RawEntry {
        name: b"README.md".to_vec(),
        mode: REG,
        id: readme_v2,
    });

    let base = store.add_tree(base_entries);
    let head = store.add_tree(head_entries);
    let rep = run_diff(&store, base, head);

    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == b"<repository>"
        }),
        "saturated diff must retain High SVK9002 at <repository>, got {} findings",
        rep.findings.len()
    );
}

/// Audit #1b: when both `base` and `head` exhaust `MAX_PROJECTED_SYMLINK_PATHS`
/// before reaching `.vscode -> payload`, editing `payload/tasks.json` must not
/// silently produce zero findings because `.vscode`'s `SVK9002` was subtracted.
#[test]
fn diff_never_subtracts_dir_symlink_projection_sentinel() {
    let mut store = MemTreeStore::new();
    let dummy = store.add_blob(b"ok\n".to_vec());

    // Build a directory with 510 files and enough symlinks to it to exceed
    // MAX_PROJECTED_SYMLINK_PATHS (50_000) before `.vscode` is visited.
    let files_per_dir = 500;
    let dir_entries: Vec<RawEntry<MemId>> = (0..files_per_dir)
        .map(|i| RawEntry {
            name: format!("f{i:04}.txt").into_bytes(),
            mode: REG,
            id: dummy,
        })
        .collect();
    let big_dir = store.add_tree(dir_entries);
    let big_link_target = store.add_blob(b"big".to_vec());
    let payload_target = store.add_blob(b"payload".to_vec());

    let tasks_v1 = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo v1","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );
    let tasks_v2 = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo v2","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );
    let payload_v1 = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: REG,
        id: tasks_v1,
    }]);
    let payload_v2 = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: REG,
        id: tasks_v2,
    }]);

    let link_count = (MAX_PROJECTED_SYMLINK_PATHS / files_per_dir) + 2;
    let mut common = Vec::with_capacity(link_count + 3);
    for i in 0..link_count {
        // `!` sorts before `.vscode` in raw byte order.
        common.push(RawEntry {
            name: format!("!lnk_{i:04}").into_bytes(),
            mode: LINK,
            id: big_link_target,
        });
    }
    common.push(RawEntry {
        name: b".vscode".to_vec(),
        mode: LINK,
        id: payload_target,
    });
    common.push(RawEntry {
        name: b"big".to_vec(),
        mode: DIR,
        id: big_dir,
    });

    let mut base_entries = common.clone();
    base_entries.push(RawEntry {
        name: b"payload".to_vec(),
        mode: DIR,
        id: payload_v1,
    });
    let mut head_entries = common;
    head_entries.push(RawEntry {
        name: b"payload".to_vec(),
        mode: DIR,
        id: payload_v2,
    });

    let base = store.add_tree(base_entries);
    let head = store.add_tree(head_entries);
    let rep = run_diff(&store, base, head);

    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == b".vscode"
        }),
        "projection budget SVK9002 on .vscode must not be subtracted in diff"
    );
}

/// Audit Hallazgo A: flooding `head` with > 32 MiB of benign `composer.json`
/// files sorting before `.vscode/tasks.json` while editing a referenced script
/// must fail closed with `SVK9002` (never 0 findings).
#[test]
fn diff_head_parse_budget_flood_cannot_blind_x25_or_subtract_svk9002() {
    let mut store = MemTreeStore::new();
    let tasks_blob = store.add_blob(
        br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"sh run.sh","runOptions":{"runOn":"folderOpen"}}]}"#.to_vec(),
    );
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: REG,
        id: tasks_blob,
    }]);
    let run_v1 = store.add_blob(b"echo synvak-fixture v1\n".to_vec());
    let run_v2 = store.add_blob(b"echo synvak-fixture v2\n".to_vec());

    let base = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: DIR,
            id: vscode,
        },
        RawEntry {
            name: b"run.sh".to_vec(),
            mode: REG,
            id: run_v1,
        },
    ]);

    // 32 unique 1 MiB benign composer.json blobs fill MAX_TOTAL_PARSED_BYTES (32 MiB)
    // exactly to 0 bytes remaining, so `.vscode/tasks.json` hits BudgetExceeded.
    let chunk_size = usize::try_from(MAX_CONFIG_BYTES).expect("chunk size");
    let count = usize::try_from(MAX_TOTAL_PARSED_BYTES / MAX_CONFIG_BYTES).expect("count");
    let mut head_entries = Vec::with_capacity(count + 2);
    for i in 0..count {
        let prefix = format!(r#"{{"name":"pkg/p{i}","description":""#);
        let suffix = r#""}"#;
        let pad_len = chunk_size - prefix.len() - suffix.len();
        let mut bytes = Vec::with_capacity(chunk_size);
        bytes.extend_from_slice(prefix.as_bytes());
        bytes.resize(prefix.len() + pad_len, b'a');
        bytes.extend_from_slice(suffix.as_bytes());
        let blob = store.add_blob(bytes);
        let dir = store.add_tree(vec![RawEntry {
            name: b"composer.json".to_vec(),
            mode: REG,
            id: blob,
        }]);
        head_entries.push(RawEntry {
            name: format!("!pad_{i:03}").into_bytes(),
            mode: DIR,
            id: dir,
        });
    }
    head_entries.push(RawEntry {
        name: b".vscode".to_vec(),
        mode: DIR,
        id: vscode,
    });
    head_entries.push(RawEntry {
        name: b"run.sh".to_vec(),
        mode: REG,
        id: run_v2,
    });
    let head = store.add_tree(head_entries);

    let rep = run_diff(&store, base, head);
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == b".vscode/tasks.json"
        }),
        "head parse-budget flood must fail closed with SVK9002 on .vscode/tasks.json"
    );
}

/// Audit #A / X25: an unparseable trigger config present in both `base` and
/// `head` must still emit `SVK9002` in `diff()` (never delegated or subtracted).
#[test]
fn diff_unparseable_trigger_config_stays_fail_closed() {
    let mut store = MemTreeStore::new();
    let broken_tasks = store.add_blob(b"{not valid json".to_vec());
    let vscode = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: REG,
        id: broken_tasks,
    }]);
    let run_v1 = store.add_blob(b"echo v1\n".to_vec());
    let run_v2 = store.add_blob(b"echo v2\n".to_vec());

    let base = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: DIR,
            id: vscode,
        },
        RawEntry {
            name: b"run.sh".to_vec(),
            mode: REG,
            id: run_v1,
        },
    ]);
    let head = store.add_tree(vec![
        RawEntry {
            name: b".vscode".to_vec(),
            mode: DIR,
            id: vscode,
        },
        RawEntry {
            name: b"run.sh".to_vec(),
            mode: REG,
            id: run_v2,
        },
    ]);

    let rep = run_diff(&store, base, head);
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id == svk9002
                && f.severity == Severity::High
                && f.path.as_bytes() == b".vscode/tasks.json"
        }),
        "unparseable trigger config must stay fail-closed with SVK9002 in diff"
    );
}

/// Audit #1: `SVK9003` (skipped tree entry during walk) must never be
/// subtracted in `diff()` even when present in both `base` and `head`.
#[test]
fn diff_never_subtracts_svk9003_skipped_tree_entry() {
    let mut store = MemTreeStore::new();
    let inner = store.add_blob(b"hidden\n".to_vec());
    let dot_git = store.add_tree(vec![RawEntry {
        name: b"config".to_vec(),
        mode: REG,
        id: inner,
    }]);
    let r1 = store.add_blob(b"v1\n".to_vec());
    let r2 = store.add_blob(b"v2\n".to_vec());

    let base = store.add_tree(vec![
        RawEntry {
            name: b".git".to_vec(),
            mode: DIR,
            id: dot_git,
        },
        RawEntry {
            name: b"README.md".to_vec(),
            mode: REG,
            id: r1,
        },
    ]);
    let head = store.add_tree(vec![
        RawEntry {
            name: b".git".to_vec(),
            mode: DIR,
            id: dot_git,
        },
        RawEntry {
            name: b"README.md".to_vec(),
            mode: REG,
            id: r2,
        },
    ]);

    let rep = run_diff(&store, base, head);
    let svk9003 = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id == svk9003 && f.severity == Severity::High),
        "SVK9003 skipped tree entry must stay fail-closed in diff"
    );
}
