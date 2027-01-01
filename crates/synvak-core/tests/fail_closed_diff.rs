//! Adversarial fail-closed regression tests for `diff()` and decoupled budgets.
//!
//! Guards against:
//! - Subtracting `SVK9002`/`SVK9003` sentinels when `base` and `head` both hit a budget.
//! - Treating `(None, None)` or directory symlinks as unchanged in `diff()`.
//! - Exhausting a shared `JsonCache` parse budget in `head` to blind `base` / X25.
//! - Subtracting `TooManyHops` / `Unanalyzed` directory symlinks whose target
//!   content changed past the resolver's budget.

use synvak_core::analyzers::budget::{MAX_FINDINGS, MAX_TOTAL_PARSED_BYTES};
use synvak_core::analyzers::signals::{SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY};
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, MAX_PROJECTED_SYMLINK_PATHS};
use synvak_core::git::{MAX_NESTING_DEPTH, MAX_SYMLINK_HOPS, MemId, MemTreeStore, RawEntry};
use synvak_core::parsers::MAX_JSON_DEPTH;
use synvak_core::{Severity, SignalId, TreeRef, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const DIR: u16 = 0o040_000;
const LINK: u16 = 0o120_000;
const MALFORMED: &str = "tier-1 strict JSON syntax error";
const PARSE_FAILURE: &str = "tier-1 JSON/JSONC parse failure";

/// Content and mode of one file.
type Side<'a> = (&'a [u8], u16);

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

const FOLDER_OPEN_TASKS: &[u8] =
    br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#;

fn has_svk9002_at(rep: &synvak_core::Report, path: &[u8]) -> bool {
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    rep.findings.iter().any(|f| {
        f.signal_id == svk9002 && f.severity == Severity::High && f.path.as_bytes() == path
    })
}

/// Audit #2 H1: a `.vscode` link chain longer than `MAX_SYMLINK_HOPS` (but
/// within Linux's 40) is `TooManyHops` in both trees. Adding `payload/tasks.json`
/// in `head` makes the chain reach a folder-open task on a real checkout, so
/// `diff()` must never subtract the link as "unchanged" (it returned zero
/// findings before the fix).
#[test]
fn diff_never_subtracts_too_many_hops_dir_symlink_chain() {
    let mut store = MemTreeStore::new();
    let chain_len = MAX_SYMLINK_HOPS + 4;
    let mut common = Vec::with_capacity(chain_len + 2);
    let first = store.add_blob(b"l1".to_vec());
    common.push(RawEntry {
        name: b".vscode".to_vec(),
        mode: LINK,
        id: first,
    });
    for i in 1..=chain_len {
        let target = if i == chain_len {
            "payload".to_owned()
        } else {
            format!("l{}", i + 1)
        };
        let blob = store.add_blob(target.into_bytes());
        common.push(RawEntry {
            name: format!("l{i}").into_bytes(),
            mode: LINK,
            id: blob,
        });
    }
    let tasks = store.add_blob(FOLDER_OPEN_TASKS.to_vec());
    let payload = store.add_tree(vec![RawEntry {
        name: b"tasks.json".to_vec(),
        mode: REG,
        id: tasks,
    }]);

    let base = store.add_tree(common.clone());
    let mut head_entries = common;
    head_entries.push(RawEntry {
        name: b"payload".to_vec(),
        mode: DIR,
        id: payload,
    });
    let head = store.add_tree(head_entries);

    let rep = run_diff(&store, base, head);
    assert!(
        !rep.findings.is_empty(),
        "TooManyHops chain reaching new content must never yield zero findings"
    );
    assert!(
        has_svk9002_at(&rep, b".vscode"),
        "TooManyHops directory symlink must fail closed with sticky SVK9002"
    );
}

/// Audit #2 H1: a `.vscode` link into a directory skipped as too deep resolves
/// as `Unanalyzed`; editing the unwalked target must fail closed with a sticky
/// `SVK9002` on the link, not only rely on the walk's `SVK9003`.
#[test]
fn diff_never_subtracts_unanalyzed_dir_symlink() {
    let mut store = MemTreeStore::new();
    let benign = store.add_blob(b"ok\n".to_vec());
    let tasks = store.add_blob(FOLDER_OPEN_TASKS.to_vec());

    // `MAX_NESTING_DEPTH` nested `d` directories below the root: the walk
    // skips the innermost one as too deep, so the link resolves `Unanalyzed`.
    let target = vec!["d"; MAX_NESTING_DEPTH].join("/");
    let link = store.add_blob(target.into_bytes());
    let root = |store: &mut MemTreeStore, leaf: MemId| {
        let mut tree = store.add_tree(vec![RawEntry {
            name: b"tasks.json".to_vec(),
            mode: REG,
            id: leaf,
        }]);
        for _ in 1..MAX_NESTING_DEPTH {
            tree = store.add_tree(vec![RawEntry {
                name: b"d".to_vec(),
                mode: DIR,
                id: tree,
            }]);
        }
        store.add_tree(vec![
            RawEntry {
                name: b".vscode".to_vec(),
                mode: LINK,
                id: link,
            },
            RawEntry {
                name: b"d".to_vec(),
                mode: DIR,
                id: tree,
            },
        ])
    };
    let base = root(&mut store, benign);
    let head = root(&mut store, tasks);

    let rep = run_diff(&store, base, head);
    assert!(
        has_svk9002_at(&rep, b".vscode"),
        "Unanalyzed directory symlink must fail closed with sticky SVK9002"
    );
}

/// Diffs `dir/name` from `base` to `head` and returns its `SVK9002` findings.
fn diff_config(dir: &[u8], name: &[u8], base: Side, head: Side) -> Vec<(Severity, &'static str)> {
    let mut store = MemTreeStore::new();
    // `MemTreeStore` gives equal blobs different ids, so reuse the id as Git does.
    let base_id = store.add_blob(base.0.to_vec());
    let head_id = if base.0 == head.0 {
        base_id
    } else {
        store.add_blob(head.0.to_vec())
    };
    let mut tree = |id, mode| {
        let leaf = store.add_tree(vec![RawEntry {
            name: name.to_vec(),
            mode,
            id,
        }]);
        store.add_tree(vec![RawEntry {
            name: dir.to_vec(),
            mode: DIR,
            id: leaf,
        }])
    };
    let (base, head) = (tree(base_id, base.1), tree(head_id, head.1));
    let path = [dir, b"/", name].concat();
    run_diff(&store, base, head)
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_UNANALYZED_FILE && f.path.as_bytes() == path)
        .map(|f| (f.severity, f.message))
        .collect()
}

/// A test file that is broken on purpose must not block every pull request,
/// but it is never subtracted, and it is reported only once.
#[test]
fn diff_lowers_unchanged_strict_json_syntax_error() {
    let side = (b"{".as_slice(), REG);
    let found = diff_config(b"testdata", b"composer.json", side, side);
    assert_eq!(found, [(Severity::Medium, MALFORMED)]);
}

/// Breaking a config, editing a broken one, or changing its mode stays `high`.
#[test]
fn diff_changed_strict_json_syntax_error_stays_high() {
    let cases: [(Side, Side); 3] = [
        ((b"{}", REG), (b"{", REG)),
        ((b"{", REG), (b"{ ", REG)),
        ((b"{", REG), (b"{", 0o100_755)),
    ];
    for (base, head) in cases {
        let found = diff_config(b"testdata", b"composer.json", base, head);
        assert_eq!(found, [(Severity::High, MALFORMED)], "{base:?} -> {head:?}");
    }
}

/// The real tool may read these files, so they stay `high` when unchanged.
#[test]
fn diff_unchanged_config_the_tool_may_read_stays_high() {
    let depth = MAX_JSON_DEPTH + 1;
    let deep = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let cases: [(&[u8], &[u8]); 7] = [
        // `JSON.parse` accepts a lone surrogate, so npm and Claude Code do too.
        (b"composer.json", br#"{"d":"\ud83d"}"#),
        (b"composer.json", br#"{"d":"\ude00"}"#),
        (b"composer.json", b"{\"d\":\"\t\"}"),
        // npm strips a leading BOM; the rule is the same for every strict file.
        (b"composer.json", b"\xef\xbb\xbf{}"),
        (b"composer.json", deep.as_bytes()),
        (
            b"composer.json",
            b"{\"scripts\":{\"post-install-cmd\":\"\xff\"}}",
        ),
        (b"tasks.json", b"{"),
    ];
    for (name, bytes) in cases {
        let side = (bytes, REG);
        let found = diff_config(b".vscode", name, side, side);
        assert_eq!(found, [(Severity::High, PARSE_FAILURE)], "{name:?}");
    }
}

/// ADR-0009 §4: a `critical` location is never lowered.
#[test]
fn diff_unchanged_malformed_critical_config_stays_critical() {
    let side = (b"{".as_slice(), REG);
    let found = diff_config(b".claude", b"settings.json", side, side);
    assert!(found.iter().any(|(sev, _)| *sev == Severity::Critical));
}
