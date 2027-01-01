use synvak_db::Db;

use super::JsonCache;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::analyze_snapshot_with_cache;
use crate::git::{MemTreeStore, RawEntry, ResolveBudget};
use crate::parsers::{JsonMode, parse_json};

#[test]
fn matcher_runs_once_per_blob_across_deduplicated_paths() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    // Many script names, none a Composer lifecycle event: no finding, so
    // the findings cap never stops the per-path loop early.
    let names: Vec<String> = (0..2_000).map(|i| format!(r#""s{i}":"x""#)).collect();
    let doc = format!(r#"{{"scripts":{{{}}}}}"#, names.join(","));
    let blob = store.add_blob(doc.into_bytes());
    let leaf = store.add_tree(vec![RawEntry {
        name: b"composer.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let root = store.add_tree(
        (0..500)
            .map(|i| RawEntry {
                name: format!("d{i:03}").into_bytes(),
                mode: 0o040_000,
                id: leaf,
            })
            .collect(),
    );
    let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
    let mut cache = JsonCache::new();
    let mut resolve_budget = ResolveBudget::new();

    let analysis = analyze_snapshot_with_cache(&store, &snap, db, &mut cache, &mut resolve_budget)
        .expect("analysis");

    assert!(analysis.findings.is_empty());
    assert_eq!(cache.matcher_evaluations(), 1);
}

#[test]
fn command_extraction_runs_once_per_blob_across_deduplicated_paths() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let blob =
        store.add_blob(br#"{"scripts":{"post-install-cmd":"echo synvak-fixture"}}"#.to_vec());
    let leaf = store.add_tree(vec![RawEntry {
        name: b"composer.json".to_vec(),
        mode: 0o100_644,
        id: blob,
    }]);
    let root = store.add_tree(
        (0..500)
            .map(|i| RawEntry {
                name: format!("d{i:03}").into_bytes(),
                mode: 0o040_000,
                id: leaf,
            })
            .collect(),
    );
    let snap = TreeSnapshot::read(&store, Some(&root)).expect("snapshot");
    let mut cache = JsonCache::new();
    let mut resolve_budget = ResolveBudget::new();

    let analysis = analyze_snapshot_with_cache(&store, &snap, db, &mut cache, &mut resolve_budget)
        .expect("analysis");

    assert_eq!(analysis.findings.len(), 500);
    assert_eq!(cache.matcher_evaluations(), 1);
    assert_eq!(cache.command_evaluations(), 1);
}

#[test]
fn new_command_extraction_runs_once_per_ordered_blob_pair() {
    let db = Db::embedded().expect("db");
    let entry = db
        .entries()
        .iter()
        .find(|entry| entry.id == "agent.claude.mcp-servers")
        .expect("entry");
    let base =
        parse_json(br#"{"mcpServers":{"a":{"command":"one"}}}"#, JsonMode::Json).expect("base");
    let head = parse_json(
        br#"{"mcpServers":{"a":{"command":"one"},"b":{"command":"evil"}}}"#,
        JsonMode::Json,
    )
    .expect("head");
    let mut cache: JsonCache<u32> = JsonCache::new();
    for _ in 0..3 {
        let mark = cache
            .new_commands_for_entry(&1, &2, entry, &head.root, &base.root)
            .expect("added command");
        assert_eq!(mark.text.as_str(), "evil");
    }
    assert_eq!(cache.command_evaluations(), 1);
    for _ in 0..2 {
        assert!(
            cache
                .new_commands_for_entry(&2, &1, entry, &base.root, &head.root)
                .is_none()
        );
    }
    assert_eq!(cache.command_evaluations(), 2);
}
