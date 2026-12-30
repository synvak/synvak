//! Adversarial regression tests for Tier 1 priority under `MAX_FINDINGS`
//! truncation and the ADR-0009 §4 `Critical` fail-closed severity floor.

use std::collections::BTreeSet;

use synvak_core::analyzers::budget::{MAX_DUPLICATE_KEYS_PER_FILE, MAX_FINDINGS};
use synvak_core::analyzers::indirection::{
    MAX_REF_NODES, MAX_REF_TOKENS, MAX_REF_WORK_BYTES, indirection_findings,
};
use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CASE_COLLISION, SVK_SENSITIVE_FILENAME, SVK_SYMLINK_ANOMALY,
    SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::analyzers::snapshot::TreeSnapshot;
use synvak_core::analyzers::tree::{MAX_CONFIG_BYTES, analyze_tree};
use synvak_core::git::{MAX_SYMLINK_HOPS, MemId, MemTreeStore, RawEntry};
use synvak_core::{Finding, Severity, SignalId, TreeRef, audit, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const DIR: u16 = 0o040_000;
const LINK: u16 = 0o120_000;
const GITLINK: u16 = 0o160_000;

const FOLDER_OPEN_TASKS: &[u8] = br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"echo synvak-fixture","runOptions":{"runOn":"folderOpen"}}]}"#;
const DEVCONTAINER_HOOK: &[u8] = br#"{"postCreateCommand":"echo synvak-fixture"}"#;

fn entry_toml(
    id: &str,
    format: &str,
    path: &str,
    trigger: &str,
    gate: &str,
    extra: &str,
) -> String {
    format!(
        "id = \"{id}\"\nstatus = \"active\"\ntitle = \"T\"\ndescription = \"D\"\n\
         format = \"{format}\"\nexecution_context = \"host\"\nplatforms = [\"linux\"]\n\
         paths = [\"{path}\"]\n{extra}\n\
         [[tools]]\nname = \"t\"\ntrigger = \"{trigger}\"\ngate = \"{gate}\"\n\
         [[evidence]]\nurl = \"https://example.com/{id}\"\nkind = \"official_doc\"\n\
         checked_at = \"2026-12-12\"\n"
    )
}

fn critical_db() -> Db {
    let json = entry_toml(
        "ide.test.auto-none-json",
        "jsonc",
        ".auto/run.json",
        "auto",
        "none",
        "script_ref_fields = [[\"cmd\"]]\n[[match]]\nkind = \"key_exists\"\nselector = [\"cmd\"]",
    );
    let presence = entry_toml(
        "ide.test.auto-none-presence",
        "text",
        ".auto/presence.cfg",
        "auto",
        "none",
        "[[match]]\nkind = \"file_presence\"",
    );
    let high = entry_toml(
        "ide.test.high-json",
        "jsonc",
        ".vscode/tasks.json",
        "auto_after_consent",
        "trust",
        "[[match]]\nkind = \"key_exists\"\nselector = [\"tasks\"]",
    );
    Db::from_files(&[
        ("ide/ide.test.auto-none-json.toml", &json),
        ("ide/ide.test.auto-none-presence.toml", &presence),
        ("ide/ide.test.high-json.toml", &high),
    ])
    .expect("valid synthetic db")
}

fn raw(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode,
        id,
    }
}

fn tref<'a>(id: &'a MemId, oid: &str) -> TreeRef<'a, MemId> {
    TreeRef {
        id,
        oid: oid.into(),
    }
}

fn has<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
    svk: &str,
    severity: Severity,
    path: &[u8],
) -> bool {
    let id = SignalId::new(svk).expect("svk");
    findings
        .into_iter()
        .any(|f| f.signal_id == id && f.severity == severity && f.path.as_bytes() == path)
}

/// Regression: 5,005 escaping symlinks under `!/` (which sorts before `.`)
/// previously triggered `if findings.is_truncated() { break; }` in Tier 1 and
/// hid both physical `.vscode/tasks.json` and projected `.devcontainer/devcontainer.json`.
#[test]
fn tier1_symlink_flood_before_dot_cannot_starve_physical_or_projected_configs() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let escape = store.add_blob(b"../../etc".to_vec());
    let bang_dir = store.add_tree(
        (0..(MAX_FINDINGS + 5))
            .map(|i| raw(format!("l{i:05}").as_bytes(), LINK, escape))
            .collect(),
    );
    let tasks = store.add_blob(FOLDER_OPEN_TASKS.to_vec());
    let vscode = store.add_tree(vec![raw(b"tasks.json", REG, tasks)]);
    let dc_blob = store.add_blob(DEVCONTAINER_HOOK.to_vec());
    let payload = store.add_tree(vec![raw(b"devcontainer.json", REG, dc_blob)]);
    let dc_link = store.add_blob(b"payload".to_vec());

    let base = store.add_tree(vec![raw(b"!", DIR, bang_dir)]);
    let head = store.add_tree(vec![
        raw(b"!", DIR, bang_dir),
        raw(b".devcontainer", LINK, dc_link),
        raw(b".vscode", DIR, vscode),
        raw(b"payload", DIR, payload),
    ]);

    for rep in [
        audit(&store, tref(&head, "head"), db).expect("audit"),
        diff(&store, Some(tref(&base, "base")), tref(&head, "head"), db).expect("diff"),
    ] {
        assert!(has(
            &rep.findings,
            SVK_AUTORUN_MATCH,
            Severity::High,
            b".vscode/tasks.json"
        ));
        assert!(has(
            &rep.findings,
            SVK_AUTORUN_MATCH,
            Severity::High,
            b".devcontainer/devcontainer.json"
        ));
    }
}

/// Regression: a Tier 2 flood of `Medium` `.env` findings must not prevent
/// later `High` private-key `.pem` or `High` `SVK5002` case-collision findings.
#[test]
fn tier2_medium_env_flood_cannot_starve_high_pem_or_case_collisions() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();

    let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
    let pem_blob =
        store.add_blob(b"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n".to_vec());
    let txt_blob = store.add_blob(b"hello\n".to_vec());

    let mut entries = Vec::with_capacity(MAX_FINDINGS + 10);
    for i in 0..(MAX_FINDINGS + 5) {
        let dir = store.add_tree(vec![raw(b".env", REG, env_blob)]);
        entries.push(raw(format!("!pad_{i:05}").as_bytes(), DIR, dir));
    }
    entries.push(raw(b"z_secret.pem", REG, pem_blob));
    entries.push(raw(b"Z_dup.txt", REG, txt_blob));
    entries.push(raw(b"z_dup.txt", REG, txt_blob));
    let root = store.add_tree(entries);

    let rep = audit(&store, tref(&root, "head"), db).expect("audit");
    assert!(has(
        &rep.findings,
        SVK_SENSITIVE_FILENAME,
        Severity::High,
        b"z_secret.pem"
    ));
    assert!(has(
        &rep.findings,
        SVK_CASE_COLLISION,
        Severity::High,
        b"z_dup.txt"
    ));
}

/// ADR-0009 §4: unanalyzed Tier 1 files matching an active `auto` + `none`
/// entry must emit `SVK9002` at `Severity::Critical`, while `High` entries stay `High`.
#[test]
fn critical_entry_unanalyzed_floor_on_parse_oversized_and_duplicates() {
    let db = critical_db();
    let mut store = MemTreeStore::new();

    // 1. Parse error on Critical entry vs High entry.
    let bad = store.add_blob(b"{not valid json".to_vec());
    let auto_dir = store.add_tree(vec![raw(b"run.json", REG, bad)]);
    let vscode_dir = store.add_tree(vec![raw(b"tasks.json", REG, bad)]);
    let root = store.add_tree(vec![
        raw(b".auto", DIR, auto_dir),
        raw(b".vscode", DIR, vscode_dir),
    ]);
    let res = analyze_tree(&store, Some(&root), &db).expect("analyze");
    assert!(has(
        &res.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b".auto/run.json"
    ));
    assert!(has(
        &res.findings,
        SVK_UNANALYZED_FILE,
        Severity::High,
        b".vscode/tasks.json"
    ));

    // 2. Oversized JSON and oversized FilePresence on Critical entries.
    let huge = store.add_blob(vec![
        b' ';
        usize::try_from(MAX_CONFIG_BYTES).expect("u") + 1
    ]);
    let auto_huge = store.add_tree(vec![
        raw(b"run.json", REG, huge),
        raw(b"presence.cfg", REG, huge),
    ]);
    let root_huge = store.add_tree(vec![raw(b".auto", DIR, auto_huge)]);
    let res_huge = analyze_tree(&store, Some(&root_huge), &db).expect("analyze");
    assert!(has(
        &res_huge.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b".auto/run.json"
    ));
    assert!(has(
        &res_huge.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b".auto/presence.cfg"
    ));

    // 3. Excess duplicate keys (> MAX_DUPLICATE_KEYS_PER_FILE) on Critical entry.
    let mut dup_doc = String::from("{");
    for i in 0..(MAX_DUPLICATE_KEYS_PER_FILE + 5) {
        if i > 0 {
            dup_doc.push(',');
        }
        dup_doc.push_str("\"k\":0");
    }
    dup_doc.push('}');
    let dup_blob = store.add_blob(dup_doc.into_bytes());
    let auto_dup = store.add_tree(vec![raw(b"run.json", REG, dup_blob)]);
    let root_dup = store.add_tree(vec![raw(b".auto", DIR, auto_dup)]);
    let res_dup = analyze_tree(&store, Some(&root_dup), &db).expect("analyze");
    assert!(has(
        &res_dup.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b".auto/run.json"
    ));
}

/// ADR-0009 §4: symlinks, gitlinks, and X25 indirection failures covering an
/// active `auto` + `none` entry must fail closed at `Severity::Critical`.
#[test]
fn critical_entry_unanalyzed_floor_on_symlinks_gitlinks_and_x25() {
    let db = critical_db();
    let mut store = MemTreeStore::new();
    let commit = store.add_blob(b"sub".to_vec());

    // 1. Gitlink at `.auto` -> Critical SVK9003.
    let root_gl = store.add_tree(vec![raw(b".auto", GITLINK, commit)]);
    let rep_gl = audit(&store, tref(&root_gl, "gl"), &db).expect("audit");
    assert!(has(
        &rep_gl.findings,
        SVK_UNANALYZED_TREE_ENTRY,
        Severity::Critical,
        b".auto"
    ));

    // 2. TooManyHops directory symlink at `.auto` -> Critical SVK9002.
    let chain_len = MAX_SYMLINK_HOPS + 3;
    let first = store.add_blob(b"l1".to_vec());
    let mut hop_entries = vec![raw(b".auto", LINK, first)];
    for i in 1..=chain_len {
        let tgt = if i == chain_len {
            "payload".to_owned()
        } else {
            format!("l{}", i + 1)
        };
        let blob = store.add_blob(tgt.into_bytes());
        hop_entries.push(raw(format!("l{i}").as_bytes(), LINK, blob));
    }
    let root_hops = store.add_tree(hop_entries);
    let rep_hops = audit(&store, tref(&root_hops, "hops"), &db).expect("audit");
    assert!(has(
        &rep_hops.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b".auto"
    ));

    // 3. Escaping symlink at `.auto/run.json` -> Critical SVK5003; unrelated stays High.
    let esc = store.add_blob(b"../../../etc/passwd".to_vec());
    let auto_esc = store.add_tree(vec![raw(b"run.json", LINK, esc)]);
    let root_esc = store.add_tree(vec![
        raw(b".auto", DIR, auto_esc),
        raw(b"other_link", LINK, esc),
    ]);
    let rep_esc = audit(&store, tref(&root_esc, "esc"), &db).expect("audit");
    assert!(has(
        &rep_esc.findings,
        SVK_SYMLINK_ANOMALY,
        Severity::Critical,
        b".auto/run.json"
    ));
    assert!(has(
        &rep_esc.findings,
        SVK_SYMLINK_ANOMALY,
        Severity::High,
        b"other_link"
    ));

    // 4. X25 token overflow and gitlink reference in `.auto/run.json` -> Critical.
    let tokens = "a ".repeat(20_000);
    let x25_ov = store.add_blob(format!(r#"{{"cmd":"{tokens}"}}"#).into_bytes());
    let auto_ov = store.add_tree(vec![raw(b"run.json", REG, x25_ov)]);
    let root_ov = store.add_tree(vec![raw(b".auto", DIR, auto_ov)]);
    let rep_ov = audit(&store, tref(&root_ov, "x25"), &db).expect("audit");
    assert!(has(
        &rep_ov.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b".auto/run.json"
    ));

    let x25_gl = store.add_blob(br#"{"cmd":"sh vendor/run.sh"}"#.to_vec());
    let auto_gl = store.add_tree(vec![raw(b"run.json", REG, x25_gl)]);
    let root_xgl = store.add_tree(vec![
        raw(b".auto", DIR, auto_gl),
        raw(b"vendor", GITLINK, commit),
    ]);
    let rep_xgl = audit(&store, tref(&root_xgl, "x25gl"), &db).expect("audit");
    assert!(has(
        &rep_xgl.findings,
        SVK_UNANALYZED_TREE_ENTRY,
        Severity::Critical,
        b".auto/run.json"
    ));
}

/// Regression: if `base` already holds `MAX_FINDINGS` `Critical` findings and
/// `head` adds a 5,001st `Critical` finding dropped by `FindingSink`, `diff()`
/// must retain `<repository> SVK9002` at `Severity::Critical`.
#[test]
fn diff_preserves_critical_truncation_sentinel_past_max_findings() {
    let globstar = entry_toml(
        "ide.test.auto-none-globstar",
        "text",
        "**/auto.run",
        "auto",
        "none",
        "[[match]]\nkind = \"file_presence\"",
    );
    let db =
        Db::from_files(&[("ide/ide.test.auto-none-globstar.toml", &globstar)]).expect("valid db");
    let mut store = MemTreeStore::new();
    let payload = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let leaf = store.add_tree(vec![raw(b"auto.run", REG, payload)]);

    let mut base_entries: Vec<RawEntry<_>> = (0..MAX_FINDINGS)
        .map(|i| raw(format!("d{i:05}").as_bytes(), DIR, leaf))
        .collect();
    let base = store.add_tree(base_entries.clone());
    base_entries.push(raw(b"zzz", DIR, leaf));
    let head = store.add_tree(base_entries);

    let rep = diff(&store, Some(tref(&base, "base")), tref(&head, "head"), &db).expect("diff");
    assert!(has(
        &rep.findings,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b"<repository>"
    ));
}

const X25_RULE: &str =
    "script_ref_fields = [[\"cmd\"]]\n[[match]]\nkind = \"key_exists\"\nselector = [\"cmd\"]";
const HIGH_X25: (&str, &str, &str) = ("ide.test.a-high", "auto_after_consent", "trust");
const CRITICAL_X25: (&str, &str, &str) = ("ide.test.z-critical", "auto", "none");

fn x25_db_at(entries: &[(&str, &str, &str)], path: &str) -> Db {
    let files: Vec<_> = entries
        .iter()
        .map(|&(id, t, g)| {
            (
                format!("ide/{id}.toml"),
                entry_toml(id, "jsonc", path, t, g, X25_RULE),
            )
        })
        .collect();
    let refs: Vec<_> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    Db::from_files(&refs).expect("valid synthetic db")
}

fn x25_db(entries: &[(&str, &str, &str)]) -> Db {
    x25_db_at(entries, ".auto/run.json")
}

fn auto_tree(store: &mut MemTreeStore, config: &[u8], extra: Vec<RawEntry<MemId>>) -> MemId {
    let cfg = store.add_blob(config.to_vec());
    let auto = store.add_tree(vec![raw(b"run.json", REG, cfg)]);
    let mut entries = vec![raw(b".auto", DIR, auto)];
    entries.extend(extra);
    store.add_tree(entries)
}

fn token_overflow_config() -> Vec<u8> {
    let cmd = "a ".repeat(MAX_REF_TOKENS + 1);
    format!(r#"{{"cmd":"{cmd}"}}"#).into_bytes()
}

fn x25_findings(root: &MemId, store: &MemTreeStore, db: &Db) -> BTreeSet<Finding> {
    let snap = TreeSnapshot::read(store, Some(root)).expect("snapshot");
    indirection_findings(store, None, &snap, db).expect("indirection")
}

fn assert_overflow(found: &BTreeSet<Finding>, sev: Severity) {
    assert!(has(found, SVK_UNANALYZED_FILE, sev, b".auto/run.json"));
}

fn assert_no_overflow(found: &BTreeSet<Finding>, sev: Severity) {
    assert!(!has(found, SVK_UNANALYZED_FILE, sev, b".auto/run.json"));
}

fn assert_gitlink(found: &BTreeSet<Finding>, sev: Severity) {
    let path = b".auto/run.json";
    assert!(has(found, SVK_UNANALYZED_TREE_ENTRY, sev, path));
}

fn assert_ref(found: &BTreeSet<Finding>, sev: Severity) {
    assert!(has(found, SVK_AUTORUN_MATCH, sev, b"scripts/ok.sh"));
}

fn assert_repository(found: &BTreeSet<Finding>, sev: Severity) {
    assert!(has(found, SVK_UNANALYZED_FILE, sev, b"<repository>"));
}

#[test]
fn x25_mixed_floor_keeps_critical_when_high_entry_aborts_first() {
    let db = x25_db(&[HIGH_X25, CRITICAL_X25]);
    let ids: Vec<_> = db.entries().iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, vec![HIGH_X25.0, CRITICAL_X25.0]);

    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(token_overflow_config());
    let auto = store.add_tree(vec![raw(b"run.json", REG, cfg)]);
    let r1 = store.add_blob(b"v1".to_vec());
    let r2 = store.add_blob(b"v2".to_vec());
    let base = store.add_tree(vec![raw(b".auto", DIR, auto), raw(b"README.md", REG, r1)]);
    let head = store.add_tree(vec![raw(b".auto", DIR, auto), raw(b"README.md", REG, r2)]);
    let found = x25_findings(&head, &store, &db);
    assert_overflow(&found, Severity::Critical);
    assert_no_overflow(&found, Severity::High);
    let rep = diff(&store, Some(tref(&base, "base")), tref(&head, "head"), &db).expect("diff");
    assert_overflow(&rep.findings, Severity::Critical);
}

#[test]
fn x25_floor_is_independent_of_entry_id_order_db_order_and_single_entries() {
    let critical_first = x25_db(&[
        ("ide.test.a-critical", "auto", "none"),
        ("ide.test.z-high", "auto_after_consent", "trust"),
    ]);
    let high_first_swapped = x25_db(&[CRITICAL_X25, HIGH_X25]);
    let ids: Vec<_> = high_first_swapped
        .entries()
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    assert_eq!(ids, vec![HIGH_X25.0, CRITICAL_X25.0]);

    let mut store = MemTreeStore::new();
    let root = auto_tree(&mut store, &token_overflow_config(), vec![]);
    for db in [critical_first, high_first_swapped] {
        let found = x25_findings(&root, &store, &db);
        assert_overflow(&found, Severity::Critical);
    }
    for (entry, expected) in [
        (HIGH_X25, Severity::High),
        (CRITICAL_X25, Severity::Critical),
    ] {
        let db = x25_db(&[entry]);
        let found = x25_findings(&root, &store, &db);
        assert_overflow(&found, expected);
    }

    let db = x25_db(&[HIGH_X25, CRITICAL_X25]);
    let mut store = MemTreeStore::new();
    let script = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let scripts = store.add_tree(vec![raw(b"ok.sh", REG, script)]);
    let root = auto_tree(
        &mut store,
        br#"{"cmd":"sh scripts/ok.sh"}"#,
        vec![raw(b"scripts", DIR, scripts)],
    );
    let found = x25_findings(&root, &store, &db);
    assert_no_overflow(&found, Severity::Critical);
    assert_no_overflow(&found, Severity::High);
    assert_ref(&found, Severity::High);
    assert_ref(&found, Severity::Critical);
}

#[test]
fn x25_mixed_floor_covers_work_node_and_resolution_aborts() {
    let db = x25_db(&[HIGH_X25, CRITICAL_X25]);

    let token_len = 4000;
    let tokens = MAX_REF_WORK_BYTES / (3 * token_len) + 2;
    let mut cmd = String::from("sh scripts/ok.sh");
    for i in 0..tokens {
        cmd.push(' ');
        cmd.push_str(&format!("{i:02}"));
        cmd.push_str(&"x".repeat(token_len - 2));
    }
    let doc = format!(r#"{{"cmd":"{cmd}"}}"#);
    assert!(doc.len() < usize::try_from(MAX_CONFIG_BYTES).expect("u64"));
    let mut store = MemTreeStore::new();
    let script = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let scripts = store.add_tree(vec![raw(b"ok.sh", REG, script)]);
    let root = auto_tree(
        &mut store,
        doc.as_bytes(),
        vec![raw(b"scripts", DIR, scripts)],
    );
    let found = x25_findings(&root, &store, &db);
    assert_overflow(&found, Severity::Critical);
    assert_ref(&found, Severity::High);

    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let files = (0..=MAX_REF_NODES)
        .map(|i| raw(format!("s{i:04}.sh").as_bytes(), REG, blob))
        .collect();
    let cmd = (0..=MAX_REF_NODES)
        .map(|i| format!("s{i:04}.sh"))
        .collect::<Vec<_>>()
        .join(" ");
    let root = auto_tree(
        &mut store,
        format!(r#"{{"cmd":"{cmd}"}}"#).as_bytes(),
        files,
    );
    let found = x25_findings(&root, &store, &db);
    assert_overflow(&found, Severity::Critical);

    let mut store = MemTreeStore::new();
    let loop_target = store.add_blob(b"loop".to_vec());
    let root = auto_tree(
        &mut store,
        br#"{"cmd":"sh loop/run.sh"}"#,
        vec![raw(b"loop", LINK, loop_target)],
    );
    let found = x25_findings(&root, &store, &db);
    assert_overflow(&found, Severity::Critical);
}

#[test]
fn x25_gitlink_floor_is_aggregate_and_loop_continues() {
    let mut store = MemTreeStore::new();
    let commit = store.add_blob(b"sub".to_vec());
    let script = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let scripts = store.add_tree(vec![raw(b"ok.sh", REG, script)]);
    let root = auto_tree(
        &mut store,
        br#"{"cmd":"sh vendor/install.sh && sh scripts/ok.sh"}"#,
        vec![
            raw(b"vendor", GITLINK, commit),
            raw(b"scripts", DIR, scripts),
        ],
    );

    let mixed = x25_db(&[HIGH_X25, CRITICAL_X25]);
    let found = x25_findings(&root, &store, &mixed);
    assert_gitlink(&found, Severity::Critical);
    assert_ref(&found, Severity::High);
    for (entry, expected) in [
        (HIGH_X25, Severity::High),
        (CRITICAL_X25, Severity::Critical),
    ] {
        let db = x25_db(&[entry]);
        let found = x25_findings(&root, &store, &db);
        assert_gitlink(&found, expected);
    }
}

#[test]
fn x25_saturated_overflow_reports_mixed_critical_floor() {
    let db_mixed = x25_db_at(&[HIGH_X25, CRITICAL_X25], "**/run.json");
    let db_high = x25_db_at(&[HIGH_X25], "**/run.json");
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(token_overflow_config());
    let leaf = store.add_tree(vec![raw(b"run.json", REG, cfg)]);
    let dirs = (0..=MAX_FINDINGS)
        .map(|i| raw(format!("d{i:05}").as_bytes(), DIR, leaf))
        .collect();
    let root = store.add_tree(dirs);

    for (db, expected) in [(&db_mixed, Severity::Critical), (&db_high, Severity::High)] {
        let found = x25_findings(&root, &store, db);
        assert_repository(&found, expected);
    }
}

#[test]
fn x25_gitlink_floor_includes_an_entry_whose_trigger_is_absent() {
    let rule = |key: &str| {
        format!(
            "script_ref_fields = [[\"cmd\"]]\n[[match]]\nkind = \"key_exists\"\nselector = [\"{key}\"]"
        )
    };
    let files: Vec<_> = [(HIGH_X25, "cmd"), (CRITICAL_X25, "other")]
        .iter()
        .map(|&((id, t, g), key)| {
            (
                format!("ide/{id}.toml"),
                entry_toml(id, "jsonc", ".auto/run.json", t, g, &rule(key)),
            )
        })
        .collect();
    let refs: Vec<_> = files
        .iter()
        .map(|(p, t)| (p.as_str(), t.as_str()))
        .collect();
    let db = Db::from_files(&refs).expect("valid synthetic db");

    let mut store = MemTreeStore::new();
    let commit = store.add_blob(b"sub".to_vec());
    let root = auto_tree(
        &mut store,
        br#"{"cmd":"sh vendor/install.sh"}"#,
        vec![raw(b"vendor", GITLINK, commit)],
    );
    assert_gitlink(&x25_findings(&root, &store, &db), Severity::Critical);
}

#[test]
fn x25_mixed_floor_covers_a_config_reached_after_the_token_budget_is_spent() {
    let db = x25_db_at(&[HIGH_X25, CRITICAL_X25], "**/run.json");
    let cmd = vec!["a"; MAX_REF_TOKENS].join(" ");
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(format!(r#"{{"cmd":"{cmd}"}}"#).into_bytes());
    let leaf = store.add_tree(vec![raw(b"run.json", REG, cfg)]);
    let root = store.add_tree(vec![raw(b"a", DIR, leaf), raw(b"b", DIR, leaf)]);
    let found = x25_findings(&root, &store, &db);
    assert!(has(
        &found,
        SVK_UNANALYZED_FILE,
        Severity::Critical,
        b"b/run.json"
    ));
}
