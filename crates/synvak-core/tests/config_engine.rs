#![forbid(unsafe_code)]

//! Integration and adversarial regression tests for applying `BaseConfig`
//! inside `diff` / `audit` (ADR-0007 §1, §3).

use synvak_core::analyzers::signals::{SVK_CONFIG_EXPIRY, SVK_CONFIG_TAMPER, SVK_UNANALYZED_FILE};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{
    BaseConfig, ConfigError, Db, EngineError, Report, ReportWarning, Severity, TreeRef, audit,
    audit_with_config, diff, diff_with_config, diff_with_policy,
};

const ENVRC_ENTRY: &str = "shell.direnv.envrc";
const AFTER_EXPIRY: i64 = 1_780_358_400; // 2026-06-02T00:00:00Z

const EXPIRED_IGNORE: &[u8] = b"[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
expires = \"2026-06-01\"\n\
reason = \"expired exception\"\n";

const IGNORE_ENVRC: &[u8] = b"[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
reason = \"direnv reviewed by maintainers\"\n";

const IGNORE_TAMPER: &[u8] = b"[[ignore]]\n\
signal_id = \"SVK9004\"\n\
reason = \"try to silence tamper alert\"\n";

fn regular(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o100_644,
        id,
    }
}

fn tref<'a>(id: &'a MemId, oid: &str) -> TreeRef<'a, MemId> {
    TreeRef {
        id,
        oid: oid.into(),
    }
}

fn run_diff(store: &MemTreeStore, base: &MemId, head: &MemId) -> Report {
    let db = Db::embedded().expect("embedded db");
    diff(store, Some(tref(base, "base")), tref(head, "head"), db).expect("diff")
}

fn has_entry(report: &Report, entry: &str) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.db_entry_id.as_deref() == Some(entry))
}

fn has_tamper(report: &Report) -> bool {
    report
        .findings
        .iter()
        .any(|f| f.signal_id.as_str() == SVK_CONFIG_TAMPER)
}

#[test]
fn base_ignore_rule_suppresses_matching_head_finding() {
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(IGNORE_ENVRC.to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", cfg)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", cfg),
    ]);

    let rep = run_diff(&store, &base, &head);

    assert_eq!(rep.scope.config_source, "base");
    assert!(!has_entry(&rep, ENVRC_ENTRY), "base rule must suppress");
    assert!(!has_tamper(&rep), "unchanged synvak.toml is not tampering");
}

#[test]
fn diff_without_config_reports_default_source() {
    let mut store = MemTreeStore::new();
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let readme = store.add_blob(b"hi\n".to_vec());
    let base = store.add_tree(vec![regular(b"README.md", readme)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"README.md", readme),
    ]);

    let rep = run_diff(&store, &base, &head);

    assert_eq!(rep.scope.config_source, "default");
    assert!(has_entry(&rep, ENVRC_ENTRY));
}

/// Adversarial: a PR adds `synvak.toml` with an ignore rule for its own payload.
/// The rule comes from `head`, so it must not apply, and `SVK9004` must fire.
#[test]
fn head_added_ignore_rule_never_suppresses_its_own_pr() {
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(IGNORE_ENVRC.to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let readme = store.add_blob(b"hi\n".to_vec());
    let base = store.add_tree(vec![regular(b"README.md", readme)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"README.md", readme),
        regular(b"synvak.toml", cfg),
    ]);

    let rep = run_diff(&store, &base, &head);

    assert_eq!(rep.scope.config_source, "default");
    assert!(has_entry(&rep, ENVRC_ENTRY), "head rule must not suppress");
    assert!(has_tamper(&rep), "adding synvak.toml must emit SVK9004");
}

/// Adversarial: a PR rewrites an existing `synvak.toml` to add an ignore rule.
#[test]
fn head_modified_ignore_rule_never_suppresses_its_own_pr() {
    let mut store = MemTreeStore::new();
    let base_cfg = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let head_cfg = store.add_blob(IGNORE_ENVRC.to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", base_cfg)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", head_cfg),
    ]);

    let rep = run_diff(&store, &base, &head);

    assert_eq!(rep.scope.config_source, "base");
    assert!(has_entry(&rep, ENVRC_ENTRY), "head rule must not suppress");
    assert!(has_tamper(&rep), "modifying synvak.toml must emit SVK9004");
}

/// Adversarial: a `base` rule trying to silence `SVK9004` makes the whole
/// `diff` fail closed instead of hiding a later tamper alert.
#[test]
fn base_rule_targeting_tamper_signal_fails_closed() {
    let mut store = MemTreeStore::new();
    let base_cfg = store.add_blob(IGNORE_TAMPER.to_vec());
    let head_cfg = store.add_blob(b"fail_on = \"critical\"\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", base_cfg)]);
    let head = store.add_tree(vec![regular(b"synvak.toml", head_cfg)]);
    let db = Db::embedded().expect("embedded db");

    let err = diff(&store, Some(tref(&base, "base")), tref(&head, "head"), db)
        .expect_err("protected-signal rule must fail");

    assert_eq!(
        err,
        EngineError::InvalidConfig(ConfigError::ProtectedSignal)
    );
}

/// `audit` never reads policy from the audited repository (ADR-0007 §1).
#[test]
fn audit_ignores_repository_synvak_toml() {
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(IGNORE_ENVRC.to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", cfg),
    ]);
    let db = Db::embedded().expect("embedded db");

    let rep = audit(&store, tref(&head, "head"), db).expect("audit");

    assert_eq!(rep.scope.config_source, "default");
    assert!(has_entry(&rep, ENVRC_ENTRY));
}

/// An invalid `base` policy fails closed with a configuration error (exit 2).
#[test]
fn invalid_base_config_fails_closed() {
    let mut store = MemTreeStore::new();
    let bad = store.add_blob(b"unknown_key = 1\n".to_vec());
    let readme = store.add_blob(b"hi\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", bad)]);
    let head = store.add_tree(vec![
        regular(b"synvak.toml", bad),
        regular(b"README.md", readme),
    ]);
    let db = Db::embedded().expect("embedded db");

    let err = diff(&store, Some(tref(&base, "base")), tref(&head, "head"), db)
        .expect_err("invalid base config must fail");

    assert_eq!(err, EngineError::InvalidConfig(ConfigError::Syntax));
}

#[test]
fn diff_exposes_base_policy_fail_on_and_ignores_head_fail_on() {
    let mut store = MemTreeStore::new();
    let base_cfg = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let head_cfg = store.add_blob(b"fail_on = \"none\"\n".to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", base_cfg)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", head_cfg),
    ]);

    let rep = run_diff(&store, &base, &head);

    assert_eq!(rep.scope.config_source, "base");
    assert_eq!(rep.policy_fail_on, Some(Severity::High));
    assert!(has_tamper(&rep));
    assert!(has_entry(&rep, ENVRC_ENTRY));
}

#[test]
fn audit_with_config_applies_cli_policy_and_ignores_repo_config() {
    let mut store = MemTreeStore::new();
    let repo_cfg = store.add_blob(b"fail_on = \"none\"\n".to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", repo_cfg),
    ]);
    let cli_cfg = BaseConfig::parse_from_cli(
        b"fail_on = \"high\"\n\
[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
reason = \"reviewed\"\n",
    )
    .expect("cli cfg");
    let db = Db::embedded().expect("embedded db");

    let rep = audit_with_config(&store, tref(&head, "head"), db, Some(&cli_cfg)).expect("audit");

    assert_eq!(rep.scope.config_source, "cli");
    assert_eq!(rep.policy_fail_on, Some(Severity::High));
    assert!(!has_entry(&rep, ENVRC_ENTRY));
    assert!(!has_tamper(&rep));
}

/// Adversarial: overriding `base` policy via `--config` must NOT disable
/// `SVK9004` tamper detection when a PR modifies `synvak.toml`.
#[test]
fn diff_with_config_overrides_base_policy_but_still_emits_svk9004() {
    let mut store = MemTreeStore::new();
    let bad_base = store.add_blob(b"unknown_key = 1\n".to_vec());
    let head_cfg = store.add_blob(IGNORE_ENVRC.to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", bad_base)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", head_cfg),
    ]);
    let cli_cfg = BaseConfig::parse_from_cli(
        b"fail_on = \"high\"\n\
[[ignore]]\n\
db_entry_id = \"shell.direnv.envrc\"\n\
reason = \"reviewed\"\n",
    )
    .expect("cli cfg");
    let db = Db::embedded().expect("embedded db");

    let rep = diff_with_config(
        &store,
        Some(tref(&base, "base")),
        tref(&head, "head"),
        db,
        Some(&cli_cfg),
    )
    .expect("diff");

    assert_eq!(rep.scope.config_source, "cli");
    assert_eq!(rep.policy_fail_on, Some(Severity::High));
    assert!(!has_entry(&rep, ENVRC_ENTRY));
    assert!(has_tamper(&rep));
}

#[test]
fn diff_with_config_equal_base_and_head_reports_cli_source_and_fail_on() {
    let mut store = MemTreeStore::new();
    let readme = store.add_blob(b"hi\n".to_vec());
    let tree = store.add_tree(vec![regular(b"README.md", readme)]);
    let cli_cfg = BaseConfig::parse_from_cli(b"fail_on = \"high\"\n").expect("cli cfg");
    let db = Db::embedded().expect("embedded db");

    let rep = diff_with_config(
        &store,
        Some(tref(&tree, "same")),
        tref(&tree, "same"),
        db,
        Some(&cli_cfg),
    )
    .expect("diff");

    assert_eq!(rep.scope.config_source, "cli");
    assert_eq!(rep.policy_fail_on, Some(Severity::High));
    assert!(rep.findings.is_empty());
    assert_eq!(rep.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
}

#[test]
fn audit_without_config_reports_none_policy_fail_on() {
    let mut store = MemTreeStore::new();
    let repo_cfg = store.add_blob(b"fail_on = \"critical\"\n".to_vec());
    let head = store.add_tree(vec![regular(b"synvak.toml", repo_cfg)]);
    let db = Db::embedded().expect("embedded db");

    let rep = audit(&store, tref(&head, "head"), db).expect("audit");

    assert_eq!(rep.scope.config_source, "default");
    assert_eq!(rep.policy_fail_on, None);
}

#[test]
fn same_tree_different_labels_loads_base_config_policy() {
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let readme = store.add_blob(b"hi\n".to_vec());
    let tree = store.add_tree(vec![
        regular(b"README.md", readme),
        regular(b"synvak.toml", cfg),
    ]);
    let db = Db::embedded().expect("embedded db");

    let rep = diff(&store, Some(tref(&tree, "base")), tref(&tree, "head"), db).expect("diff");

    assert_eq!(rep.scope.config_source, "base");
    assert_eq!(rep.policy_fail_on, Some(Severity::High));
    assert!(rep.scope.warnings.is_empty());
    assert!(rep.scope.files_scanned > 0);
}

#[test]
fn same_tree_different_labels_applies_cli_override() {
    let mut store = MemTreeStore::new();
    let readme = store.add_blob(b"hi\n".to_vec());
    let tree = store.add_tree(vec![regular(b"README.md", readme)]);
    let cli_cfg = BaseConfig::parse_from_cli(b"fail_on = \"high\"\n").expect("cli cfg");
    let db = Db::embedded().expect("embedded db");

    let rep = diff_with_config(
        &store,
        Some(tref(&tree, "base")),
        tref(&tree, "head"),
        db,
        Some(&cli_cfg),
    )
    .expect("diff");

    assert_eq!(rep.scope.config_source, "cli");
    assert_eq!(rep.policy_fail_on, Some(Severity::High));
    assert!(rep.scope.warnings.is_empty());
    assert!(rep.scope.files_scanned > 0);
}

#[test]
fn same_tree_different_labels_rejects_malformed_base_config() {
    let mut store = MemTreeStore::new();
    let bad = store.add_blob(b"unknown_key = 1\n".to_vec());
    let tree = store.add_tree(vec![regular(b"synvak.toml", bad)]);
    let db = Db::embedded().expect("embedded db");

    let err = diff(&store, Some(tref(&tree, "base")), tref(&tree, "head"), db)
        .expect_err("invalid base config must fail");

    assert_eq!(err, EngineError::InvalidConfig(ConfigError::Syntax));
}

#[test]
fn same_tree_different_labels_rejects_protected_base_rule() {
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(IGNORE_TAMPER.to_vec());
    let tree = store.add_tree(vec![regular(b"synvak.toml", cfg)]);
    let db = Db::embedded().expect("embedded db");

    let err = diff(&store, Some(tref(&tree, "base")), tref(&tree, "head"), db)
        .expect_err("protected-signal rule must fail");

    assert_eq!(
        err,
        EngineError::InvalidConfig(ConfigError::ProtectedSignal)
    );
}

#[test]
fn same_tree_different_labels_emits_expired_rule_svk9005() {
    let mut store = MemTreeStore::new();
    let cfg = store.add_blob(EXPIRED_IGNORE.to_vec());
    let tree = store.add_tree(vec![regular(b"synvak.toml", cfg)]);
    let db = Db::embedded().expect("embedded db");

    let rep = diff_with_policy(
        &store,
        Some(tref(&tree, "base")),
        tref(&tree, "head"),
        db,
        None,
        Some(AFTER_EXPIRY),
    )
    .expect("diff");

    assert!(rep.scope.warnings.is_empty());
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_CONFIG_EXPIRY)
    );
}

#[test]
fn different_trees_with_same_label_reject_and_distinct_labels_diff() {
    let mut store = MemTreeStore::new();
    let readme = store.add_blob(b"hi\n".to_vec());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![regular(b"README.md", readme)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"README.md", readme),
    ]);
    let db = Db::embedded().expect("embedded db");

    let err = diff(&store, Some(tref(&base, "same")), tref(&head, "same"), db)
        .expect_err("same label on distinct trees must fail");
    assert_eq!(err, EngineError::InvalidGitObject);

    let rep = diff(&store, Some(tref(&base, "base")), tref(&head, "head"), db)
        .expect("distinct labels must diff normally");
    assert!(has_entry(&rep, ENVRC_ENTRY));
    assert!(rep.scope.warnings.is_empty());
}

#[test]
fn same_tree_different_labels_keeps_sticky_unanalyzed_tier1_finding() {
    let mut store = MemTreeStore::new();
    let bad = store.add_blob(b"{not valid json".to_vec());
    let vscode = store.add_tree(vec![regular(b"tasks.json", bad)]);
    let tree = store.add_tree(vec![RawEntry {
        name: b".vscode".to_vec(),
        mode: 0o040_000,
        id: vscode,
    }]);
    let db = Db::embedded().expect("embedded db");

    let t2 = diff(&store, Some(tref(&tree, "base")), tref(&tree, "head"), db).expect("diff");
    assert!(t2.scope.warnings.is_empty());
    assert!(
        t2.findings.iter().any(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE
                && f.path.as_bytes() == b".vscode/tasks.json"
        }),
        "T2 must keep the sticky unanalyzed Tier 1 finding"
    );

    let t1 = diff(&store, Some(tref(&tree, "same")), tref(&tree, "same"), db).expect("self diff");
    assert!(t1.findings.is_empty());
    assert_eq!(t1.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
}
