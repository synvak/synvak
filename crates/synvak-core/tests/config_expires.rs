#![forbid(unsafe_code)]

//! Integration and adversarial tests for `[[ignore]]` `expires` validation,
//! `SVK9005` emission, and deterministic `ref_time` evaluation (ADR-0006/0007).

use synvak_core::analyzers::signals::{SVK_AUTORUN_MATCH, SVK_CONFIG_EXPIRY, simple_finding};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{
    BaseConfig, ConfigError, Db, Finding, RepoPath, ReportWarning, Severity, SignalId, TreeRef,
    audit_with_config, diff_with_policy,
};

const ENVRC_ENTRY: &str = "shell.direnv.envrc";
const JUN_01_START: i64 = 1_780_272_000; // 2026-06-01T00:00:00Z
const JUN_01_END: i64 = 1_780_358_399; // 2026-06-01T23:59:59Z
const JUN_02_START: i64 = 1_780_358_400; // 2026-06-02T00:00:00Z

fn envrc_finding() -> Finding {
    Finding {
        severity: Severity::High,
        signal_id: SignalId::new(SVK_AUTORUN_MATCH).expect("svk"),
        path: RepoPath::new(b".envrc".to_vec()).expect("path"),
        line: None,
        column: None,
        db_entry_id: Some(ENVRC_ENTRY.to_owned()),
        message: "test",
        snippet: None,
        command: None,
    }
}

fn rule_with_expiry(date: &str) -> String {
    format!(
        "[[ignore]]\n\
db_entry_id = \"{ENVRC_ENTRY}\"\n\
expires = \"{date}\"\n\
reason = \"temporary maintainer exception\"\n"
    )
}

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

#[test]
fn parses_valid_dates_including_leap_years_and_exposes_getter() {
    for date in [
        "2024-02-29",
        "2000-02-29",
        "2027-12-31",
        "0001-01-01",
        "9999-12-31",
    ] {
        let cfg = BaseConfig::parse_from_base(rule_with_expiry(date).as_bytes()).expect(date);
        assert_eq!(cfg.ignores()[0].expires(), Some(date));
    }
}

#[test]
fn rejects_invalid_date_strings_fail_closed() {
    for bad in [
        "2025-02-29",
        "1900-02-29",
        "2026-04-31",
        "2026-00-10",
        "2026-13-01",
        "2026-1-01",
        "2026-01-01T00:00:00Z",
        " 2026-01-01",
        "0000-01-01",
        "2026/01/01",
        "",
    ] {
        let err = BaseConfig::parse_from_base(rule_with_expiry(bad).as_bytes())
            .expect_err("invalid expiry must fail");
        assert_eq!(err, ConfigError::InvalidExpiry, "{bad:?}");
    }
    // Native TOML datetime literal must be rejected by strict string schema.
    let native_dt = concat!(
        "[[ignore]]\n",
        "db_entry_id = \"shell.direnv.envrc\"\n",
        "expires = 2026-06-01\n",
        "reason = \"native toml date\"\n",
    );
    assert_eq!(
        BaseConfig::parse_from_base(native_dt.as_bytes()),
        Err(ConfigError::Syntax)
    );
}

#[test]
fn active_rule_suppresses_within_inclusive_365_day_window() {
    let finding = envrc_finding();
    for date in ["2026-06-01", "2027-06-01"] {
        let cfg = BaseConfig::parse_from_base(rule_with_expiry(date).as_bytes()).expect(date);
        for ref_time in [JUN_01_START, JUN_01_END] {
            assert!(
                cfg.is_suppressed_at(&finding, Some(ref_time)),
                "{date} at {ref_time}"
            );
            assert!(
                cfg.expiry_findings(Some(ref_time)).is_empty(),
                "{date} at {ref_time}"
            );
        }
    }
}

#[test]
fn expired_rule_does_not_suppress_and_emits_svk9005() {
    let cfg = BaseConfig::parse_from_base(rule_with_expiry("2026-06-01").as_bytes()).expect("cfg");
    let finding = envrc_finding();

    assert!(!cfg.is_suppressed_at(&finding, Some(JUN_02_START)));
    let alerts = cfg.expiry_findings(Some(JUN_02_START));
    assert_eq!(alerts.len(), 1);
    let alert = alerts.iter().next().expect("one alert");
    assert_eq!(alert.signal_id.as_str(), SVK_CONFIG_EXPIRY);
    assert_eq!(alert.severity, Severity::Medium);
    assert_eq!(alert.path.as_bytes(), b"synvak.toml");
}

#[test]
fn over_cap_rule_does_not_suppress_and_emits_svk9005() {
    let cfg = BaseConfig::parse_from_base(rule_with_expiry("2027-06-02").as_bytes()).expect("cfg");
    let finding = envrc_finding();

    assert!(!cfg.is_suppressed_at(&finding, Some(JUN_01_START)));
    let alerts = cfg.expiry_findings(Some(JUN_01_START));
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts.iter().next().expect("alert").signal_id.as_str(),
        SVK_CONFIG_EXPIRY
    );
}

#[test]
fn missing_ref_time_disables_expiring_rule_and_emits_svk9005() {
    let expiring =
        BaseConfig::parse_from_base(rule_with_expiry("2027-01-01").as_bytes()).expect("cfg");
    let finding = envrc_finding();

    assert!(!expiring.is_suppressed(&finding));
    assert!(!expiring.is_suppressed_at(&finding, None));
    assert_eq!(expiring.expiry_findings(None).len(), 1);
    assert_eq!(
        expiring
            .expiry_findings(None)
            .iter()
            .next()
            .expect("alert")
            .signal_id
            .as_str(),
        SVK_CONFIG_EXPIRY
    );

    let permanent = BaseConfig::parse_from_base(
        b"[[ignore]]\ndb_entry_id = \"shell.direnv.envrc\"\nreason = \"permanent\"\n",
    )
    .expect("permanent");
    assert!(permanent.is_suppressed(&finding));
    assert!(permanent.is_suppressed_at(&finding, None));
    assert!(permanent.expiry_findings(None).is_empty());
}

/// Adversarial: hostile commit timestamps (`i64::MIN`/`i64::MAX`) must never
/// overflow or silently activate an expiring rule.
#[test]
fn extreme_ref_time_does_not_overflow_and_fails_closed() {
    let cfg = BaseConfig::parse_from_base(rule_with_expiry("2027-01-01").as_bytes()).expect("cfg");
    let finding = envrc_finding();

    for extreme in [i64::MIN, i64::MAX] {
        assert!(!cfg.is_suppressed_at(&finding, Some(extreme)));
        assert_eq!(cfg.expiry_findings(Some(extreme)).len(), 1);
    }
}

#[test]
fn many_expired_rules_deduplicate_svk9005_to_one_per_reason() {
    let mut doc = String::new();
    for i in 0..10 {
        doc.push_str(&format!(
            "[[ignore]]\nsignal_id = \"SVK5005\"\npaths = [\"dir{i}/.env\"]\nexpires = \"2026-06-01\"\nreason = \"expired {i}\"\n"
        ));
    }
    let cfg = BaseConfig::parse_from_base(doc.as_bytes()).expect("cfg");
    let alerts = cfg.expiry_findings(Some(JUN_02_START));
    assert_eq!(alerts.len(), 1);
}

#[test]
fn cannot_suppress_svk9005_in_config() {
    let err = BaseConfig::parse_from_base(
        b"[[ignore]]\nsignal_id = \"SVK9005\"\nreason = \"hide expiry\"\n",
    )
    .expect_err("SVK9005 must be protected");
    assert_eq!(err, ConfigError::ProtectedSignal);

    let fake_svk9005 = simple_finding(
        Severity::Medium,
        SVK_CONFIG_EXPIRY,
        RepoPath::new(b"synvak.toml".to_vec()).expect("path"),
        "expired",
    );
    let cfg = BaseConfig::parse_from_base(rule_with_expiry("2027-01-01").as_bytes()).expect("cfg");
    assert!(!cfg.is_suppressed_at(&fake_svk9005, Some(JUN_01_START)));
}

#[test]
fn diff_with_policy_enforces_expiry_and_preserves_identity_law() {
    let mut store = MemTreeStore::new();
    let cfg_blob = store.add_blob(rule_with_expiry("2026-06-01").into_bytes());
    let envrc = store.add_blob(b"echo synvak-fixture\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", cfg_blob)]);
    let head = store.add_tree(vec![
        regular(b".envrc", envrc),
        regular(b"synvak.toml", cfg_blob),
    ]);
    let db = Db::embedded().expect("db");

    let active = diff_with_policy(
        &store,
        Some(tref(&base, "base")),
        tref(&head, "head"),
        db,
        None,
        Some(JUN_01_START),
    )
    .expect("active diff");
    assert!(
        !active
            .findings
            .iter()
            .any(|f| f.db_entry_id.as_deref() == Some(ENVRC_ENTRY))
    );
    assert!(
        !active
            .findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_CONFIG_EXPIRY)
    );

    let expired = diff_with_policy(
        &store,
        Some(tref(&base, "base")),
        tref(&head, "head"),
        db,
        None,
        Some(JUN_02_START),
    )
    .expect("expired diff");
    assert!(
        expired
            .findings
            .iter()
            .any(|f| f.db_entry_id.as_deref() == Some(ENVRC_ENTRY))
    );
    assert!(
        expired
            .findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_CONFIG_EXPIRY)
    );

    let same = diff_with_policy(
        &store,
        Some(tref(&base, "same")),
        tref(&base, "same"),
        db,
        None,
        Some(JUN_02_START),
    )
    .expect("self diff");
    assert!(same.findings.is_empty());
    assert_eq!(same.scope.warnings, vec![ReportWarning::BaseEqualsHead]);

    let cli_cfg = BaseConfig::parse_from_cli(rule_with_expiry("2027-01-01").as_bytes()).expect("c");
    let audited =
        audit_with_config(&store, tref(&head, "head"), db, Some(&cli_cfg)).expect("audit");
    assert!(
        audited
            .findings
            .iter()
            .any(|f| f.db_entry_id.as_deref() == Some(ENVRC_ENTRY))
    );
    assert!(
        audited
            .findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_CONFIG_EXPIRY)
    );
}

#[test]
fn same_tree_distinct_labels_emits_svk9005_while_self_diff_stays_empty() {
    let mut store = MemTreeStore::new();
    let cfg_blob = store.add_blob(rule_with_expiry("2026-06-01").into_bytes());
    let tree = store.add_tree(vec![regular(b"synvak.toml", cfg_blob)]);
    let db = Db::embedded().expect("db");

    let t2 = diff_with_policy(
        &store,
        Some(tref(&tree, "base")),
        tref(&tree, "head"),
        db,
        None,
        Some(JUN_02_START),
    )
    .expect("same-tree diff");
    assert!(t2.scope.warnings.is_empty());
    assert!(
        t2.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_CONFIG_EXPIRY)
    );

    let t1 = diff_with_policy(
        &store,
        Some(tref(&tree, "same")),
        tref(&tree, "same"),
        db,
        None,
        Some(JUN_02_START),
    )
    .expect("self diff");
    assert!(t1.findings.is_empty());
    assert_eq!(t1.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
}
