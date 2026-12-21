//! Unified `diff` / `audit` analysis engine (ADR-0004, ADR-0009).

mod report;
mod subtract;

pub use self::report::{AnalysisMode, Report, ReportWarning, ScopeHeader, TreeRef};

use synvak_db::Db;

use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::gitattributes::collect_gitattributes_findings;
use crate::analyzers::heuristics::mode_transition_findings;
use crate::analyzers::indirection::indirection_findings_with_caches;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::analyze_snapshot_with_cache;
use crate::config::{BaseConfig, config_tamper_findings};
use crate::error::EngineError;
use crate::git::{ResolveBudget, TreeStore};

use self::subtract::{is_unanalyzed_signal, same_resolved_target};

/// Runs a differential analysis between `base` (`None` for an empty tree) and `head`.
///
/// Findings already present in `base` are subtracted so only newly introduced
/// or escalated findings in `head` are reported. In `diff` mode, `synvak.toml`
/// is read only from `base` (never `head`) and its `[[ignore]]` rules are
/// applied last; `audit` always uses the default policy (ADR-0007 §1, §3).
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking either tree fails, or
/// [`EngineError::InvalidConfig`] if the `base` `synvak.toml` is invalid.
pub fn diff<S: TreeStore>(
    store: &S,
    base: Option<TreeRef<'_, S::Id>>,
    head: TreeRef<'_, S::Id>,
    db: &Db,
) -> Result<Report, EngineError> {
    diff_with_config(store, base, head, db, None)
}

/// Runs a differential analysis between `base` (`None` for an empty tree) and
/// `head`, optionally applying an explicit `config_override` (such as CLI
/// `--config`).
///
/// When `config_override` is `Some(cfg)`, `cfg` supplies suppressions,
/// `policy_fail_on`, and `scope.config_source` instead of reading `synvak.toml`
/// from `base`. `SVK9004` tamper detection still runs in `diff` mode so a PR
/// cannot smuggle a modified `synvak.toml` into `main` unseen.
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking either tree fails, or
/// [`EngineError::InvalidConfig`] if `config_override` is `None` and the
/// `base` `synvak.toml` is invalid.
pub fn diff_with_config<S: TreeStore>(
    store: &S,
    base: Option<TreeRef<'_, S::Id>>,
    head: TreeRef<'_, S::Id>,
    db: &Db,
    config_override: Option<&BaseConfig>,
) -> Result<Report, EngineError> {
    diff_with_policy(store, base, head, db, config_override, None)
}

/// Runs a differential analysis with an optional explicit policy override and
/// deterministic UTC reference timestamp (Unix epoch seconds) for evaluating
/// `[[ignore]]` `expires` dates (ADR-0006, ADR-0007 §3).
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking either tree fails, or
/// [`EngineError::InvalidConfig`] if `config_override` is `None` and the
/// `base` `synvak.toml` is invalid.
pub fn diff_with_policy<S: TreeStore>(
    store: &S,
    base: Option<TreeRef<'_, S::Id>>,
    head: TreeRef<'_, S::Id>,
    db: &Db,
    config_override: Option<&BaseConfig>,
    ref_time: Option<i64>,
) -> Result<Report, EngineError> {
    let mode = if base.is_some() {
        AnalysisMode::Diff
    } else {
        AnalysisMode::Audit
    };
    let base_oid = base.as_ref().map(|b| b.oid.clone());
    let db_sha256 = db.sha256_hex();

    if let Some(ref b) = base
        && (b.id == head.id || b.oid == head.oid)
    {
        return Ok(Report {
            scope: ScopeHeader {
                mode,
                base_oid,
                head_oid: head.oid,
                files_scanned: 0,
                files_skipped: 0,
                db_sha256,
                config_source: config_override.map_or("default", |c| c.source().as_str()),
                warnings: vec![ReportWarning::BaseEqualsHead],
            },
            findings: std::collections::BTreeSet::new(),
            policy_fail_on: config_override.and_then(BaseConfig::fail_on),
        });
    }

    // Keep `base` and `head` parse/resolve budgets strictly decoupled so `head`
    // cannot exhaust `base`'s budget and mask findings via subtraction.
    let mut head_cache = JsonCache::new();
    let mut base_cache = JsonCache::new();
    let mut head_resolve = ResolveBudget::new();
    let mut base_resolve = ResolveBudget::new();
    let base_snap = base
        .map(|b| TreeSnapshot::read(store, Some(b.id)))
        .transpose()?;
    // Policy comes only from an explicit CLI override or `base`: a PR editing
    // `synvak.toml` can neither suppress its own findings nor hide `SVK9004`.
    // Loaded before any analysis so an invalid policy fails fast.
    let loaded_config;
    let config: &BaseConfig = match config_override {
        Some(cfg) => cfg,
        None => {
            loaded_config = match &base_snap {
                Some(bs) => BaseConfig::load_from_base_tree(store, bs)?,
                None => BaseConfig::default(),
            };
            &loaded_config
        }
    };
    let head_snap = TreeSnapshot::read(store, Some(head.id))?;
    let head_analysis =
        analyze_snapshot_with_cache(store, &head_snap, db, &mut head_cache, &mut head_resolve)?;
    let mut sink = FindingSink::new();
    match &base_snap {
        None => sink.insert_prioritized(head_analysis.findings),
        Some(bs) => {
            let base_analysis =
                analyze_snapshot_with_cache(store, bs, db, &mut base_cache, &mut base_resolve)?;
            for f in head_analysis.findings {
                if FindingSink::is_truncation_sentinel(&f) {
                    sink.mark_truncated(f.severity);
                    continue;
                }
                // Fail-closed signals (`SVK9002`/`SVK9003`) mean "unknown", never
                // "equal", so they are sticky and never subtracted in `diff`.
                let subtract = !is_unanalyzed_signal(&f.signal_id)
                    && base_analysis.findings.contains(&f)
                    && same_resolved_target(
                        bs,
                        &head_snap,
                        &f.path,
                        &mut base_resolve,
                        &mut head_resolve,
                    );
                if !subtract {
                    sink.insert(f);
                }
            }
        }
    }
    // X25 and A7c compare both trees directly, so they bypass the subtraction above.
    sink.insert_prioritized(indirection_findings_with_caches(
        store,
        base_snap.as_ref(),
        &head_snap,
        db,
        &mut base_cache,
        &mut head_cache,
        &mut base_resolve,
        &mut head_resolve,
    )?);
    sink.insert_prioritized(mode_transition_findings(base_snap.as_ref(), &head_snap));
    collect_gitattributes_findings(
        store,
        base_snap.as_ref(),
        &head_snap,
        &mut base_resolve,
        &mut head_resolve,
        &mut sink,
    )?;
    sink.insert_prioritized(config_tamper_findings(base_snap.as_ref(), &head_snap));
    sink.insert_prioritized(config.expiry_findings(ref_time));
    // Suppress after `finish()` so protected `SVK9xxx` results (including the
    // truncation sentinel) are already materialized and can never be dropped.
    let mut findings = sink.finish()?;
    findings.retain(|f| !config.is_suppressed_at(f, ref_time));

    Ok(Report {
        scope: ScopeHeader {
            mode,
            base_oid,
            head_oid: head.oid,
            files_scanned: head_analysis.files_scanned,
            files_skipped: head_analysis.files_skipped,
            db_sha256,
            config_source: config.source().as_str(),
            warnings: Vec::new(),
        },
        findings,
        policy_fail_on: config.fail_on(),
    })
}

/// Runs a full-tree audit on `head`, implemented as `diff(store, None, head, db)`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking `head` fails.
pub fn audit<S: TreeStore>(
    store: &S,
    head: TreeRef<'_, S::Id>,
    db: &Db,
) -> Result<Report, EngineError> {
    diff_with_config(store, None, head, db, None)
}

/// Runs a full-tree audit on `head` with an optional explicit [`BaseConfig`]
/// (such as CLI `--config`). Never reads `synvak.toml` from `head`.
///
/// # Errors
///
/// Returns [`EngineError`] if reading or walking `head` fails.
pub fn audit_with_config<S: TreeStore>(
    store: &S,
    head: TreeRef<'_, S::Id>,
    db: &Db,
    config_override: Option<&BaseConfig>,
) -> Result<Report, EngineError> {
    diff_with_config(store, None, head, db, config_override)
}

#[cfg(test)]
mod tests {
    use synvak_db::Db;

    use super::{AnalysisMode, ReportWarning, TreeRef, audit, diff};
    use crate::git::{MemId, MemTreeStore, RawEntry};

    fn tref<'a>(id: &'a MemId, oid: &str) -> TreeRef<'a, MemId> {
        TreeRef {
            id,
            oid: oid.into(),
        }
    }

    fn file(name: &[u8], id: MemId) -> RawEntry<MemId> {
        RawEntry {
            name: name.to_vec(),
            mode: 0o100_644,
            id,
        }
    }

    #[test]
    fn audit_equals_diff_from_empty_tree() {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
        let head = store.add_tree(vec![file(b".env", env_blob)]);

        let rep = audit(&store, tref(&head, "head1"), db).expect("audit");

        assert_eq!(rep.scope.mode, AnalysisMode::Audit);
        assert_eq!(rep.scope.base_oid, None);
        assert_eq!(rep.scope.head_oid, "head1");
        assert_eq!(rep.scope.files_scanned, 1);
        assert_eq!(rep.scope.db_sha256, db.sha256_hex());
        assert!(rep.scope.warnings.is_empty());
        assert_eq!(rep.findings.len(), 1);
    }

    #[test]
    fn diff_subtracts_preexisting_base_findings() {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
        let envrc_blob = store.add_blob(b"echo synvak-fixture\n".to_vec());

        let base = store.add_tree(vec![file(b".env", env_blob)]);
        let head = store.add_tree(vec![file(b".env", env_blob), file(b".envrc", envrc_blob)]);

        let rep = diff(&store, Some(tref(&base, "base1")), tref(&head, "head1"), db).expect("diff");

        assert_eq!(rep.scope.mode, AnalysisMode::Diff);
        assert_eq!(rep.scope.base_oid.as_deref(), Some("base1"));
        assert_eq!(rep.findings.len(), 1);
        let finding = rep.findings.iter().next().expect("one finding");
        assert_eq!(finding.path.as_bytes(), b".envrc");
        assert_eq!(finding.db_entry_id.as_deref(), Some("shell.direnv.envrc"));
    }

    #[test]
    fn diff_with_equal_base_and_head_warns_and_is_empty() {
        let db = Db::embedded().expect("embedded db");
        let mut store = MemTreeStore::new();
        let env_blob = store.add_blob(b"SECRET=1\n".to_vec());
        let tree = store.add_tree(vec![file(b".env", env_blob)]);

        let rep = diff(&store, Some(tref(&tree, "same")), tref(&tree, "same"), db).expect("diff");

        assert_eq!(rep.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
        assert!(rep.findings.is_empty());
        assert_eq!(rep.scope.files_scanned, 0);
    }
}
