//! Runs the tree analyzers over the `base`/`head` snapshots for [`super::diff_with_policy`].

use synvak_db::Db;

use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::gitattributes::collect_gitattributes_findings;
use crate::analyzers::heuristics::mode_transition_findings;
use crate::analyzers::indirection::indirection_findings_with_caches;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::analyze_snapshot_with_cache;
use crate::error::EngineError;
use crate::git::{ResolveBudget, TreeStore};

use super::launcher::Launcher;
use super::subtract::{is_unanalyzed_signal, same_resolved_target};

/// File counters taken from the `head` analysis.
pub(super) struct ScanCounts {
    pub(super) files_scanned: u64,
    pub(super) files_skipped: u64,
}

/// Inserts the findings of the tree analyzers into `sink`, in a fixed order.
///
/// Policy findings (`SVK9004`, `SVK9005`) are added by the caller.
pub(super) fn run_analyzers<S: TreeStore>(
    store: &S,
    base_snap: Option<&TreeSnapshot<S::Id>>,
    head_snap: &TreeSnapshot<S::Id>,
    db: &Db,
    sink: &mut FindingSink,
) -> Result<ScanCounts, EngineError> {
    // Keep `base` and `head` parse/resolve budgets strictly decoupled so `head`
    // cannot exhaust `base`'s budget and mask findings via subtraction.
    let mut head_cache = JsonCache::new();
    let mut base_cache = JsonCache::new();
    let mut head_resolve = ResolveBudget::new();
    let mut base_resolve = ResolveBudget::new();
    let head_analysis =
        analyze_snapshot_with_cache(store, head_snap, db, &mut head_cache, &mut head_resolve)?;
    match base_snap {
        None => sink.insert_prioritized(head_analysis.findings),
        Some(bs) => {
            let base_analysis =
                analyze_snapshot_with_cache(store, bs, db, &mut base_cache, &mut base_resolve)?;
            {
                let mut launcher =
                    Launcher::new(store, bs, head_snap, db, &mut head_cache, &mut base_cache);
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
                            head_snap,
                            &f.path,
                            &mut base_resolve,
                            &mut head_resolve,
                        );
                    if !subtract {
                        sink.insert(launcher.explain(f));
                    }
                }
            }
        }
    }
    // X25 and A7c compare both trees directly, so they bypass the subtraction above.
    sink.insert_prioritized(indirection_findings_with_caches(
        store,
        base_snap,
        head_snap,
        db,
        &mut base_cache,
        &mut head_cache,
        &mut base_resolve,
        &mut head_resolve,
    )?);
    sink.insert_prioritized(mode_transition_findings(base_snap, head_snap));
    collect_gitattributes_findings(
        store,
        base_snap,
        head_snap,
        &mut base_resolve,
        &mut head_resolve,
        sink,
    )?;
    Ok(ScanCounts {
        files_scanned: head_analysis.files_scanned,
        files_skipped: head_analysis.files_skipped,
    })
}
