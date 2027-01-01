//! Runs the tree analyzers over the `base`/`head` snapshots for [`super::diff_with_policy`].

use synvak_db::Db;

use crate::analyzers::budget::{FindingSink, JsonCache};
use crate::analyzers::gitattributes::collect_gitattributes_findings;
use crate::analyzers::heuristics::mode_transition_findings;
use crate::analyzers::indirection::indirection_findings_with_caches;
use crate::analyzers::snapshot::TreeSnapshot;
use crate::analyzers::tree::analyze_snapshot_with_cache;
use crate::error::EngineError;
use crate::finding::Finding;
use crate::git::{ResolveBudget, TreeStore};

use super::launcher::Launcher;
use super::subtract::{is_unanalyzed_signal, lower_if_unchanged, same_resolved_target};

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
    run_analyzers_inner(
        store,
        base_snap,
        head_snap,
        db,
        sink,
        &mut head_cache,
        &mut base_cache,
        &mut head_resolve,
        &mut base_resolve,
    )
}

/// Runs every tree analyzer with explicit caches and per-side budgets so unit
/// tests can observe the real engine's per-side work without globals.
#[allow(clippy::too_many_arguments)]
fn run_analyzers_inner<S: TreeStore>(
    store: &S,
    base_snap: Option<&TreeSnapshot<S::Id>>,
    head_snap: &TreeSnapshot<S::Id>,
    db: &Db,
    sink: &mut FindingSink,
    head_cache: &mut JsonCache<S::Id>,
    base_cache: &mut JsonCache<S::Id>,
    head_resolve: &mut ResolveBudget,
    base_resolve: &mut ResolveBudget,
) -> Result<ScanCounts, EngineError> {
    let lower = |f: Finding, base_resolve: &mut _, head_resolve: &mut _| match base_snap {
        Some(bs) => lower_if_unchanged(f, bs, head_snap, base_resolve, head_resolve),
        None => f,
    };
    let head_analysis =
        analyze_snapshot_with_cache(store, head_snap, db, head_cache, head_resolve)?;
    match base_snap {
        None => sink.insert_prioritized(head_analysis.findings),
        Some(bs) => {
            let base_analysis =
                analyze_snapshot_with_cache(store, bs, db, base_cache, base_resolve)?;
            {
                let mut launcher = Launcher::new(store, bs, head_snap, db, head_cache, base_cache);
                for f in head_analysis.findings {
                    if FindingSink::is_truncation_sentinel(&f) {
                        sink.mark_truncated(f.severity);
                        continue;
                    }
                    // Fail-closed signals (`SVK9002`/`SVK9003`) mean "unknown", never
                    // "equal", so they are sticky and never subtracted in `diff`.
                    let subtract = !is_unanalyzed_signal(&f.signal_id)
                        && base_analysis.findings.contains(&f)
                        && same_resolved_target(bs, head_snap, &f.path, base_resolve, head_resolve);
                    if !subtract {
                        let f = lower(f, base_resolve, head_resolve);
                        sink.insert(launcher.explain(f));
                    }
                }
            }
        }
    }
    // X25 and A7c compare both trees directly, so they bypass the subtraction above.
    let indirect = indirection_findings_with_caches(
        store,
        base_snap,
        head_snap,
        db,
        base_cache,
        head_cache,
        base_resolve,
        head_resolve,
    )?;
    sink.insert_prioritized(
        indirect
            .into_iter()
            .map(|f| lower(f, base_resolve, head_resolve))
            .collect(),
    );
    sink.insert_prioritized(mode_transition_findings(base_snap, head_snap));
    collect_gitattributes_findings(
        store,
        base_snap,
        head_snap,
        base_resolve,
        head_resolve,
        sink,
    )?;
    Ok(ScanCounts {
        files_scanned: head_analysis.files_scanned,
        files_skipped: head_analysis.files_skipped,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use synvak_db::Db;

    use super::run_analyzers_inner;
    use crate::SignalId;
    use crate::analyzers::budget::{FindingSink, JsonCache};
    use crate::analyzers::signals::SVK_AUTORUN_MATCH;
    use crate::analyzers::snapshot::TreeSnapshot;
    use crate::finding::Finding;
    use crate::git::{MemId, MemTreeStore, RawEntry, ResolveBudget};

    const REG: u16 = 0o100_644;
    const LINK: u16 = 0o120_000;
    const TASKS: &[u8] = br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"sh run.sh","runOptions":{"runOn":"folderOpen"}}]}"#;
    type File<'a> = (&'a str, u16, &'a [u8]);

    fn tree(store: &mut MemTreeStore, files: &[File<'_>]) -> MemId {
        let mut dirs: BTreeMap<&str, Vec<File<'_>>> = BTreeMap::new();
        let mut entries = Vec::new();
        for &(path, mode, content) in files {
            match path.split_once('/') {
                Some((dir, rest)) => dirs.entry(dir).or_default().push((rest, mode, content)),
                None => entries.push(RawEntry {
                    name: path.as_bytes().to_vec(),
                    mode,
                    id: store.add_blob(content.to_vec()),
                }),
            }
        }
        for (dir, sub) in dirs {
            let id = tree(store, &sub);
            entries.push(RawEntry {
                name: dir.as_bytes().to_vec(),
                mode: 0o040_000,
                id,
            });
        }
        store.add_tree(entries)
    }

    struct Observed {
        findings: BTreeSet<Finding>,
        base: (u64, u64, u64),
        head: (u64, u64, u64),
    }

    fn projection_counts(budget: &ResolveBudget) -> (u64, u64, u64) {
        let p = &budget.projection;
        (p.invocations, p.visited, p.retained)
    }

    fn observe(base: &[File<'_>], head: &[File<'_>]) -> Observed {
        let db = Db::embedded().expect("db");
        let mut store = MemTreeStore::new();
        let base_id = tree(&mut store, base);
        let head_id = tree(&mut store, head);
        let base_snap = TreeSnapshot::read(&store, Some(&base_id)).expect("base snapshot");
        let head_snap = TreeSnapshot::read(&store, Some(&head_id)).expect("head snapshot");
        let mut head_cache = JsonCache::new();
        let mut base_cache = JsonCache::new();
        let mut head_resolve = ResolveBudget::new();
        let mut base_resolve = ResolveBudget::new();
        let mut sink = FindingSink::new();
        run_analyzers_inner(
            &store,
            Some(&base_snap),
            &head_snap,
            db,
            &mut sink,
            &mut head_cache,
            &mut base_cache,
            &mut head_resolve,
            &mut base_resolve,
        )
        .expect("analyze");
        Observed {
            findings: sink.finish().expect("finish"),
            base: projection_counts(&base_resolve),
            head: projection_counts(&head_resolve),
        }
    }

    fn reports_changed_script(findings: &BTreeSet<Finding>) -> bool {
        let svk = SignalId::new(SVK_AUTORUN_MATCH).expect("svk");
        findings
            .iter()
            .any(|f| f.signal_id == svk && f.path.as_bytes() == b"run.sh")
    }

    fn scenario(linked: bool) -> Observed {
        let mut base: Vec<File<'_>> = vec![("run.sh", REG, b"echo v1\n")];
        let mut head: Vec<File<'_>> = vec![("run.sh", REG, b"echo v2\n")];
        let extra: &[File<'_>] = if linked {
            &[
                (".vscode", LINK, &b"payload"[..]),
                ("payload/tasks.json", REG, TASKS),
            ]
        } else {
            &[(".vscode/tasks.json", REG, TASKS)]
        };
        base.extend_from_slice(extra);
        head.extend_from_slice(extra);
        observe(&base, &head)
    }

    #[test]
    fn projection_work_is_measured_per_side_through_the_engine() {
        let none = scenario(false);
        assert!(
            reports_changed_script(&none.findings),
            "{:?}",
            none.findings
        );
        for side in [none.base, none.head] {
            assert!(side.0 <= 2, "at most two callers per side: {side:?}");
            assert_eq!(
                (side.1, side.2),
                (0, 0),
                "no link projects nothing: {side:?}"
            );
        }

        let linked = scenario(true);
        let again = scenario(true);
        assert_eq!(
            (linked.base, linked.head, &linked.findings),
            (again.base, again.head, &again.findings),
            "fresh runs must measure the same work"
        );
        assert!(
            reports_changed_script(&linked.findings),
            "{:?}",
            linked.findings
        );
        for side in [linked.base, linked.head] {
            let (invocations, visited, retained) = side;
            assert!((1..=2).contains(&invocations), "{side:?}");
            assert!(visited >= 1 && visited <= invocations, "{side:?}");
            assert!(retained >= 1 && retained <= visited, "{side:?}");
        }
        println!(
            "projection no-link base={:?} head={:?}; link base={:?} head={:?}",
            none.base, none.head, linked.base, linked.head
        );
    }

    #[test]
    fn projection_work_is_charged_to_the_side_that_holds_the_link() {
        let run: File<'_> = ("run.sh", REG, b"echo v1\n");
        let seen = observe(
            &[run],
            &[
                run,
                (".vscode", LINK, b"payload"),
                ("payload/tasks.json", REG, TASKS),
            ],
        );
        assert_eq!((seen.base.1, seen.base.2), (0, 0), "{:?}", seen.base);
        assert!(seen.head.1 >= 1 && seen.head.2 >= 1, "{:?}", seen.head);
    }
}
