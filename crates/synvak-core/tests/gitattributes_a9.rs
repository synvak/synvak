//! Integration and adversarial regression tests for A9 `.gitattributes` (`SVK5006`).

use synvak_core::analyzers::gitattributes::MAX_FINDINGS_PER_GITATTRIBUTES;
use synvak_core::analyzers::signals::{
    SVK_GITATTRIBUTES_EVASION, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::engine::{ReportWarning, TreeRef, audit, diff};
use synvak_core::finding::Severity;
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::parsers::MAX_GITATTRIBUTES_BYTES;
use synvak_db::Db;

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

fn dir(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o040_000,
        id,
    }
}

fn symlink(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o120_000,
        id,
    }
}

#[test]
fn detects_driver_hooks_and_hiding_with_severity_tiers() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let content = concat!(
        "*.rs diff=rust\n",
        "*.txt merge=text\n",
        "*.rs filter=evil\n",
        "*.py diff=custom_diff\n",
        "*.go merge=custom_merge\n",
        "*.bin filter=lfs diff=lfs merge=lfs\n",
        "*.ts -diff\n",
        "*.png binary\n",
        "docs/spec.txt linguist-generated=TRUE\n",
        "vendor/** linguist-vendored\n",
        "ok.js linguist-generated=false\n",
    );
    let blob = store.add_blob(content.as_bytes().to_vec());
    let head = store.add_tree(vec![file(b".gitattributes", blob)]);

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    let a9: Vec<_> = rep
        .findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION)
        .collect();

    // Built-in `diff=rust`, `merge=text`, and `linguist-generated=false` must not fire.
    assert!(
        !a9.iter()
            .any(|f| f.line == Some(1) || f.line == Some(2) || f.line == Some(11)),
        "benign directives fired: {a9:#?}"
    );
    // Custom hooks and code/broad hiding must be High.
    for line in [3u32, 4, 5, 7, 10] {
        assert!(
            a9.iter()
                .any(|f| f.line == Some(line) && f.severity == Severity::High),
            "expected High at line {line}: {a9:#?}"
        );
    }
    // LFS and narrow non-asset hiding must be Medium.
    assert!(
        a9.iter()
            .any(|f| f.line == Some(6) && f.severity == Severity::Medium)
    );
    assert!(
        a9.iter()
            .any(|f| f.line == Some(9) && f.severity == Severity::Medium)
    );
    // Routine binary asset (`*.png binary`) must be Low.
    assert!(
        a9.iter()
            .any(|f| f.line == Some(8) && f.severity == Severity::Low)
    );
}

#[test]
fn diff_reports_only_new_rules_and_expands_root_macros_in_subdirs() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();

    let base_root_attr = store.add_blob(b"*.png binary\n".to_vec());
    let sub_attr = store.add_blob(b"*.rs stealth\n".to_vec());
    let sub_tree = store.add_tree(vec![file(b".gitattributes", sub_attr)]);
    let base = store.add_tree(vec![
        file(b".gitattributes", base_root_attr),
        dir(b"src", sub_tree),
    ]);

    // Attacker adds a root macro `[attr]stealth -diff` without touching `src/.gitattributes`.
    let head_root_attr = store.add_blob(b"*.png binary\n[attr]stealth -diff\n".to_vec());
    let head = store.add_tree(vec![
        file(b".gitattributes", head_root_attr),
        dir(b"src", sub_tree),
    ]);

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    // A head-only macro is "changed", so the unchanged root `*.png binary` is conservatively re-reported.
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b".gitattributes"
            && f.line == Some(1)
    }));
    // Both the root macro definition AND the subdir expansion on `src/.gitattributes` must fire High.
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b".gitattributes"
            && f.severity == Severity::High
    }));
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b"src/.gitattributes"
            && f.severity == Severity::High
    }));
}

#[test]
fn adversarial_sticky_svk9002_when_base_and_head_share_oversized_gitattributes() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let oversized = store.add_blob(vec![
        b'a';
        usize::try_from(MAX_GITATTRIBUTES_BYTES)
            .expect("fits usize")
            + 1
    ]);
    let readme = store.add_blob(b"hi\n".to_vec());
    let base = store.add_tree(vec![file(b".gitattributes", oversized)]);
    let head = store.add_tree(vec![
        file(b".gitattributes", oversized),
        file(b"README.md", readme),
    ]);

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_UNANALYZED_FILE
            && f.path.as_bytes() == b".gitattributes"
            && f.severity == Severity::High
    }));
}

#[test]
fn adversarial_low_flood_cannot_hide_high_rule_in_same_gitattributes() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let mut content = String::new();
    for i in 0..(MAX_FINDINGS_PER_GITATTRIBUTES + 20) {
        content.push_str(&format!("img_{i}.png binary\n"));
    }
    content.push_str("*.rs filter=evil\n");
    let blob = store.add_blob(content.into_bytes());
    let head = store.add_tree(vec![file(b".gitattributes", blob)]);

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION && f.severity == Severity::High
    }));
    assert!(
        rep.findings.iter().any(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE && f.severity == Severity::High
        })
    );
}

#[test]
fn adversarial_symlink_and_case_variant_gitattributes() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();

    // Symlink pointing to an in-repo file with malicious rule.
    let target_blob = store.add_blob(b"*.rs -diff\n".to_vec());
    let link_blob = store.add_blob(b"hidden.txt".to_vec());
    let escaping_link = store.add_blob(b"../outside".to_vec());
    let sub = store.add_tree(vec![symlink(b".GITATTRIBUTES", escaping_link)]);
    let head = store.add_tree(vec![
        file(b"hidden.txt", target_blob),
        symlink(b".gitattributes", link_blob),
        dir(b"sub", sub),
    ]);

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b".gitattributes"
            && f.severity == Severity::High
    }));
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_UNANALYZED_FILE
            && f.path.as_bytes() == b"sub/.GITATTRIBUTES"
            && f.severity == Severity::High
    }));
}

#[test]
fn audit_equals_diff_from_empty_tree_for_gitattributes() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let empty = store.add_tree(vec![]);
    let blob = store.add_blob(b"*.rs -diff\n*.png binary\n".to_vec());
    let head = store.add_tree(vec![file(b".gitattributes", blob)]);

    let a = audit(&store, tref(&head, "h1"), db).expect("audit");
    let d = diff(&store, Some(tref(&empty, "e0")), tref(&head, "h1"), db).expect("diff");
    assert_eq!(a.findings, d.findings);
}

#[test]
fn adversarial_cr_whitespace_and_octal_escapes_cannot_bypass() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let payload = concat!(
        "*.rs\rfilter=evil\n",
        "*.py text\r-diff\n",
        "*.go binary\r\r\n",
        "\r[attr]m -diff\n",
        "\"\\052\" -diff\n",
    );
    let blob = store.add_blob(payload.as_bytes().to_vec());
    let head = store.add_tree(vec![file(b".gitattributes", blob)]);

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    for line in [1u32, 2, 3, 4, 5] {
        assert!(
            rep.findings.iter().any(|f| {
                f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
                    && f.line == Some(line)
                    && f.severity == Severity::High
            }),
            "expected High at line {line}: {:#?}",
            rep.findings
        );
    }

    // `\000` octal NUL must fail closed with SVK9002.
    let nul_blob = store.add_blob(b"\"\\000\" -diff\n".to_vec());
    let nul_head = store.add_tree(vec![file(b".gitattributes", nul_blob)]);
    let nul_rep = audit(&store, tref(&nul_head, "h2"), db).expect("audit");
    assert!(
        nul_rep.findings.iter().any(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE && f.severity == Severity::High
        })
    );
}

#[test]
fn adversarial_driver_hook_swap_and_macro_hook_swap_are_not_subtracted() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();

    let base_root = store.add_blob(b"*.rs filter=rustfmt\n[attr]m filter=benign\n".to_vec());
    let sub_attr = store.add_blob(b"*.rs m\n".to_vec());
    let sub_tree = store.add_tree(vec![file(b".gitattributes", sub_attr)]);
    let base = store.add_tree(vec![
        file(b".gitattributes", base_root),
        dir(b"src", sub_tree),
    ]);

    let head_root = store.add_blob(b"*.rs filter=evil_rce\n[attr]m filter=evil_macro\n".to_vec());
    let head = store.add_tree(vec![
        file(b".gitattributes", head_root),
        dir(b"src", sub_tree),
    ]);

    let rep = diff(&store, Some(tref(&base, "b1")), tref(&head, "h1"), db).expect("diff");
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b".gitattributes"
            && f.line == Some(1)
            && f.severity == Severity::High
    }));
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b"src/.gitattributes"
            && f.severity == Severity::High
    }));
}

#[test]
fn adversarial_chained_macros_and_case_variant_root_macros() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();

    let root_lower = store.add_blob(b"[attr]m1 -diff\n[attr]m2 m1\n".to_vec());
    let root_upper = store.add_blob(b"[attr]m1 filter=evil\n".to_vec());
    let sub_attr = store.add_blob(b"*.rs m2\n*.py m1\n".to_vec());
    let sub_tree = store.add_tree(vec![file(b".gitattributes", sub_attr)]);
    let head = store.add_tree(vec![
        file(b".GITATTRIBUTES", root_upper),
        file(b".gitattributes", root_lower),
        dir(b"src", sub_tree),
    ]);

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    // Chained macro `m2 -> m1 -> -diff` must fire High on `src/.gitattributes` line 1.
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b"src/.gitattributes"
            && f.line == Some(1)
            && f.severity == Severity::High
    }));
    // Merged root case-variant macro `m1` must preserve `filter=evil` on line 2.
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b"src/.gitattributes"
            && f.line == Some(2)
            && f.snippet
                .as_ref()
                .is_some_and(|s| s.as_str().contains("filter=evil"))
    }));
}

#[test]
fn adversarial_wildcard_hiding_linguist_case_env_and_dup_tokens() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let dup_line = format!("*.rs{}\n", " -diff".repeat(80));
    let content = format!(
        "{dup_line}?* -diff\n*.r[s] -diff\nsrc/*.* binary\n.env -diff\nfoo.txt linguist-generated=FALSE\n*.rs -merge\n*.rs filter=evil\n"
    );
    let blob = store.add_blob(content.into_bytes());
    let head = store.add_tree(vec![file(b".gitattributes", blob)]);

    let rep = audit(&store, tref(&head, "h1"), db).expect("audit");
    // Duplicate `-diff` on line 1 must not burn budget or hide line 8 `filter=evil`.
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.line == Some(8)
            && f.severity == Severity::High
    }));
    // Wildcard obfuscations (`?*`, `*.r[s]`, `src/*.*`), `.env`, and `-merge` must all be High.
    for line in [2u32, 3, 4, 5, 7] {
        assert!(
            rep.findings.iter().any(|f| {
                f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
                    && f.line == Some(line)
                    && f.severity == Severity::High
            }),
            "expected High at line {line}: {:#?}",
            rep.findings
        );
    }
    // `linguist-generated=FALSE` (uppercase) is treated as enabled (Medium on `foo.txt`).
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.line == Some(6)
            && f.severity == Severity::Medium
    }));
}

#[test]
fn adversarial_macro_expansion_bomb_stays_bounded_and_fast() {
    let db = Db::embedded().expect("db");
    let mut store = MemTreeStore::new();
    let root_attr = store.add_blob(format!("[attr]m{}\n", " -diff".repeat(120)).into_bytes());
    let mut content = String::new();
    for i in 0..500 {
        content.push_str(&format!("f{i}.rs{}\n", " m".repeat(120)));
    }
    let blob = store.add_blob(content.into_bytes());
    let leaf = store.add_tree(vec![file(b".gitattributes", blob)]);
    let mut root_entries: Vec<RawEntry<MemId>> = (0..100)
        .map(|i| dir(format!("d{i:03}").as_bytes(), leaf))
        .collect();
    root_entries.push(file(b".gitattributes", root_attr));
    let root = store.add_tree(root_entries);

    let rep = audit(&store, tref(&root, "h1"), db).expect("audit");
    assert!(rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            && f.path.as_bytes() == b"d000/.gitattributes"
            && f.severity == Severity::High
    }));
}

fn a9_lines(rep: &synvak_core::engine::Report, path: &[u8]) -> Vec<(u32, Severity)> {
    rep.findings
        .iter()
        .filter(|f| f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION && f.path.as_bytes() == path)
        .map(|f| (f.line.unwrap_or(0), f.severity))
        .collect()
}

fn root_diff(base: &str, head: &str) -> synvak_core::engine::Report {
    let mut s = MemTreeStore::new();
    let bb = s.add_blob(base.as_bytes().to_vec());
    let hb = s.add_blob(head.as_bytes().to_vec());
    let b = s.add_tree(vec![file(b".gitattributes", bb)]);
    let h = s.add_tree(vec![file(b".gitattributes", hb)]);
    diff(
        &s,
        Some(tref(&b, "b")),
        tref(&h, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff")
}

#[test]
fn forward_referenced_macro_expands_regardless_of_definition_order() {
    let head = "[attr]a b\n[attr]b -diff\n*.js a\n";
    let mut s = MemTreeStore::new();
    let hb = s.add_blob(head.as_bytes().to_vec());
    let h = s.add_tree(vec![file(b".gitattributes", hb)]);
    let rep = audit(&s, tref(&h, "h"), Db::embedded().expect("db")).expect("audit");
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, sev)| l == 3 && sev == Severity::High)
    );
    let d = root_diff("[attr]b -diff\n", head);
    assert!(a9_lines(&d, b".gitattributes").iter().any(|&(l, _)| l == 3));
}

#[test]
fn cyclic_macros_terminate_and_still_expand() {
    let rep = root_diff("", "[attr]a b\n[attr]b a -diff\n*.js a\n");
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 3)
    );
}

#[test]
fn macro_attribute_overflow_fails_closed() {
    let body: String = (0..70).map(|i| format!(" x{i}")).collect();
    let rep = root_diff("", &format!("[attr]big{body}\n"));
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_UNANALYZED_FILE)
    );
}

#[test]
fn reorder_attack_is_not_subtracted() {
    let rep = root_diff("*.js -diff\n*.js diff\n", "*.js diff\n*.js -diff\n");
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 2)
    );
}

#[test]
fn removing_a_later_overriding_line_is_not_subtracted() {
    let rep = root_diff("*.js -diff\n*.js diff\n", "*.js -diff\n");
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 1)
    );
}

#[test]
fn deleting_an_overriding_subdir_file_is_not_subtracted() {
    let mut s = MemTreeStore::new();
    let root = s.add_blob(b"*.js -diff\n".to_vec());
    let sub = s.add_blob(b"*.js diff\n".to_vec());
    let readme = s.add_blob(b"x".to_vec());
    let sub_with = s.add_tree(vec![file(b".gitattributes", sub)]);
    let sub_without = s.add_tree(vec![file(b"README", readme)]);
    let b = s.add_tree(vec![file(b".gitattributes", root), dir(b"sub", sub_with)]);
    let h = s.add_tree(vec![
        file(b".gitattributes", root),
        dir(b"sub", sub_without),
    ]);
    let rep = diff(
        &s,
        Some(tref(&b, "b")),
        tref(&h, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 1),
        "{:#?}",
        rep.findings
    );
}

#[test]
fn unchanged_root_without_descendant_changes_stays_subtracted() {
    let db = Db::embedded().expect("db");
    let mut s = MemTreeStore::new();
    let root_rule = b"*.js -diff\n";
    let sub_rule = b"*.md foo\n";
    let root = s.add_blob(root_rule.to_vec());
    let sub = s.add_blob(sub_rule.to_vec());
    let sub_t = s.add_tree(vec![file(b".gitattributes", sub)]);
    let base = s.add_tree(vec![file(b".gitattributes", root), dir(b"sub", sub_t)]);
    // Only an unrelated inert head file changes, so the root blob, sub blob,
    // and sub tree id are shared while the two trees and labels are distinct.
    let readme = s.add_blob(b"inert\n".to_vec());
    let head = s.add_tree(vec![
        file(b".gitattributes", root),
        dir(b"sub", sub_t),
        file(b"README", readme),
    ]);

    // Same tree id and same revision label: the engine short-circuits before
    // any analysis, so this proves the previous test never reached A9 at all
    // (zero scans/reads). Distinct labels sharing one tree are analyzed (D4).
    s.reset_stats();
    let same = diff(&s, Some(tref(&base, "b")), tref(&base, "b"), db).expect("same-id diff");
    assert!(a9_lines(&same, b".gitattributes").is_empty());
    assert_eq!(same.scope.warnings, vec![ReportWarning::BaseEqualsHead]);
    assert_eq!(same.scope.files_scanned, 0);
    assert_eq!(s.blob_reads(), 0);

    // Positive control: audit(head) must actually detect the shared root rule.
    let audited = audit(&s, tref(&head, "h"), db).expect("audit");
    assert_eq!(
        a9_lines(&audited, b".gitattributes"),
        vec![(1, Severity::High)]
    );

    s.reset_stats();
    let base_ref = tref(&base, "b");
    let head_ref = tref(&head, "h");
    assert_ne!(base, head);
    assert_ne!(base_ref.id, head_ref.id);
    assert_ne!(base_ref.oid.as_str(), head_ref.oid.as_str());

    let rep = diff(&s, Some(base_ref), head_ref, db).expect("diff");
    assert_eq!(rep.scope.base_oid.as_deref(), Some("b"));
    assert_eq!(rep.scope.head_oid, "h");
    assert!(!rep.scope.warnings.contains(&ReportWarning::BaseEqualsHead));
    assert_eq!(rep.scope.files_scanned, 3);
    assert_eq!(s.blob_reads(), 3, "root base/head and sub head blobs");
    assert_eq!(
        s.blob_bytes_read(),
        u64::try_from(2 * root_rule.len() + sub_rule.len()).expect("bytes fit u64"),
        "only .gitattributes blobs are read"
    );
    assert!(
        !rep.findings.iter().any(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE
                || f.signal_id.as_str() == SVK_UNANALYZED_TREE_ENTRY
        }),
        "unexpected fail-closed finding: {:#?}",
        rep.findings
    );
    assert!(a9_lines(&rep, b".gitattributes").is_empty());
}

#[test]
fn benign_macro_override_change_is_not_subtracted() {
    // Base: `keep` restores `diff` after the hiding line. Head: `keep` no longer does.
    let base = "[attr]keep diff\n*.js -diff\n*.js keep\n";
    let head = "[attr]keep foo\n*.js -diff\n*.js keep\n";
    let rep = root_diff(base, head);
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 2)
    );
}

#[test]
fn unchanged_subdir_using_redefined_macro_makes_ancestor_dirty() {
    let mut s = MemTreeStore::new();
    let base_root = s.add_blob(b"[attr]keep diff\n*.js -diff\n".to_vec());
    let head_root = s.add_blob(b"[attr]keep foo\n*.js -diff\n".to_vec());
    let sub = s.add_blob(b"*.js keep\n".to_vec());
    let sub_t = s.add_tree(vec![file(b".gitattributes", sub)]);
    let b = s.add_tree(vec![file(b".gitattributes", base_root), dir(b"sub", sub_t)]);
    let h = s.add_tree(vec![file(b".gitattributes", head_root), dir(b"sub", sub_t)]);
    let rep = diff(
        &s,
        Some(tref(&b, "b")),
        tref(&h, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 2)
    );
}

#[test]
fn audit_equals_diff_from_empty_for_reordered_and_macro_content() {
    let content = "[attr]a b\n[attr]b -diff\n*.js diff\n*.js -diff\n*.rs a\n";
    let mut s = MemTreeStore::new();
    let hb = s.add_blob(content.as_bytes().to_vec());
    let h = s.add_tree(vec![file(b".gitattributes", hb)]);
    let a = audit(&s, tref(&h, "h"), Db::embedded().expect("db")).expect("audit");
    let d = diff(&s, None, tref(&h, "h"), Db::embedded().expect("db")).expect("diff");
    assert_eq!(a.findings, d.findings);
}

#[test]
fn backslash_escaped_pattern_keeps_code_severity() {
    let mut s = MemTreeStore::new();
    let hb = s.add_blob(b"a.j\\s -diff\nmain.js -diff\nfoo\\ -diff\n".to_vec());
    let h = s.add_tree(vec![file(b".gitattributes", hb)]);
    let rep = audit(&s, tref(&h, "h"), Db::embedded().expect("db")).expect("audit");
    let lines = a9_lines(&rep, b".gitattributes");
    assert!(lines.contains(&(1, Severity::High)), "{lines:?}");
    assert!(lines.contains(&(2, Severity::High)), "{lines:?}");
}

#[test]
fn executable_and_bytecode_extensions_are_not_low() {
    let exts = [
        "wasm", "jar", "war", "class", "pyc", "so", "dll", "dylib", "exe", "bin",
    ];
    let content: String = exts.iter().map(|e| format!("*.{e} -diff\n")).collect();
    let mut s = MemTreeStore::new();
    let hb = s.add_blob(content.into_bytes());
    let h = s.add_tree(vec![file(b".gitattributes", hb)]);
    let rep = audit(&s, tref(&h, "h"), Db::embedded().expect("db")).expect("audit");
    let lines = a9_lines(&rep, b".gitattributes");
    assert_eq!(lines.len(), exts.len());
    assert!(lines.iter().all(|&(_, sev)| sev > Severity::Low));
}

#[test]
fn unchanged_truncated_blob_emits_svk9002_in_audit_and_diff() {
    let mut content = String::from("[attr]m1 -diff filter=a filter=b\n");
    for i in 0..4000 {
        content.push_str(&format!("*.a{i} m1\n"));
    }
    let mut s = MemTreeStore::new();
    let blob = s.add_blob(content.into_bytes());
    let t = s.add_tree(vec![file(b".gitattributes", blob)]);
    // The engine short-circuits identical trees, so give base an unrelated extra file.
    let extra = s.add_blob(b"x".to_vec());
    let base_t = s.add_tree(vec![file(b".gitattributes", blob), file(b"README", extra)]);
    let count = |rep: &synvak_core::engine::Report| {
        rep.findings
            .iter()
            .filter(|f| {
                f.signal_id.as_str() == SVK_UNANALYZED_FILE
                    && f.path.as_bytes() == b".gitattributes"
                    && f.message == ".gitattributes rules exceed extraction budget"
            })
            .count()
    };
    let a = audit(&s, tref(&t, "h"), Db::embedded().expect("db")).expect("audit");
    let d = diff(
        &s,
        Some(tref(&base_t, "b")),
        tref(&t, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert_eq!(count(&a), 1);
    assert_eq!(count(&d), 1);
}

#[test]
fn many_paths_sharing_one_large_blob_pair_are_reported_consistently() {
    let mut head = String::new();
    for i in 0..4000 {
        head.push_str(&format!("*.a{i} -diff\n"));
    }
    let base = format!("{head}*.zzz -diff\n");
    let mut s = MemTreeStore::new();
    let hb = s.add_blob(head.into_bytes());
    let bb = s.add_blob(base.into_bytes());
    let ht = s.add_tree(vec![file(b".gitattributes", hb)]);
    let bt = s.add_tree(vec![file(b".gitattributes", bb)]);
    let names: Vec<Vec<u8>> = (0..5000).map(|i| format!("d{i:06}").into_bytes()).collect();
    let h = s.add_tree(names.iter().map(|n| dir(n, ht)).collect());
    let b = s.add_tree(names.iter().map(|n| dir(n, bt)).collect());
    let rep = diff(
        &s,
        Some(tref(&b, "b")),
        tref(&h, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    // Every `-diff` line except the last is followed by another `diff` mention, so it
    // cannot be proven unchanged and is reported (capped) for each path identically.
    let first = a9_lines(&rep, b"d000000/.gitattributes");
    assert!(!first.is_empty());
    assert!(first.iter().all(|&(l, _)| l <= 4000));
}

fn any_a9_or_9002(rep: &synvak_core::engine::Report) -> bool {
    rep.findings.iter().any(|f| {
        f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
            || f.signal_id.as_str() == SVK_UNANALYZED_FILE
    })
}

/// Git keeps only the last `[attr]m`; swapping two definitions flips `m` from `diff`
/// to `-diff` while the union of definitions stays identical.
#[test]
fn macro_redefinition_order_swap_is_reported() {
    let rep = root_diff(
        "*.js m\n[attr]m -diff\n[attr]m diff\n",
        "*.js m\n[attr]m diff\n[attr]m -diff\n",
    );
    assert!(any_a9_or_9002(&rep), "silent: {:#?}", rep.findings);
}

/// A redefined macro disables baseline subtraction for unrelated unchanged lines too.
#[test]
fn macro_redefinition_disables_subtraction_everywhere() {
    let text = "*.png binary\n[attr]m a\n[attr]m b\n";
    let rep = root_diff(text, &format!("{text}# touched\n"));
    assert!(!a9_lines(&rep, b".gitattributes").is_empty());
}

/// A base `.gitattributes` the walk skipped (path too long) is invisible; removing it
/// in head must not let an ancestor rule it overrode be subtracted.
#[test]
fn base_skipped_overriding_file_removal_is_reported() {
    let mut s = MemTreeStore::new();
    let root_attr = s.add_blob(b"*.js -diff\n".to_vec());
    let ov = s.add_blob(b"*.js diff\n".to_vec());
    let js = s.add_blob(b"x\n".to_vec());
    let mut tb = s.add_tree(vec![file(b".gitattributes", ov), file(b"x.js", js)]);
    let mut th = s.add_tree(vec![file(b"x.js", js)]);
    let mut segs: Vec<Vec<u8>> = vec![vec![b'd'; 250]; 16];
    segs.push(vec![b'e'; 70]);
    for seg in segs.iter().rev() {
        tb = s.add_tree(vec![dir(seg, tb)]);
        th = s.add_tree(vec![dir(seg, th)]);
    }
    let base = s.add_tree(vec![file(b".gitattributes", root_attr), dir(b"p", tb)]);
    let head = s.add_tree(vec![file(b".gitattributes", root_attr), dir(b"p", th)]);
    let rep = diff(
        &s,
        Some(tref(&base, "b")),
        tref(&head, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert!(any_a9_or_9002(&rep), "silent: {:#?}", rep.findings);
}

/// Many paths sharing one blob that uses a changed macro are all tainted (so the
/// unchanged root rule is reported); a shared blob without macro use taints nothing.
#[test]
fn shared_blob_macro_taint_is_decided_once_per_blob() {
    let run = |sub: &[u8]| {
        let mut s = MemTreeStore::new();
        let bb = s.add_blob(b"*.x -diff\n[attr]m a\n".to_vec());
        let hb = s.add_blob(b"*.x -diff\n[attr]m -diff\n".to_vec());
        let blob = s.add_blob(sub.to_vec());
        let sub_tree = s.add_tree(vec![file(b".gitattributes", blob)]);
        let names: Vec<Vec<u8>> = (0..50).map(|i| format!("d{i:03}").into_bytes()).collect();
        let mut be = vec![file(b".gitattributes", bb)];
        let mut he = vec![file(b".gitattributes", hb)];
        for n in &names {
            be.push(dir(n, sub_tree));
            he.push(dir(n, sub_tree));
        }
        let b = s.add_tree(be);
        let h = s.add_tree(he);
        diff(
            &s,
            Some(tref(&b, "b")),
            tref(&h, "h"),
            Db::embedded().expect("db"),
        )
        .expect("diff")
    };
    let uses = run(b"*.js m\n");
    assert!(
        a9_lines(&uses, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 1)
    );
    assert!(
        a9_lines(&uses, b"d049/.gitattributes")
            .iter()
            .any(|&(l, _)| l == 1)
    );
    let plain = run(b"*.js other\n");
    assert!(
        a9_lines(&plain, b".gitattributes")
            .iter()
            .all(|&(l, _)| l != 1)
    );
}

/// Total macro expansion work per file is bounded: thousands of lines each walking a
/// long macro chain must fail closed instead of burning `lines x per-line cap`.
#[test]
fn per_file_macro_expansion_budget_fails_closed() {
    let mut defs = String::new();
    for i in 0..1000 {
        defs.push_str(&format!("[attr]m{i} m{} m{} m{}\n", i + 1, i + 2, i + 3));
    }
    let mut uses = String::new();
    for i in 0..4000 {
        uses.push_str(&format!("*.u{i} m{}\n", i % 3));
    }
    let mut s = MemTreeStore::new();
    let root = s.add_blob(defs.into_bytes());
    let u = s.add_blob(uses.into_bytes());
    let sub = s.add_tree(vec![file(b".gitattributes", u)]);
    let head = s.add_tree(vec![file(b".gitattributes", root), dir(b"s", sub)]);
    let rep = audit(&s, tref(&head, "h"), Db::embedded().expect("db")).expect("audit");
    let n = rep
        .findings
        .iter()
        .filter(|f| {
            f.signal_id.as_str() == SVK_UNANALYZED_FILE
                && f.path.as_bytes() == b"s/.gitattributes"
                && f.message == ".gitattributes rules exceed extraction budget"
        })
        .count();
    assert_eq!(n, 1);
}

/// Code/CI-like files without a code extension are as sensitive as code: High.
#[test]
fn hooks_and_ci_manifests_are_high_when_hidden() {
    let mut s = MemTreeStore::new();
    let names = [
        ".husky/pre-commit",
        "Jenkinsfile",
        "Gemfile",
        ".circleci/config",
        "build.gradle",
        ".npmrc",
        ".pre-commit-config.yaml.bak",
    ];
    let text: String = names.iter().map(|n| format!("{n} -diff\n")).collect();
    let blob = s.add_blob(text.into_bytes());
    let head = s.add_tree(vec![file(b".gitattributes", blob)]);
    let rep = audit(&s, tref(&head, "h"), Db::embedded().expect("db")).expect("audit");
    let lines = a9_lines(&rep, b".gitattributes");
    assert_eq!(lines.len(), names.len());
    assert!(
        lines.iter().all(|&(_, sev)| sev == Severity::High),
        "{lines:?}"
    );
}

/// A directory skipped as `TooDeep` hides any `.gitattributes` inside it. Removing it
/// in head must not let the root rule it overrode be subtracted as "unchanged".
#[test]
fn removed_too_deep_directory_hiding_override_is_reported() {
    let mut s = MemTreeStore::new();
    let root_attr = s.add_blob(b"*.js -diff\n".to_vec());
    let ov = s.add_blob(b"*.js diff\n".to_vec());
    let other = s.add_blob(b"changed\n".to_vec());
    let mut deep = s.add_tree(vec![file(b".gitattributes", ov)]);
    for _ in 0..70 {
        deep = s.add_tree(vec![dir(b"d", deep)]);
    }
    let base = s.add_tree(vec![file(b".gitattributes", root_attr), dir(b"d", deep)]);
    let head = s.add_tree(vec![
        file(b".gitattributes", root_attr),
        file(b"other.txt", other),
    ]);
    let rep = diff(
        &s,
        Some(tref(&base, "b")),
        tref(&head, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION),
        "silent: {:#?}",
        rep.findings
    );
}

/// Fillers `lo..hi`: clusters of 60 macros that each reference the other 59, so one
/// expansion costs ~3540 body tokens yet stays under the 4096 per-line step cap.
fn filler_defs(lo: usize, hi: usize) -> String {
    let mut s = String::new();
    for i in lo..hi {
        s.push_str(&format!("[attr]f{i:04}"));
        let c = i / 60;
        for k in 0..60 {
            let o = c * 60 + k;
            if o != i {
                s.push_str(&format!(" f{o:04}"));
            }
        }
        s.push('\n');
    }
    s
}

/// Returns (svk5006 on root line 1, any svk9002).
fn run_filler(split: usize) -> (bool, bool) {
    let per = 20;
    let n = split * per;
    let dummies: String = (0..63).map(|i| format!(" x{i}")).collect();
    let mut s = MemTreeStore::new();
    let mk = |s: &mut MemTreeStore, zz: &str| {
        let mut root = format!("*.js -diff\n[attr]zz {zz}{dummies}\n");
        root.push_str(&filler_defs(0, if n > 0 { per } else { 0 }));
        let mut ents = vec![file(b".gitattributes", s.add_blob(root.into_bytes()))];
        for (j, name) in [
            b".GITATTRIBUTES".as_slice(),
            b".Gitattributes".as_slice(),
            b".gitAttributes".as_slice(),
            b".gitattributeS".as_slice(),
            b".GitAttributes".as_slice(),
        ]
        .iter()
        .enumerate()
        {
            if split > j + 1 {
                let body = filler_defs(per * (j + 1), per * (j + 2));
                ents.push(file(name, s.add_blob(body.into_bytes())));
            }
        }
        ents
    };
    let mut be = mk(&mut s, "diff");
    let mut he = mk(&mut s, "foo");
    let sub = s.add_blob(b"*.js zz\n".to_vec());
    let sub_t = s.add_tree(vec![file(b".gitattributes", sub)]);
    be.push(dir(b"sub", sub_t));
    he.push(dir(b"sub", sub_t));
    let b = s.add_tree(be);
    let h = s.add_tree(he);
    let rep = diff(
        &s,
        Some(tref(&b, "b")),
        tref(&h, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    (
        rep.findings.iter().any(|f| {
            f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
                && f.path.as_bytes() == b".gitattributes"
                && f.line == Some(1)
        }),
        rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_UNANALYZED_FILE),
    )
}

#[test]
fn filler_control_changed_macro_is_reported() {
    assert!(run_filler(0).0);
}

#[test]
fn filler_macros_exhaust_diff_budget_and_blind_changed_set() {
    let (reported, any9002) = run_filler(6);
    assert!(
        reported || any9002,
        "silent miss: changed macro `zz` undetected, no finding at all"
    );
}

#[test]
fn head_only_macro_used_by_unchanged_nested_file_reports_ancestor_rule() {
    let mut s = MemTreeStore::new();
    let sub = s.add_blob(b"*.js zz\n".to_vec());
    let sub_t = s.add_tree(vec![file(b".gitattributes", sub)]);
    let base_root = s.add_blob(b"*.js text\n".to_vec());
    let head_root = s.add_blob(b"*.js -diff\n[attr]zz -diff\n".to_vec());
    let b = s.add_tree(vec![file(b".gitattributes", base_root), dir(b"sub", sub_t)]);
    let h = s.add_tree(vec![file(b".gitattributes", head_root), dir(b"sub", sub_t)]);
    let rep = diff(
        &s,
        Some(tref(&b, "b")),
        tref(&h, "h"),
        Db::embedded().expect("db"),
    )
    .expect("diff");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id.as_str() == SVK_GITATTRIBUTES_EVASION
                && f.path.as_bytes() == b".gitattributes"),
        "head-only macro must dirty the nested user"
    );
}

#[test]
fn unchanged_rule_with_identical_trailing_same_property_lines_is_subtracted() {
    // Adding an unrelated line elsewhere must not resurrect a rule whose own
    // property and every later line touching that property are unchanged.
    let base = "*.js -diff\n*.md diff\n";
    let head = "*.sh text eol=lf\n*.js -diff\n*.md diff\n";
    let rep = root_diff(base, head);
    assert!(
        a9_lines(&rep, b".gitattributes").is_empty(),
        "{:#?}",
        a9_lines(&rep, b".gitattributes")
    );
}

#[test]
fn changed_trailing_same_property_line_is_not_subtracted() {
    let base = "*.js -diff\n*.md diff\n";
    let head = "*.js -diff\n*.md diff\n*.txt -diff\n";
    let rep = root_diff(base, head);
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 1),
        "{:#?}",
        a9_lines(&rep, b".gitattributes")
    );
}

#[test]
fn trailing_line_using_macro_needs_equal_macros_to_subtract() {
    let base = "[attr]keep diff\n*.js -diff\n*.js keep\n";
    let head = "[attr]keep foo\n*.js -diff\n*.js keep\n*.sh text\n";
    let rep = root_diff(base, head);
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 2),
        "{:#?}",
        a9_lines(&rep, b".gitattributes")
    );
}

#[test]
fn unchanged_bang_attr_line_is_subtracted_but_changed_is_reported() {
    let base = "*.js -diff\n*.md !diff\n";
    let same = "*.sh text eol=lf\n*.js -diff\n*.md !diff\n";
    let rep = root_diff(base, same);
    assert!(
        a9_lines(&rep, b".gitattributes").is_empty(),
        "{:#?}",
        a9_lines(&rep, b".gitattributes")
    );
    let changed = "*.js -diff\n*.md !diff\n*.txt !diff\n";
    let rep = root_diff(base, changed);
    assert!(
        a9_lines(&rep, b".gitattributes")
            .iter()
            .any(|&(l, _)| l == 1),
        "{:#?}",
        a9_lines(&rep, b".gitattributes")
    );
}
