//! Integration and adversarial regression tests for A9 `.gitattributes` (`SVK5006`).

use synvak_core::analyzers::gitattributes::MAX_FINDINGS_PER_GITATTRIBUTES;
use synvak_core::analyzers::signals::{SVK_GITATTRIBUTES_EVASION, SVK_UNANALYZED_FILE};
use synvak_core::engine::{TreeRef, audit, diff};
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
    // Unchanged `*.png binary` is subtracted.
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.line == Some(1) && f.path.as_bytes() == b".gitattributes")
    );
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
