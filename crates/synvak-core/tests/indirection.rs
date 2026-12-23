//! X25 direct local script indirection through the unified engine.

use std::collections::BTreeMap;

use synvak_core::analyzers::indirection::{MAX_REF_TOKENS, indirection_findings};
use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_UNANALYZED_FILE, SVK_UNANALYZED_TREE_ENTRY,
};
use synvak_core::analyzers::snapshot::TreeSnapshot;
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{Finding, Report, Severity, SignalId, TreeRef, audit, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const LINK: u16 = 0o120_000;
const NPM: &str = "pkg.npm.install-scripts";
const VSCODE: &str = "ide.vscode.tasks-folder-open";
/// `(path, mode, content)` of one file in a test tree.
type File<'a> = (&'a str, u16, &'a [u8]);

const X25_MSG: &str = "local script referenced by an execution trigger is new or changed";

/// Builds nested trees from `(path, mode, content)` triples. Like git, equal
/// contents share one blob id (`MemTreeStore` alone does not deduplicate).
fn tree(store: &mut MemTreeStore, files: &[File<'_>]) -> MemId {
    tree_in(store, &mut BTreeMap::new(), files)
}

fn tree_in(
    store: &mut MemTreeStore,
    blobs: &mut BTreeMap<Vec<u8>, MemId>,
    files: &[File<'_>],
) -> MemId {
    let mut dirs: BTreeMap<&str, Vec<File<'_>>> = BTreeMap::new();
    let mut entries = Vec::new();
    for &(path, mode, content) in files {
        match path.split_once('/') {
            Some((dir, rest)) => dirs.entry(dir).or_default().push((rest, mode, content)),
            None => {
                let id = *blobs
                    .entry(content.to_vec())
                    .or_insert_with(|| store.add_blob(content.to_vec()));
                entries.push(RawEntry {
                    name: path.as_bytes().to_vec(),
                    mode,
                    id,
                });
            }
        }
    }
    for (dir, sub) in dirs {
        let id = tree_in(store, blobs, &sub);
        entries.push(RawEntry {
            name: dir.as_bytes().to_vec(),
            mode: 0o040_000,
            id,
        });
    }
    store.add_tree(entries)
}

fn run_diff(base: &[File<'_>], head: &[File<'_>]) -> Report {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let mut blobs = BTreeMap::new();
    let b = tree_in(&mut store, &mut blobs, base);
    let h = tree_in(&mut store, &mut blobs, head);
    let base_ref = TreeRef {
        id: &b,
        oid: "base".into(),
    };
    let head_ref = TreeRef {
        id: &h,
        oid: "head".into(),
    };
    diff(&store, Some(base_ref), head_ref, db).expect("diff")
}

fn x25(report: &Report) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.message == X25_MSG)
        .collect()
}

fn paths(found: &[&Finding]) -> Vec<String> {
    found
        .iter()
        .map(|f| String::from_utf8_lossy(f.path.as_bytes()).into_owned())
        .collect()
}

const PKG: &[u8] = br#"{"scripts": {"postinstall": "node scripts/x.js", "test": "sh t.sh"}}"#;

#[test]
fn two_step_edit_of_referenced_script_is_reported() {
    let rep = run_diff(
        &[("package.json", REG, PKG), ("scripts/x.js", REG, b"// v1")],
        &[("package.json", REG, PKG), ("scripts/x.js", REG, b"// v2")],
    );
    let found = x25(&rep);
    assert_eq!(paths(&found), vec!["scripts/x.js"]);
    let f = found[0];
    assert_eq!(f.signal_id, SignalId::new(SVK_AUTORUN_MATCH).expect("svk"));
    assert_eq!(f.db_entry_id.as_deref(), Some(NPM));
    assert_eq!(f.severity, Severity::Medium);
    assert_eq!(f.snippet.as_ref().map(|s| s.as_str()), Some("package.json"));
    // The unchanged config itself is still subtracted as pre-existing.
    assert_eq!(rep.findings.len(), 1);
}

#[test]
fn unchanged_scripts_and_non_lifecycle_scripts_are_silent() {
    let rep = run_diff(
        &[
            ("package.json", REG, PKG),
            ("scripts/x.js", REG, b"1"),
            ("t.sh", REG, b"1"),
        ],
        &[
            ("package.json", REG, PKG),
            ("scripts/x.js", REG, b"1"),
            ("t.sh", REG, b"2"),
        ],
    );
    assert!(rep.findings.is_empty(), "{:?}", rep.findings);
}

#[test]
fn retargeting_a_trigger_to_an_existing_script_is_reported() {
    let other = br#"{"scripts": {"postinstall": "node tools/old.js"}}"#;
    let files = |pkg: &'static [u8]| -> Vec<File<'static>> {
        vec![
            ("package.json", REG, pkg),
            ("scripts/x.js", REG, b"1"),
            ("tools/old.js", REG, b"1"),
        ]
    };
    let rep = run_diff(&files(PKG), &files(other));
    assert_eq!(paths(&x25(&rep)), vec!["tools/old.js"]);
}

#[test]
fn vscode_tasks_need_folder_open_and_resolve_from_parent_dir() {
    let manual = br#"{"tasks": [{"command": "./scripts/a.sh"}]}"#;
    let auto = br#"// jsonc
    {"tasks": [{"command": "${workspaceFolder}/scripts/a.sh",
                "runOptions": {"runOn": "folderOpen"}}]}"#;
    let quiet = run_diff(
        &[
            (".vscode/tasks.json", REG, manual),
            ("scripts/a.sh", REG, b"1"),
        ],
        &[
            (".vscode/tasks.json", REG, manual),
            ("scripts/a.sh", REG, b"2"),
        ],
    );
    assert!(x25(&quiet).is_empty());

    let loud = run_diff(
        &[
            (".vscode/tasks.json", REG, auto),
            ("scripts/a.sh", REG, b"1"),
        ],
        &[
            (".vscode/tasks.json", REG, auto),
            ("scripts/a.sh", REG, b"2"),
        ],
    );
    let found = x25(&loud);
    assert_eq!(paths(&found), vec!["scripts/a.sh"]);
    assert_eq!(found[0].db_entry_id.as_deref(), Some(VSCODE));
}

#[test]
fn symlinked_script_is_tracked_at_its_real_path() {
    let pkg = br#"{"scripts": {"preinstall": "sh run.sh"}}"#;
    let rep = run_diff(
        &[
            ("package.json", REG, pkg),
            ("run.sh", LINK, b"real/a.sh"),
            ("real/a.sh", REG, b"1"),
        ],
        &[
            ("package.json", REG, pkg),
            ("run.sh", LINK, b"real/a.sh"),
            ("real/a.sh", REG, b"2"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["real/a.sh"]);
}

#[test]
fn audit_lists_every_referenced_script() {
    let db = Db::embedded().expect("embedded db");
    let mut store = MemTreeStore::new();
    let h = tree(
        &mut store,
        &[("package.json", REG, PKG), ("scripts/x.js", REG, b"1")],
    );
    let rep = audit(
        &store,
        TreeRef {
            id: &h,
            oid: "head".into(),
        },
        db,
    )
    .expect("audit");
    assert_eq!(paths(&x25(&rep)), vec!["scripts/x.js"]);
}

#[test]
fn token_budget_overflow_fails_closed() {
    let cmd = "a ".repeat(MAX_REF_TOKENS + 1);
    let pkg = format!(r#"{{"scripts": {{"postinstall": "{cmd}"}}}}"#);
    let rep = run_diff(&[], &[("package.json", REG, pkg.as_bytes())]);
    let unanalyzed = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(rep.findings.iter().any(|f| f.signal_id == unanalyzed
        && f.path.as_bytes() == b"package.json"
        && f.severity == Severity::High));
}

#[test]
fn unchanged_overflow_remains_fail_closed_in_diff() {
    let cmd = "a ".repeat(MAX_REF_TOKENS + 1);
    let pkg = format!(r#"{{"scripts": {{"postinstall": "{cmd}"}}}}"#);
    let rep = run_diff(
        &[
            ("package.json", REG, pkg.as_bytes()),
            ("README.md", REG, b"v1"),
        ],
        &[
            ("package.json", REG, pkg.as_bytes()),
            ("README.md", REG, b"v2"),
        ],
    );
    let unanalyzed = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings.iter().any(|f| f.signal_id == unanalyzed
            && f.path.as_bytes() == b"package.json"
            && f.severity == Severity::High),
        "X25 overflow must stay fail-closed in diff, got {:?}",
        rep.findings
    );
}

#[test]
fn claude_project_dir_and_quoted_space_paths_are_detected_in_diff() {
    let claude_cfg = br#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"sh \"$CLAUDE_PROJECT_DIR\"/scripts/x.sh"}]}]}}"#;
    let rep = run_diff(
        &[
            (".claude/settings.json", REG, claude_cfg),
            ("scripts/x.sh", REG, b"echo v1\n"),
        ],
        &[
            (".claude/settings.json", REG, claude_cfg),
            ("scripts/x.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["scripts/x.sh"]);

    let pkg = br#"{"scripts":{"postinstall":"sh \"./scripts/my hook.sh\""}}"#;
    let rep2 = run_diff(
        &[
            ("package.json", REG, pkg),
            ("scripts/my hook.sh", REG, b"echo v1\n"),
        ],
        &[
            ("package.json", REG, pkg),
            ("scripts/my hook.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep2)), vec!["scripts/my hook.sh"]);
}

#[test]
fn gemini_project_dir_script_only_change_is_reported_in_diff() {
    let cfg = br#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node \"$GEMINI_PROJECT_DIR\"/.gemini/hooks/start.js"}]}]}}"#;
    let rep = run_diff(
        &[
            (".gemini/settings.json", REG, cfg),
            (".gemini/hooks/start.js", REG, b"// v1\n"),
        ],
        &[
            (".gemini/settings.json", REG, cfg),
            (".gemini/hooks/start.js", REG, b"// v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec![".gemini/hooks/start.js"]);
}

#[test]
fn gemini_hook_env_value_script_change_is_reported_in_diff() {
    let cfg = br#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node \"$HOOK_SCRIPT\"","env":{"HOOK_SCRIPT":"tools/a.js"}}]}]}}"#;
    let rep = run_diff(
        &[
            (".gemini/settings.json", REG, cfg),
            ("tools/a.js", REG, b"// v1\n"),
        ],
        &[
            (".gemini/settings.json", REG, cfg),
            ("tools/a.js", REG, b"// v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["tools/a.js"]);
}

#[test]
fn powershell_env_project_dir_script_change_is_reported_in_diff() {
    let cfg = br#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node \"$env:GEMINI_PROJECT_DIR\\tools\\a.js\""}]}]}}"#;
    let rep = run_diff(
        &[
            (".gemini/settings.json", REG, cfg),
            ("tools/a.js", REG, b"// v1\n"),
        ],
        &[
            (".gemini/settings.json", REG, cfg),
            ("tools/a.js", REG, b"// v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["tools/a.js"]);
}

/// Audit #5: backslash-escaped quotes, cmd.exe caret-escaped quotes, and
/// unquoted Windows backslash paths must never hide modified scripts from X25.
#[test]
fn quote_escapes_and_desync_cannot_bypass_x25() {
    let cases: &[(&[u8], &str)] = &[
        // `echo \"; sh evil.sh`
        (
            br#"{"scripts":{"postinstall":"echo \\\"; sh evil.sh"}}"#,
            "evil.sh",
        ),
        // `echo "a\"b" && sh evil.sh`
        (
            br#"{"scripts":{"postinstall":"echo \"a\\\"b\" && sh evil.sh"}}"#,
            "evil.sh",
        ),
        // `echo ^" & scripts/evil.cmd` (cmd.exe caret escape)
        (
            br#"{"scripts":{"postinstall":"echo ^\" & scripts/evil.cmd"}}"#,
            "scripts/evil.cmd",
        ),
        // `cmd /c scripts\evil.cmd` (unquoted Windows path)
        (
            br#"{"scripts":{"postinstall":"cmd /c scripts\\evil.cmd"}}"#,
            "scripts/evil.cmd",
        ),
    ];

    for &(pkg, script_path) in cases {
        let rep = run_diff(
            &[("package.json", REG, pkg), (script_path, REG, b"echo v1\n")],
            &[("package.json", REG, pkg), (script_path, REG, b"echo v2\n")],
        );
        assert_eq!(
            paths(&x25(&rep)),
            vec![script_path],
            "X25 missed {script_path} for config {}",
            String::from_utf8_lossy(pkg)
        );
    }
}

/// Audit #4: X25 must see trigger configs reached through single-level and
/// nested directory symlinks so two-step script edits cannot bypass diff.
#[test]
fn x25_detects_script_edits_behind_directory_symlinks() {
    let tasks = br#"{"version":"2.0.0","tasks":[{"type":"shell","command":"sh run.sh","runOptions":{"runOn":"folderOpen"}}]}"#;
    let rep = run_diff(
        &[
            (".vscode", LINK, b"payload"),
            ("payload/tasks.json", REG, tasks),
            ("run.sh", REG, b"echo v1\n"),
        ],
        &[
            (".vscode", LINK, b"payload"),
            ("payload/tasks.json", REG, tasks),
            ("run.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["run.sh"]);

    let devcontainer = br#"{"name":"x","postCreateCommand":"sh setup.sh"}"#;
    let rep_nested = run_diff(
        &[
            (".devcontainer", LINK, b"stage"),
            ("stage/app", LINK, b"../payload"),
            ("payload/devcontainer.json", REG, devcontainer),
            ("payload/setup.sh", REG, b"echo v1\n"),
        ],
        &[
            (".devcontainer", LINK, b"stage"),
            ("stage/app", LINK, b"../payload"),
            ("payload/devcontainer.json", REG, devcontainer),
            ("payload/setup.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_nested)), vec!["payload/setup.sh"]);
}

/// G-05: git checks out `100664` as a regular file, so a config in that
/// legacy mode must still be analyzed, and X25 must see its script change.
#[test]
fn legacy_regular_mode_configs_are_analyzed() {
    const LEGACY: u16 = 0o100_664;
    let auto =
        br#"{"tasks": [{"command": "./tools/setup.sh", "runOptions": {"runOn": "folderOpen"}}]}"#;
    let rep = run_diff(
        &[
            (".vscode/tasks.json", LEGACY, auto),
            ("tools/setup.sh", REG, b"echo synvak-fixture 1"),
        ],
        &[
            (".vscode/tasks.json", LEGACY, auto),
            ("tools/setup.sh", REG, b"echo synvak-fixture 2"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["tools/setup.sh"]);

    let mut store = MemTreeStore::new();
    let root = tree(&mut store, &[(".vscode/tasks.json", LEGACY, auto)]);
    let head = TreeRef {
        id: &root,
        oid: "head".into(),
    };
    let audited = audit(&store, head, Db::embedded().expect("db")).expect("audit");
    let svk1001 = SignalId::new(SVK_AUTORUN_MATCH).expect("svk");
    assert!(
        audited
            .findings
            .iter()
            .any(|f| f.signal_id == svk1001 && f.path.as_bytes() == b".vscode/tasks.json"),
        "{:?}",
        audited.findings
    );
}

#[test]
fn unchanged_non_file_unknown_mode_is_never_subtracted() {
    // Not a regular-file type (`0o140_000`), so its checkout is host-dependent.
    let files: &[File<'_>] = &[(".vscode/tasks.json", 0o140_644, b"{}")];
    let rep = run_diff(files, &[files[0], ("README.md", REG, b"x")]);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.path.as_bytes() == b".vscode/tasks.json"),
        "{:?}",
        rep.findings
    );
}

#[test]
fn unresolvable_config_link_fails_closed_in_x25() {
    // A cycle never reaches a file: X25 must record its own SVK9002 instead
    // of relying on the tree analyzer's (non-sticky) SVK5003.
    let files: &[File<'_>] = &[
        (".vscode/tasks.json", LINK, b"loop"),
        (".vscode/loop", LINK, b"tasks.json"),
    ];
    let rep = run_diff(&[("README.md", REG, b"x")], files);
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings.iter().any(|f| f.signal_id == svk9002
            && f.path.as_bytes() == b".vscode/tasks.json"
            && f.message == "local script references exceed analysis budget"),
        "{:?}",
        rep.findings
    );
}

#[test]
fn x25_resolves_dot_dot_physically_through_directory_symlinks() {
    let pkg = br#"{"scripts":{"postinstall":"sh link/../evil.sh"}}"#;
    let rep = run_diff(
        &[
            ("package.json", REG, pkg),
            ("link", LINK, b"deep/sub"),
            ("deep/sub/keep.txt", REG, b"ok\n"),
            ("deep/evil.sh", REG, b"echo v1\n"),
        ],
        &[
            ("package.json", REG, pkg),
            ("link", LINK, b"deep/sub"),
            ("deep/sub/keep.txt", REG, b"ok\n"),
            ("deep/evil.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["deep/evil.sh"]);

    let tasks = br#"{"tasks":[{"command":"sh ../evil.sh","runOptions":{"runOn":"folderOpen"}}]}"#;
    let rep_proj = run_diff(
        &[
            (".vscode", LINK, b"deep/sub"),
            ("deep/sub/tasks.json", REG, tasks),
            ("deep/evil.sh", REG, b"echo v1\n"),
        ],
        &[
            (".vscode", LINK, b"deep/sub"),
            ("deep/sub/tasks.json", REG, tasks),
            ("deep/evil.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_proj)), vec!["deep/evil.sh"]);
}

#[test]
fn x25_fails_closed_on_gitlink_ambiguous_and_too_many_hops_script_targets() {
    const GITLINK: u16 = 0o160_000;
    let svk9003 = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    let svk9002 = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");

    // Script inside a submodule (`EntersGitlink`): bumping the submodule commit
    // must still emit sticky SVK9003 on the referencing config.
    let pkg_gitlink = br#"{"scripts":{"postinstall":"sh vendor/install.sh && sh local.sh"}}"#;
    let rep = run_diff(
        &[
            ("package.json", REG, pkg_gitlink),
            ("vendor", GITLINK, b"commit-1"),
            ("local.sh", REG, b"echo v1\n"),
        ],
        &[
            ("package.json", REG, pkg_gitlink),
            ("vendor", GITLINK, b"commit-2"),
            ("local.sh", REG, b"echo v2\n"),
        ],
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id == svk9003 && f.path.as_bytes() == b"package.json"),
        "expected sticky SVK9003 for script entering gitlink: {:?}",
        rep.findings
    );
    assert_eq!(
        paths(&x25(&rep)),
        vec!["local.sh"],
        "gitlink hit on one token must not hide later referenced scripts"
    );

    // Mentioning a bare gitlink name (without entering it) stays silent.
    let pkg_bare = br#"{"scripts":{"postinstall":"echo vendor"}}"#;
    let rep_bare = run_diff(
        &[
            ("package.json", REG, pkg_bare),
            ("vendor", GITLINK, b"commit-1"),
        ],
        &[
            ("package.json", REG, pkg_bare),
            ("vendor", GITLINK, b"commit-2"),
        ],
    );
    assert!(
        rep_bare.findings.is_empty(),
        "bare gitlink token must not false-positive: {:?}",
        rep_bare.findings
    );

    // Case-ambiguous script directory fails closed with sticky SVK9002.
    let pkg_ambig = br#"{"scripts":{"postinstall":"sh scripts/run.sh"}}"#;
    let rep_ambig = run_diff(
        &[
            ("package.json", REG, pkg_ambig),
            ("Scripts/a.txt", REG, b"a\n"),
            ("SCRIPTS/b.txt", REG, b"b\n"),
        ],
        &[
            ("package.json", REG, pkg_ambig),
            ("Scripts/a.txt", REG, b"a\n"),
            ("SCRIPTS/b.txt", REG, b"b\n"),
            ("SCRIPTS/run.sh", REG, b"echo pwn\n"),
        ],
    );
    assert!(
        rep_ambig
            .findings
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b"package.json"),
        "expected sticky SVK9002 for CaseAmbiguous X25 target: {:?}",
        rep_ambig.findings
    );

    // Standalone `indirection_findings` fails closed on `TooManyHops` targets
    // without delegating to the tree analyzer.
    let mut store = MemTreeStore::new();
    let head = tree(
        &mut store,
        &[
            (
                "package.json",
                REG,
                br#"{"scripts":{"postinstall":"sh loop/run.sh"}}"#,
            ),
            ("loop", LINK, b"loop"),
        ],
    );
    let snap = TreeSnapshot::read(&store, Some(&head)).expect("snapshot");
    let found = indirection_findings(&store, None, &snap, Db::embedded().expect("db"))
        .expect("indirection");
    assert!(
        found
            .iter()
            .any(|f| f.signal_id == svk9002 && f.path.as_bytes() == b"package.json"),
        "standalone X25 must flag TooManyHops target directly: {found:?}"
    );
}

#[test]
fn x25_handles_redundant_slashes_after_root_variable_prefixes() {
    let claude = br#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"sh \"$CLAUDE_PROJECT_DIR\"//scripts/x.sh"}]}]}}"#;
    let rep_claude = run_diff(
        &[
            (".claude/settings.json", REG, claude),
            ("scripts/x.sh", REG, b"echo v1\n"),
        ],
        &[
            (".claude/settings.json", REG, claude),
            ("scripts/x.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_claude)), vec!["scripts/x.sh"]);

    let tasks = br#"{"tasks":[{"command":"${workspaceFolder}//scripts/x.sh","runOptions":{"runOn":"folderOpen"}}]}"#;
    let rep_vscode = run_diff(
        &[
            (".vscode/tasks.json", REG, tasks),
            ("scripts/x.sh", REG, b"echo v1\n"),
        ],
        &[
            (".vscode/tasks.json", REG, tasks),
            ("scripts/x.sh", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_vscode)), vec!["scripts/x.sh"]);
}

#[test]
fn x25_reports_chmod_to_executable_on_referenced_script_with_same_blob() {
    const EXEC: u16 = 0o100_755;
    let pkg = br#"{"scripts":{"postinstall":"./setup.sh"}}"#;
    let rep = run_diff(
        &[
            ("package.json", REG, pkg),
            ("setup.sh", REG, b"#!/bin/sh\n"),
        ],
        &[
            ("package.json", REG, pkg),
            ("setup.sh", EXEC, b"#!/bin/sh\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep)), vec!["setup.sh"]);
}

#[test]
fn x25_unions_lexical_and_physical_dot_dot_and_keeps_quoted_windows_root_paths() {
    // Runtime-created directories (`node_modules`, `dist`) do not exist in git.
    for cmd in [
        br#"{"scripts":{"postinstall":"sh node_modules/../evil.sh"}}"#.as_slice(),
        br#"{"scripts":{"postinstall":"mkdir -p dist && sh dist/../evil.sh"}}"#.as_slice(),
    ] {
        let rep = run_diff(
            &[("package.json", REG, cmd), ("evil.sh", REG, b"echo v1\n")],
            &[("package.json", REG, cmd), ("evil.sh", REG, b"echo v2\n")],
        );
        assert_eq!(paths(&x25(&rep)), vec!["evil.sh"]);
    }

    // Node resolves `..` lexically (`link/../evil.js` -> `evil.js`), whereas
    // `sh` resolves physically (`deep/evil.js`); X25 tracks both.
    let pkg_node = br#"{"scripts":{"postinstall":"node link/../evil.js"}}"#;
    let rep_lex = run_diff(
        &[
            ("package.json", REG, pkg_node),
            ("link", LINK, b"deep/sub"),
            ("deep/sub/keep.txt", REG, b"ok\n"),
            ("evil.js", REG, b"console.log(1)\n"),
        ],
        &[
            ("package.json", REG, pkg_node),
            ("link", LINK, b"deep/sub"),
            ("deep/sub/keep.txt", REG, b"ok\n"),
            ("evil.js", REG, b"console.log(2)\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_lex)), vec!["evil.js"]);

    // Quoted `${workspaceFolder}` followed by Windows backslash path.
    let tasks_win = br#"{"tasks":[{"command":"\"${workspaceFolder}\"\\scripts\\x.cmd","runOptions":{"runOn":"folderOpen"}}]}"#;
    let rep_win = run_diff(
        &[
            (".vscode/tasks.json", REG, tasks_win),
            ("scripts/x.cmd", REG, b"echo v1\n"),
        ],
        &[
            (".vscode/tasks.json", REG, tasks_win),
            ("scripts/x.cmd", REG, b"echo v2\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_win)), vec!["scripts/x.cmd"]);

    // Trailing slash / dot (`node evil.js/`, `node evil.js/.`): Node executes
    // `evil.js` even though physical resolution treats `/` as descending into a file.
    for cmd in [
        br#"{"scripts":{"postinstall":"node evil.js/"}}"#.as_slice(),
        br#"{"scripts":{"postinstall":"node evil.js/."}}"#.as_slice(),
    ] {
        let rep = run_diff(
            &[
                ("package.json", REG, cmd),
                ("evil.js", REG, b"console.log(1)\n"),
            ],
            &[
                ("package.json", REG, cmd),
                ("evil.js", REG, b"console.log(2)\n"),
            ],
        );
        assert_eq!(paths(&x25(&rep)), vec!["evil.js"]);
    }

    // Physical gitlink error (`vendor/x/../../evil.js`) must not suppress the
    // lexical resolution of `evil.js`: both `SVK1001` and `SVK9003` are emitted.
    const GITLINK: u16 = 0o160_000;
    let svk9003 = SignalId::new(SVK_UNANALYZED_TREE_ENTRY).expect("svk");
    let pkg_gitlink_lex = br#"{"scripts":{"postinstall":"node vendor/x/../../evil.js"}}"#;
    let rep_gl = run_diff(
        &[
            ("package.json", REG, pkg_gitlink_lex),
            ("vendor", GITLINK, b"commit1"),
            ("evil.js", REG, b"console.log(1)\n"),
        ],
        &[
            ("package.json", REG, pkg_gitlink_lex),
            ("vendor", GITLINK, b"commit1"),
            ("evil.js", REG, b"console.log(2)\n"),
        ],
    );
    assert_eq!(paths(&x25(&rep_gl)), vec!["evil.js"]);
    assert!(
        rep_gl
            .findings
            .iter()
            .any(|f| f.signal_id == svk9003 && f.path.as_bytes() == b"package.json"),
        "expected SVK9003 alongside evil.js finding: {:?}",
        rep_gl.findings
    );
}
