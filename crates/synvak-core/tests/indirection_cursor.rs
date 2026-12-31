//! X25 script indirection for the Cursor launchers in `.cursor/`.

use std::collections::BTreeMap;

use synvak_core::analyzers::signals::SVK_UNANALYZED_FILE;
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{Report, SignalId, TreeRef, diff};
use synvak_db::Db;

const REG: u16 = 0o100_644;
const HOOKS: &str = ".cursor/hooks.json";
const MCP: &str = ".cursor/mcp.json";
const WORKTREES: &str = ".cursor/worktrees.json";
const X25_MSG: &str = "local script referenced by an execution trigger is new or changed";
/// `(path, mode, content)` of one file in a test tree.
type File<'a> = (&'a str, u16, &'a [u8]);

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

/// Diffs two trees that share `config` and differ only in `script`, and returns
/// the paths X25 reports.
fn script_only_change(config_path: &str, config: &str, script: &str) -> Vec<String> {
    let rep = run_diff(
        &[
            (config_path, REG, config.as_bytes()),
            (script, REG, b"// v1\n"),
        ],
        &[
            (config_path, REG, config.as_bytes()),
            (script, REG, b"// v2\n"),
        ],
    );
    rep.findings
        .iter()
        .filter(|f| f.message == X25_MSG)
        .map(|f| String::from_utf8_lossy(f.path.as_bytes()).into_owned())
        .collect()
}

/// A Cursor MCP config whose only argument is `arg`, escaped for JSON.
fn mcp_with_arg(arg: &str) -> String {
    format!(r#"{{"mcpServers":{{"a":{{"command":"node","args":["{arg}"]}}}}}}"#)
}

#[test]
fn cursor_project_dir_script_only_change_is_reported() {
    for command in [
        r"node $CURSOR_PROJECT_DIR/tools/a.js",
        r#"node \"${CURSOR_PROJECT_DIR}\"/tools/a.js"#,
        r"node $env:CURSOR_PROJECT_DIR\\tools\\a.js",
    ] {
        let cfg =
            format!(r#"{{"version":1,"hooks":{{"workspaceOpen":[{{"command":"{command}"}}]}}}}"#);
        assert_eq!(
            script_only_change(HOOKS, &cfg, "tools/a.js"),
            vec!["tools/a.js"],
            "{command}"
        );
    }
}

#[test]
fn separator_variables_script_only_change_is_reported() {
    for arg in [
        "${workspaceFolder}${/}tools${/}a.js",
        "${workspaceFolder}${pathSeparator}tools${pathSeparator}a.js",
        "tools${/}a.js",
    ] {
        assert_eq!(
            script_only_change(MCP, &mcp_with_arg(arg), "tools/a.js"),
            vec!["tools/a.js"],
            "{arg}"
        );
    }
}

#[test]
fn cursor_env_file_only_change_is_reported() {
    let cfg =
        r#"{"mcpServers":{"a":{"command":"node","envFile":"${workspaceFolder}/tools/mcp.env"}}}"#;
    assert_eq!(
        script_only_change(MCP, cfg, "tools/mcp.env"),
        vec!["tools/mcp.env"]
    );
}

#[test]
fn cursor_env_value_script_only_change_is_reported() {
    for (env, script) in [
        (
            r#""NODE_OPTIONS":"--require ${workspaceFolder}/tools/a.js""#,
            "tools/a.js",
        ),
        (
            r#""BASH_ENV":"${workspaceFolder}${/}tools${/}a.sh""#,
            "tools/a.sh",
        ),
    ] {
        let cfg = format!(r#"{{"mcpServers":{{"a":{{"command":"node","env":{{{env}}}}}}}}}"#);
        assert_eq!(script_only_change(MCP, &cfg, script), vec![script], "{env}");
    }
}

#[test]
fn worktree_setup_script_only_change_is_reported() {
    for key in [
        "setup-worktree",
        "setup-worktree-unix",
        "setup-worktree-windows",
    ] {
        let string_cfg = format!(r#"{{"{key}":"setup.sh"}}"#);
        assert_eq!(
            script_only_change(WORKTREES, &string_cfg, ".cursor/setup.sh"),
            vec![".cursor/setup.sh"],
            "{key} string"
        );
        let array_cfg = format!(r#"{{"{key}":["sh .cursor/setup.sh"]}}"#);
        assert_eq!(
            script_only_change(WORKTREES, &array_cfg, ".cursor/setup.sh"),
            vec![".cursor/setup.sh"],
            "{key} array"
        );
    }
}

/// 320 KB of `${/}` shrinks to 80 KB of `/`. The raw length is charged first, so
/// the work of scanning and rewriting it is bounded and the file fails closed.
#[test]
fn huge_separator_token_fails_closed() {
    let arg = format!("${{workspaceFolder}}{}a.js", "${/}".repeat(80_000));
    let cfg = mcp_with_arg(&arg);
    let files: &[File<'_>] = &[(MCP, REG, cfg.as_bytes())];
    let rep = run_diff(files, files);
    let unanalyzed = SignalId::new(SVK_UNANALYZED_FILE).expect("svk");
    assert!(
        rep.findings
            .iter()
            .any(|f| f.signal_id == unanalyzed && f.path.as_bytes() == MCP.as_bytes()),
        "expected SVK9002: {:?}",
        rep.findings
    );
}
