use std::fs;
use std::path::PathBuf;

use synvak_core::EngineError;

use super::find_root;
use crate::run::Failure;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "synvak-cli-repository-test-{}-{name}",
            std::process::id()
        ));
        if dir.exists() {
            fs::remove_dir_all(&dir).expect("clean temp dir");
        }
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn find_root_walks_to_canonical_worktree_and_rejects_plain_dir() {
    let temp = TempDir::new("root");
    let root = temp.0.join("repo");
    let subdir = root.join("nested").join("deeper");
    fs::create_dir_all(&subdir).expect("nested dirs");
    fs::create_dir_all(root.join(".git")).expect("git dir");

    assert_eq!(
        find_root(&subdir).expect("worktree root"),
        fs::canonicalize(&root).expect("canonical root")
    );

    let plain = temp.0.join("plain");
    fs::create_dir_all(&plain).expect("plain dir");
    assert_eq!(find_root(&plain), Err(Failure::NotAGitRepository));
    assert_eq!(
        find_root(&temp.0.join("missing")),
        Err(Failure::Engine(EngineError::IoFailure))
    );
}
