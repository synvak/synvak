#![forbid(unsafe_code)]

//! Integration and adversarial regression tests for `BaseConfig::load_from_base_tree`
//! and `SVK9004` policy tamper detection.

use synvak_core::analyzers::signals::SVK_CONFIG_TAMPER;
use synvak_core::analyzers::snapshot::TreeSnapshot;
use synvak_core::config::{MAX_CONFIG_FILE_BYTES, config_tamper_findings};
use synvak_core::explain::{Explained, explain};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{BaseConfig, ConfigError, ConfigSource, Db, EngineError, Severity};

fn regular(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o100_644,
        id,
    }
}

fn executable(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o100_755,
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

fn gitlink(name: &[u8], id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode: 0o160_000,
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

#[test]
fn load_from_base_tree_absent_returns_default() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"hello\n".to_vec());
    let tree = store.add_tree(vec![regular(b"README.md", blob)]);
    let snap = TreeSnapshot::read(&store, Some(&tree)).expect("snapshot");

    let cfg = BaseConfig::load_from_base_tree(&store, &snap).expect("default config");
    assert_eq!(cfg.source(), ConfigSource::Default);
    assert_eq!(cfg.fail_on(), None);
    assert!(cfg.ignores().is_empty());
}

#[test]
fn load_from_base_tree_valid_file_sets_base_source() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let tree = store.add_tree(vec![regular(b"synvak.toml", blob)]);
    let snap = TreeSnapshot::read(&store, Some(&tree)).expect("snapshot");

    let cfg = BaseConfig::load_from_base_tree(&store, &snap).expect("base config");
    assert_eq!(cfg.source(), ConfigSource::Base);
    assert_eq!(cfg.fail_on(), Some(Severity::High));
}

#[test]
fn load_from_base_tree_rejects_case_variants_and_collisions() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"fail_on = \"high\"\n".to_vec());

    let upper = store.add_tree(vec![regular(b"SYNVAK.TOML", blob)]);
    let snap = TreeSnapshot::read(&store, Some(&upper)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::CaseCollision))
    );

    let both = store.add_tree(vec![
        regular(b"synvak.toml", blob),
        regular(b"SYNVAK.TOML", blob),
    ]);
    let snap = TreeSnapshot::read(&store, Some(&both)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::CaseCollision))
    );
}

#[test]
fn load_from_base_tree_rejects_symlink_gitlink_and_directory() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let target = store.add_blob(b"other.toml".to_vec());

    let sym_tree = store.add_tree(vec![symlink(b"synvak.toml", target)]);
    let snap = TreeSnapshot::read(&store, Some(&sym_tree)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::NotRegularFile))
    );

    let gitlink_tree = store.add_tree(vec![gitlink(b"synvak.toml", blob)]);
    let snap = TreeSnapshot::read(&store, Some(&gitlink_tree)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::NotRegularFile))
    );

    let sub = store.add_tree(vec![regular(b"a", blob), regular(b"b", blob)]);
    let dir_tree = store.add_tree(vec![dir(b"synvak.toml", sub)]);
    let snap = TreeSnapshot::read(&store, Some(&dir_tree)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::NotRegularFile))
    );
}

#[test]
fn load_from_base_tree_rejects_oversized_and_skipped_entries() {
    let mut store = MemTreeStore::new();
    let big = store.add_blob(vec![
        b' ';
        usize::try_from(MAX_CONFIG_FILE_BYTES + 1)
            .expect("usize")
    ]);
    let big_tree = store.add_tree(vec![regular(b"synvak.toml", big)]);
    let snap = TreeSnapshot::read(&store, Some(&big_tree)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::TooLarge))
    );

    // A nested `.git` under `synvak.toml/` is skipped during the walk.
    let inner = store.add_blob(b"x".to_vec());
    let git_dir = store.add_tree(vec![regular(b"HEAD", inner)]);
    let cfg_dir = store.add_tree(vec![dir(b".git", git_dir)]);
    let skipped_tree = store.add_tree(vec![dir(b"synvak.toml", cfg_dir)]);
    let snap = TreeSnapshot::read(&store, Some(&skipped_tree)).expect("snapshot");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap),
        Err(EngineError::InvalidConfig(ConfigError::UnreadableEntry))
    );
}

#[test]
fn tamper_check_empty_or_none_base_preserves_audit_unification_law() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let empty = store.add_tree(vec![]);
    let head = store.add_tree(vec![regular(b"synvak.toml", blob)]);

    let empty_snap = TreeSnapshot::read(&store, Some(&empty)).expect("empty");
    let head_snap = TreeSnapshot::read(&store, Some(&head)).expect("head");

    assert!(config_tamper_findings(None, &head_snap).is_empty());
    assert!(config_tamper_findings(Some(&empty_snap), &head_snap).is_empty());
}

#[test]
fn tamper_check_unchanged_canonical_file_emits_nothing() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let readme = store.add_blob(b"hi\n".to_vec());
    let base = store.add_tree(vec![regular(b"synvak.toml", blob)]);
    let head = store.add_tree(vec![
        regular(b"synvak.toml", blob),
        regular(b"README.md", readme),
    ]);

    let base_snap = TreeSnapshot::read(&store, Some(&base)).expect("base");
    let head_snap = TreeSnapshot::read(&store, Some(&head)).expect("head");

    assert!(config_tamper_findings(Some(&base_snap), &head_snap).is_empty());
}

#[test]
fn tamper_check_detects_add_modify_remove_mode_change_and_case_variant() {
    let mut store = MemTreeStore::new();
    let readme = store.add_blob(b"hi\n".to_vec());
    let v1 = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let v2 = store.add_blob(b"fail_on = \"none\"\n".to_vec());

    let base_no_cfg = store.add_tree(vec![regular(b"README.md", readme)]);
    let base_v1 = store.add_tree(vec![regular(b"synvak.toml", v1)]);
    let head_v2 = store.add_tree(vec![regular(b"synvak.toml", v2)]);
    let head_exec = store.add_tree(vec![executable(b"synvak.toml", v1)]);
    let head_sym = store.add_tree(vec![symlink(b"synvak.toml", v1)]);
    let head_upper = store.add_tree(vec![regular(b"SYNVAK.TOML", v1)]);

    let s_no_cfg = TreeSnapshot::read(&store, Some(&base_no_cfg)).expect("snap");
    let s_v1 = TreeSnapshot::read(&store, Some(&base_v1)).expect("snap");
    let s_v2 = TreeSnapshot::read(&store, Some(&head_v2)).expect("snap");
    let s_exec = TreeSnapshot::read(&store, Some(&head_exec)).expect("snap");
    let s_sym = TreeSnapshot::read(&store, Some(&head_sym)).expect("snap");
    let s_upper = TreeSnapshot::read(&store, Some(&head_upper)).expect("snap");

    for (label, findings) in [
        ("added", config_tamper_findings(Some(&s_no_cfg), &s_v1)),
        ("modified", config_tamper_findings(Some(&s_v1), &s_v2)),
        ("removed", config_tamper_findings(Some(&s_v1), &s_no_cfg)),
        ("mode-exec", config_tamper_findings(Some(&s_v1), &s_exec)),
        ("symlink", config_tamper_findings(Some(&s_v1), &s_sym)),
        (
            "case-variant",
            config_tamper_findings(Some(&s_upper), &s_upper),
        ),
    ] {
        assert_eq!(findings.len(), 1, "{label}: {findings:?}");
        let f = findings.iter().next().expect("one finding");
        assert_eq!(f.signal_id.as_str(), SVK_CONFIG_TAMPER, "{label}");
        assert_eq!(f.severity, Severity::High, "{label}");
    }
}

#[test]
fn tamper_check_directory_flood_is_bounded_to_one_finding() {
    let mut store = MemTreeStore::new();
    let blob = store.add_blob(b"x".to_vec());
    let base = store.add_tree(vec![regular(b"README.md", blob)]);

    let mut children = Vec::new();
    for i in 0..500u32 {
        children.push(regular(format!("f{i:04}").as_bytes(), blob));
    }
    let sub = store.add_tree(children);
    let head = store.add_tree(vec![dir(b"synvak.toml", sub)]);

    let base_snap = TreeSnapshot::read(&store, Some(&base)).expect("base");
    let head_snap = TreeSnapshot::read(&store, Some(&head)).expect("head");

    let findings = config_tamper_findings(Some(&base_snap), &head_snap);
    assert_eq!(findings.len(), 1);
    let f = findings.iter().next().expect("one finding");
    assert_eq!(f.signal_id.as_str(), SVK_CONFIG_TAMPER);
    assert_eq!(f.path.as_bytes(), b"synvak.toml");
}

#[test]
fn explain_knows_svk9004() {
    let db = Db::embedded().expect("db");
    let Some(Explained::Signal(info)) = explain(db, SVK_CONFIG_TAMPER) else {
        panic!("SVK9004 must be in explain::SIGNALS");
    };
    assert_eq!(info.id, "SVK9004");
}
