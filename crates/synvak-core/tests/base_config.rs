//! Adversarial tests for `BaseConfig` parsing, validation, tree loading, and `SVK9004` tamper checks.

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_CONFIG_TAMPER, SVK_SENSITIVE_FILENAME, SVK_UNANALYZED_FILE,
    simple_finding,
};
use synvak_core::analyzers::snapshot::TreeSnapshot;
use synvak_core::config::tamper::config_tamper_findings;
use synvak_core::config::{
    MAX_CONFIG_FILE_BYTES, MAX_GLOB_LEN, MAX_IGNORE_RULES, MAX_PATHS_PER_RULE, MAX_REASON_CHARS,
};
use synvak_core::git::{MemId, MemTreeStore, RawEntry};
use synvak_core::{
    BaseConfig, ConfigError, ConfigSource, EngineError, Finding, RepoPath, Severity, SignalId,
};

const REG: u16 = 0o100_644;
const EXEC: u16 = 0o100_755;
const DIR: u16 = 0o040_000;
const LINK: u16 = 0o120_000;
const GITLINK: u16 = 0o160_000;

fn raw(name: &[u8], mode: u16, id: MemId) -> RawEntry<MemId> {
    RawEntry {
        name: name.to_vec(),
        mode,
        id,
    }
}

fn finding(sev: Severity, svk: &'static str, path: &[u8], db_entry_id: Option<&str>) -> Finding {
    Finding {
        severity: sev,
        signal_id: SignalId::new(svk).expect("svk"),
        path: RepoPath::new(path.to_vec()).expect("path"),
        line: None,
        column: None,
        db_entry_id: db_entry_id.map(str::to_owned),
        message: "test finding",
        snippet: None,
    }
}

#[test]
fn parses_valid_config_including_crlf_and_distinguishes_source() {
    let toml = concat!(
        "fail_on = \"high\"\r\n",
        "\r\n",
        "[[ignore]]\r\n",
        "signal_id = \"SVK1001\"\r\n",
        "db_entry_id = \"pkg.cargo.build-script\"\r\n",
        "paths = [\"crates/synvak-db/build.rs\"]\r\n",
        "reason = \"embedded database codegen reviewed by maintainers\"\r\n",
    );
    let base_cfg = BaseConfig::parse_from_base(toml.as_bytes()).expect("valid base config");
    assert_eq!(base_cfg.source(), ConfigSource::Base);
    assert_eq!(base_cfg.source().as_str(), "base");
    assert_eq!(base_cfg.fail_on(), Some(Severity::High));
    assert_eq!(base_cfg.ignores().len(), 1);
    assert_eq!(
        base_cfg.ignores()[0].reason(),
        "embedded database codegen reviewed by maintainers"
    );

    let cli_cfg = BaseConfig::parse_from_cli(b"fail_on = \"none\"\n").expect("valid cli config");
    assert_eq!(cli_cfg.source(), ConfigSource::Cli);
    assert_eq!(cli_cfg.source().as_str(), "cli");
    assert_eq!(cli_cfg.fail_on(), None);
    assert_eq!(BaseConfig::default().source(), ConfigSource::Default);
}

#[test]
fn rejects_schema_typos_hidden_chars_wildcards_and_protected_signals() {
    assert_eq!(
        BaseConfig::parse_from_base(b"unknown_key = true\n"),
        Err(ConfigError::Syntax)
    );
    assert_eq!(
        BaseConfig::parse_from_base(
            b"[[ignore]]\nsignal_id = \"SVK1001\"\nreason = \"ok\"\nextra = 1\n"
        ),
        Err(ConfigError::Syntax)
    );
    assert_eq!(
        BaseConfig::parse_from_base(b"fail_on = \"severe\"\n"),
        Err(ConfigError::InvalidFailOn)
    );
    assert_eq!(
        BaseConfig::parse_from_base(&[0xff, 0xfe]),
        Err(ConfigError::InvalidUtf8)
    );
    assert_eq!(
        BaseConfig::parse_from_base("fail_on = \"high\" # \u{202e}hidden\n".as_bytes()),
        Err(ConfigError::HiddenChars)
    );
    assert_eq!(
        BaseConfig::parse_from_base(
            b"[[ignore]]\nsignal_id = \"SVK1001\"\nreason = \"ok\\u202E\"\n"
        ),
        Err(ConfigError::HiddenChars)
    );
    assert_eq!(
        BaseConfig::parse_from_base(b"fail_on = \"high\"\r"),
        Err(ConfigError::HiddenChars)
    );
    assert_eq!(
        BaseConfig::parse_from_base(b"[[ignore]]\nsignal_id = \"*\"\nreason = \"all\"\n"),
        Err(ConfigError::InvalidSignalId)
    );
    for protected in ["SVK9001", "SVK9002", "SVK9003", "SVK9004", "SVK9999"] {
        let doc = format!("[[ignore]]\nsignal_id = \"{protected}\"\nreason = \"bypass\"\n");
        assert_eq!(
            BaseConfig::parse_from_base(doc.as_bytes()),
            Err(ConfigError::ProtectedSignal),
            "{protected}"
        );
    }
    assert_eq!(
        BaseConfig::parse_from_base(
            b"[[ignore]]\npaths = [\"tests/**/*\"]\nreason = \"blanket\"\n"
        ),
        Err(ConfigError::EmptyRule)
    );
    assert_eq!(
        BaseConfig::parse_from_base(b"[[ignore]]\nsignal_id = \"SVK5005\"\nreason = \"   \"\n"),
        Err(ConfigError::EmptyReason)
    );
    assert_eq!(
        BaseConfig::parse_from_base(
            b"[[ignore]]\ndb_entry_id = \"*\"\nreason = \"wildcard entry\"\n"
        ),
        Err(ConfigError::InvalidDbEntryId)
    );
    for bad_glob in ["", "/abs", "a/**", "**", "../x", "{a,b}", r"a\b"] {
        let doc = format!(
            "[[ignore]]\nsignal_id = \"SVK5005\"\npaths = ['{bad_glob}']\nreason = \"ok\"\n"
        );
        assert_eq!(
            BaseConfig::parse_from_base(doc.as_bytes()),
            Err(ConfigError::InvalidPathGlob),
            "{bad_glob}"
        );
    }
}

#[test]
fn enforces_dos_budgets_and_deep_nesting_without_stack_overflow() {
    let huge = vec![b' '; usize::try_from(MAX_CONFIG_FILE_BYTES).expect("u") + 1];
    assert_eq!(
        BaseConfig::parse_from_base(&huge),
        Err(ConfigError::TooLarge)
    );

    let many_rules = (0..=MAX_IGNORE_RULES)
        .map(|i| format!("[[ignore]]\nsignal_id = \"SVK5005\"\nreason = \"r{i}\"\n"))
        .collect::<String>();
    assert_eq!(
        BaseConfig::parse_from_base(many_rules.as_bytes()),
        Err(ConfigError::TooManyRules)
    );

    let many_paths = (0..=MAX_PATHS_PER_RULE)
        .map(|i| format!("\"p{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    let doc =
        format!("[[ignore]]\nsignal_id = \"SVK5005\"\npaths = [{many_paths}]\nreason = \"ok\"\n");
    assert_eq!(
        BaseConfig::parse_from_base(doc.as_bytes()),
        Err(ConfigError::TooManyPaths)
    );

    let long_glob = "a".repeat(MAX_GLOB_LEN + 1);
    let doc_glob = format!(
        "[[ignore]]\nsignal_id = \"SVK5005\"\npaths = [\"{long_glob}\"]\nreason = \"ok\"\n"
    );
    assert_eq!(
        BaseConfig::parse_from_base(doc_glob.as_bytes()),
        Err(ConfigError::InvalidPathGlob)
    );

    let long_reason = "x".repeat(MAX_REASON_CHARS + 1);
    let doc_reason = format!("[[ignore]]\nsignal_id = \"SVK5005\"\nreason = \"{long_reason}\"\n");
    assert_eq!(
        BaseConfig::parse_from_base(doc_reason.as_bytes()),
        Err(ConfigError::ReasonTooLong)
    );

    let nested = format!("a = {}{}", "[".repeat(400), "]".repeat(400));
    assert_eq!(
        BaseConfig::parse_from_base(nested.as_bytes()),
        Err(ConfigError::Syntax)
    );
}

#[test]
fn suppression_is_case_sensitive_on_paths_and_never_suppresses_svk9xxx() {
    let toml = concat!(
        "[[ignore]]\n",
        "db_entry_id = \"pkg.cargo.build-script\"\n",
        "paths = [\"crates/synvak-db/build.rs\"]\n",
        "reason = \"reviewed build script\"\n",
        "[[ignore]]\n",
        "signal_id = \"SVK5005\"\n",
        "paths = [\"fixtures/**/*\"]\n",
        "reason = \"inert fixture env files\"\n",
    );
    let cfg = BaseConfig::parse_from_base(toml.as_bytes()).expect("valid");

    assert!(cfg.is_suppressed(&finding(
        Severity::Medium,
        SVK_AUTORUN_MATCH,
        b"crates/synvak-db/build.rs",
        Some("pkg.cargo.build-script"),
    )));
    // Suppressions match paths case-sensitively so ASCII case variants cannot piggyback.
    assert!(!cfg.is_suppressed(&finding(
        Severity::Medium,
        SVK_AUTORUN_MATCH,
        b"crates/synvak-db/BUILD.RS",
        Some("pkg.cargo.build-script"),
    )));
    assert!(!cfg.is_suppressed(&finding(
        Severity::High,
        SVK_AUTORUN_MATCH,
        b"crates/synvak-db/build.rs",
        Some("ide.vscode.tasks-folder-open"),
    )));
    assert!(cfg.is_suppressed(&finding(
        Severity::Low,
        SVK_SENSITIVE_FILENAME,
        b"fixtures/a/.env",
        None,
    )));
    assert!(!cfg.is_suppressed(&simple_finding(
        Severity::High,
        SVK_UNANALYZED_FILE,
        RepoPath::new(b"crates/synvak-db/build.rs".to_vec()).expect("p"),
        "unanalyzed",
    )));
}

#[test]
fn load_from_base_tree_rejects_oversized_symlinks_gitlinks_and_case_variants() {
    let mut store = MemTreeStore::new();
    let readme = store.add_blob(b"hi\n".to_vec());
    let empty_cfg = store.add_tree(vec![raw(b"README.md", REG, readme)]);
    let snap_empty = TreeSnapshot::read(&store, Some(&empty_cfg)).expect("snap");
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap_empty)
            .expect("default")
            .source(),
        ConfigSource::Default
    );

    // Oversized synvak.toml must fail BEFORE inflating the blob.
    let huge = store.add_blob(vec![
        b'#';
        usize::try_from(MAX_CONFIG_FILE_BYTES).expect("u") + 1
    ]);
    let t_huge = store.add_tree(vec![raw(b"synvak.toml", REG, huge)]);
    let snap_huge = TreeSnapshot::read(&store, Some(&t_huge)).expect("snap");
    store.reset_stats();
    assert_eq!(
        BaseConfig::load_from_base_tree(&store, &snap_huge),
        Err(EngineError::InvalidConfig)
    );
    assert_eq!(
        store.blob_reads(),
        0,
        "oversized config must not be inflated"
    );

    // Symlink, gitlink, directory, and uppercase case variant all fail closed.
    let target = store.add_blob(b"other.toml".to_vec());
    let valid_blob = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let sub_dir = store.add_tree(vec![raw(b"a", REG, valid_blob)]);
    for bad_tree in [
        store.add_tree(vec![raw(b"synvak.toml", LINK, target)]),
        store.add_tree(vec![raw(b"synvak.toml", GITLINK, target)]),
        store.add_tree(vec![raw(b"synvak.toml", DIR, sub_dir)]),
        store.add_tree(vec![raw(b"SYNVAK.TOML", REG, valid_blob)]),
        store.add_tree(vec![
            raw(b"synvak.toml", REG, valid_blob),
            raw(b"SYNVAK.TOML", REG, valid_blob),
        ]),
    ] {
        let snap = TreeSnapshot::read(&store, Some(&bad_tree)).expect("snap");
        assert_eq!(
            BaseConfig::load_from_base_tree(&store, &snap),
            Err(EngineError::InvalidConfig)
        );
    }
}

#[test]
fn config_tamper_detects_all_mutations_and_bounds_directory_floods() {
    let mut store = MemTreeStore::new();
    let readme = store.add_blob(b"hi\n".to_vec());
    let cfg_v1 = store.add_blob(b"fail_on = \"high\"\n".to_vec());
    let cfg_v2 = store.add_blob(b"fail_on = \"critical\"\n".to_vec());
    let link_tgt = store.add_blob(b"other.toml".to_vec());
    let svk9004 = SignalId::new(SVK_CONFIG_TAMPER).expect("svk");

    let snap = |store: &mut MemTreeStore, entries: Vec<RawEntry<MemId>>| {
        let tree = store.add_tree(entries);
        TreeSnapshot::read(store, Some(&tree)).expect("snap")
    };

    let empty = TreeSnapshot::read(&store, None).expect("empty");
    let base_no_cfg = snap(&mut store, vec![raw(b"README.md", REG, readme)]);
    let with_cfg_v1 = snap(
        &mut store,
        vec![
            raw(b"README.md", REG, readme),
            raw(b"synvak.toml", REG, cfg_v1),
        ],
    );
    let with_cfg_v2 = snap(
        &mut store,
        vec![
            raw(b"README.md", REG, readme),
            raw(b"synvak.toml", REG, cfg_v2),
        ],
    );
    let with_exec = snap(
        &mut store,
        vec![
            raw(b"README.md", REG, readme),
            raw(b"synvak.toml", EXEC, cfg_v1),
        ],
    );
    let with_link = snap(
        &mut store,
        vec![
            raw(b"README.md", REG, readme),
            raw(b"synvak.toml", LINK, link_tgt),
        ],
    );
    let with_upper = snap(
        &mut store,
        vec![
            raw(b"README.md", REG, readme),
            raw(b"synvak.toml", REG, cfg_v1),
            raw(b"SYNVAK.TOML", REG, cfg_v2),
        ],
    );
    let flood_dir = store.add_tree(
        (0..500)
            .map(|i| raw(format!("f{i:04}").as_bytes(), REG, cfg_v1))
            .collect(),
    );
    let with_dir_flood = snap(
        &mut store,
        vec![
            raw(b"README.md", REG, readme),
            raw(b"synvak.toml", DIR, flood_dir),
        ],
    );

    // Audit / empty base never emits SVK9004 (preserves audit == diff(empty, T)).
    assert!(config_tamper_findings(None, &with_cfg_v1).is_empty());
    assert!(config_tamper_findings(Some(&empty), &with_cfg_v1).is_empty());
    // Unchanged canonical file stays quiet.
    assert!(config_tamper_findings(Some(&with_cfg_v1), &with_cfg_v1).is_empty());

    // Added, modified, mode-changed, deleted, symlinked (even if unchanged!), case variant.
    for (b, h, expected_path) in [
        (&base_no_cfg, &with_cfg_v1, b"synvak.toml".as_slice()),
        (&with_cfg_v1, &with_cfg_v2, b"synvak.toml"),
        (&with_cfg_v1, &with_exec, b"synvak.toml"),
        (&with_cfg_v1, &base_no_cfg, b"synvak.toml"),
        (&with_cfg_v1, &with_link, b"synvak.toml"),
        (&with_link, &with_link, b"synvak.toml"),
        (&with_cfg_v1, &with_upper, b"SYNVAK.TOML"),
    ] {
        let found = config_tamper_findings(Some(b), h);
        assert!(
            found.iter().any(|f| {
                f.signal_id == svk9004
                    && f.severity == Severity::High
                    && f.path.as_bytes() == expected_path
            }),
            "expected High SVK9004 at {:?}",
            std::str::from_utf8(expected_path)
        );
    }

    // Replacing synvak.toml with a 500-file directory emits exactly one SVK9004.
    let dir_found = config_tamper_findings(Some(&with_cfg_v1), &with_dir_flood);
    assert_eq!(dir_found.len(), 1);
    let only = dir_found.iter().next().expect("one finding");
    assert_eq!(only.signal_id, svk9004);
    assert_eq!(only.path.as_bytes(), b"synvak.toml");
}
