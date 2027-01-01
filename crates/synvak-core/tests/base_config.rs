//! Adversarial tests for `BaseConfig` parsing and validation.

use synvak_core::analyzers::signals::{
    SVK_AUTORUN_MATCH, SVK_SENSITIVE_FILENAME, SVK_UNANALYZED_FILE, simple_finding,
};
use synvak_core::config::{
    MAX_CONFIG_FILE_BYTES, MAX_GLOB_LEN, MAX_IGNORE_RULES, MAX_PATHS_PER_RULE, MAX_REASON_CHARS,
};
use synvak_core::{BaseConfig, ConfigError, ConfigSource, Finding, RepoPath, Severity, SignalId};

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
        command: None,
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
    for bad_glob in ["", "/abs", "a/**", "**", "../x", "[ab]", r"a\b"] {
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
        .map(|i| format!("[[ignore]]\ndb_entry_id = \"a.b.c\"\nreason = \"r{i}\"\n"))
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
fn rejects_every_hidden_char_the_report_escaper_knows() {
    for (ch, escape) in [
        ('\u{ad}', r"\u00AD"),
        ('\u{3164}', r"\u3164"),
        ('\u{fe0f}', r"\uFE0F"),
        ('\u{206a}', r"\u206A"),
        ('\u{e0041}', r"\U000E0041"),
    ] {
        for hidden in [ch.to_string(), escape.to_owned()] {
            let doc =
                format!("[[ignore]]\ndb_entry_id = \"a.b.c\"\nreason = \"reviewed{hidden}\"\n");
            assert_eq!(
                BaseConfig::parse_from_base(doc.as_bytes()),
                Err(ConfigError::HiddenChars),
                "{escape}"
            );
        }
    }
}

#[test]
fn dotted_keys_nested_in_inline_tables_fail_without_stack_overflow() {
    // `toml` caps each dotted key and the inline-table depth separately, so
    // combining both reaches far deeper than either cap alone.
    let key = ["a"; 79].join(".");
    let doc = format!(
        "{}1{}\n",
        format!("{key} = {{ ").repeat(78) + &format!("{key} = "),
        " }".repeat(78)
    );
    assert!(u64::try_from(doc.len()).expect("len") <= MAX_CONFIG_FILE_BYTES);
    // Windows gives the main thread a 1 MiB stack.
    let outcome = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || BaseConfig::parse_from_base(doc.as_bytes()))
        .expect("spawn")
        .join()
        .expect("no panic");
    assert_eq!(outcome, Err(ConfigError::InlineTable));
}

#[test]
fn deepest_document_without_inline_tables_fits_a_small_stack() {
    let key = ["a"; 79].join(".");
    let deep = format!("[{key}]\n{key} = {}{}\n", "[".repeat(79), "]".repeat(79));
    // A duplicated key makes `toml` drop the nested document itself.
    let docs = [deep.clone(), format!("{deep}{deep}")];
    let outcomes = std::thread::Builder::new()
        .stack_size(1024 * 1024)
        .spawn(move || docs.map(|d| BaseConfig::parse_from_base(d.as_bytes())))
        .expect("spawn")
        .join()
        .expect("no panic");
    assert_eq!(
        outcomes,
        [Err(ConfigError::Syntax), Err(ConfigError::Syntax)]
    );
}

#[test]
fn signal_only_rules_require_paths() {
    let rule = |fields: &str| {
        BaseConfig::parse_from_base(format!("[[ignore]]\n{fields}\nreason = \"ok\"\n").as_bytes())
    };
    for blanket in [
        "signal_id = \"SVK1001\"",
        "signal_id = \"SVK1001\"\npaths = []",
    ] {
        assert_eq!(rule(blanket), Err(ConfigError::MissingPaths), "{blanket}");
    }
    assert!(rule("signal_id = \"SVK1001\"\npaths = [\"**/*\"]").is_ok());
    assert!(rule("db_entry_id = \"pkg.cargo.build-script\"").is_ok());
}

#[test]
fn accepts_empty_and_exactly_max_size_documents() {
    assert_eq!(
        BaseConfig::parse_from_base(b"").map(|c| c.ignores().len()),
        Ok(0)
    );
    let mut full = vec![b'#'];
    full.resize(usize::try_from(MAX_CONFIG_FILE_BYTES).expect("u"), b'x');
    assert!(BaseConfig::parse_from_base(&full).is_ok());
}
