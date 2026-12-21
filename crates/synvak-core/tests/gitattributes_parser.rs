//! Adversarial regression tests pinning Git parity for `.gitattributes` parsing.

use synvak_core::parsers::{
    AttrState, GitAttributesError, MAX_ATTRS_PER_LINE, parse_gitattributes,
};

type TestResult = Result<(), GitAttributesError>;

#[test]
fn adversarial_unset_with_equals_keeps_bare_name() -> TestResult {
    // git check-attr: `* -diff=x` => "diff: unset"
    let doc = parse_gitattributes(b"* -diff=x\n")?;
    assert_eq!(doc.rules[0].attrs[0].name, b"diff");
    assert_eq!(doc.rules[0].attrs[0].state, AttrState::Unset);
    Ok(())
}

#[test]
fn adversarial_unspecified_with_equals_keeps_bare_name() -> TestResult {
    // git check-attr: `* !diff=x` => "diff: unspecified"
    let doc = parse_gitattributes(b"* !diff=x\n")?;
    assert_eq!(doc.rules[0].attrs[0].name, b"diff");
    assert_eq!(doc.rules[0].attrs[0].state, AttrState::Unspecified);
    Ok(())
}

#[test]
fn adversarial_macro_unset_with_equals_keeps_bare_name() -> TestResult {
    // git: `[attr]m -diff=q` defines macro `m` that unsets `diff`
    let doc = parse_gitattributes(b"[attr]m -diff=q\n")?;
    assert!(doc.rules[0].is_macro);
    assert_eq!(doc.rules[0].pattern, b"m");
    assert_eq!(doc.rules[0].attrs[0].name, b"diff");
    assert_eq!(doc.rules[0].attrs[0].state, AttrState::Unset);
    Ok(())
}

#[test]
fn adversarial_quoted_attr_macro_is_a_macro() -> TestResult {
    // git: `"[attr]evil" filter=x` defines macro `evil`
    let doc = parse_gitattributes(b"\"[attr]evil\" filter=x\n* evil\n")?;
    assert!(doc.rules[0].is_macro);
    assert_eq!(doc.rules[0].pattern, b"evil");
    assert!(!doc.rules[1].is_macro);
    Ok(())
}

#[test]
fn adversarial_bad_escape_falls_back_to_literal_pattern() -> TestResult {
    // git: failed unquote => whole token, quotes included, is an unquoted pattern
    let doc = parse_gitattributes(b"\"\\q\" filter=x\n")?;
    assert_eq!(doc.rules[0].pattern, b"\"\\q\"");
    assert_eq!(doc.rules[0].attrs[0].name, b"filter");
    Ok(())
}

#[test]
fn adversarial_out_of_range_octal_falls_back_to_literal_pattern() -> TestResult {
    // git: `\400` is not a valid escape, so the token is literal
    let doc = parse_gitattributes(b"\"\\400\" filter=x\n")?;
    assert_eq!(doc.rules[0].pattern, b"\"\\400\"");
    Ok(())
}

#[test]
fn adversarial_invalid_tokens_count_against_attr_budget() {
    // Skipped invalid tokens (`-`) still consume MAX_ATTRS_PER_LINE.
    let line = format!("*{}\n", " -".repeat(MAX_ATTRS_PER_LINE + 1));
    assert_eq!(
        parse_gitattributes(line.as_bytes()),
        Err(GitAttributesError::BudgetExceeded { line: 1 })
    );
}
