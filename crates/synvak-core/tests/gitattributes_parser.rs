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

fn macro_name(input: &[u8]) -> Result<Option<Vec<u8>>, GitAttributesError> {
    let doc = parse_gitattributes(input)?;
    Ok(doc
        .rules
        .iter()
        .find(|r| r.is_macro)
        .map(|r| r.pattern.clone()))
}

#[test]
fn adversarial_quoted_macro_leading_space_is_skipped() -> TestResult {
    // git: `"[attr] foo" -diff` defines macro `foo` (leading blanks skipped)
    assert_eq!(
        macro_name(b"\"[attr] foo\" -diff\n")?,
        Some(b"foo".to_vec())
    );
    Ok(())
}

#[test]
fn adversarial_quoted_macro_leading_octal_space_is_skipped() -> TestResult {
    // git: `"[attr]\040foo"` unquotes to `[attr] foo` => macro `foo`
    assert_eq!(
        macro_name(b"\"[attr]\\040foo\" -diff\n")?,
        Some(b"foo".to_vec())
    );
    Ok(())
}

#[test]
fn adversarial_quoted_macro_name_ends_at_blank() -> TestResult {
    // git: macro name is cut at the first blank => `foo`
    assert_eq!(
        macro_name(b"\"[attr]foo bar\" -diff\n")?,
        Some(b"foo".to_vec())
    );
    Ok(())
}

#[test]
fn adversarial_quoted_macro_trailing_tab_escape() -> TestResult {
    // git: `"[attr]foo\t"` => macro `foo` (tab is a blank)
    assert_eq!(
        macro_name(b"\"[attr]foo\\t\" -diff\n")?,
        Some(b"foo".to_vec())
    );
    Ok(())
}

#[test]
fn adversarial_macro_invalid_name_char_is_rejected() {
    // git: `attr_name_valid` rejects `$`, so Git drops the line; we fail closed
    assert_eq!(
        parse_gitattributes(b"[attr]a$b -diff\n"),
        Err(GitAttributesError::InvalidSyntax { line: 1 })
    );
}
