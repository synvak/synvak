//! Declarative `synvak-db` matcher evaluation over parsed JSON/JSONC ASTs.

use synvak_db::schema::{Literal, Matcher};

use crate::parsers::{JsonNode, JsonValue};

/// Evaluates a declarative [`Matcher`] against a parsed JSON/JSONC root node.
///
/// Traverses `"[]"` across array elements, `"*"` across all object values, and
/// literal segment names across **all** matching keys in an object (preserving
/// duplicate keys so X22 shadowing cannot hide a trigger).
///
/// # Examples
///
/// ```
/// use synvak_core::analyzers::matcher::matches_json;
/// use synvak_core::parsers::{JsonMode, parse_json};
/// use synvak_db::schema::{Literal, Matcher};
///
/// # fn main() -> Result<(), synvak_core::parsers::JsonError> {
/// let doc = parse_json(
///     br#"{"tasks": [{"runOptions": {"runOn": "folderOpen"}}]}"#,
///     JsonMode::Jsonc,
/// )?;
/// let matcher = Matcher::KeyEquals {
///     selector: vec![
///         "tasks".into(),
///         "[]".into(),
///         "runOptions".into(),
///         "runOn".into(),
///     ],
///     values: vec![Literal::Str("folderOpen".into())],
///     ignore_ascii_case: true,
/// };
/// assert!(matches_json(&matcher, &doc.root));
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn matches_json(matcher: &Matcher, root: &JsonNode) -> bool {
    match matcher {
        Matcher::FilePresence {} => true,
        Matcher::KeyExists { selector } => {
            !selector.is_empty() && any_selected(root, selector, is_non_null_non_empty)
        }
        Matcher::KeyEquals {
            selector,
            values,
            ignore_ascii_case,
        } => {
            !selector.is_empty()
                && any_selected(root, selector, |node| {
                    matches_any_literal(node, values, *ignore_ascii_case)
                })
        }
        Matcher::KeyNameMatches { selector, names } => {
            !selector.is_empty() && any_selected(root, selector, |node| has_key_name(node, names))
        }
    }
}

fn any_selected<F>(node: &JsonNode, selector: &[String], pred: F) -> bool
where
    F: Fn(&JsonNode) -> bool + Copy,
{
    let Some((seg, rest)) = selector.split_first() else {
        return pred(node);
    };

    match (seg.as_str(), &node.value) {
        ("[]", JsonValue::Array(items)) => items.iter().any(|item| any_selected(item, rest, pred)),
        ("*", JsonValue::Object(entries)) => entries
            .iter()
            .any(|entry| any_selected(&entry.value, rest, pred)),
        (key, JsonValue::Object(entries)) => entries
            .iter()
            .filter(|entry| entry.key == key)
            .any(|entry| any_selected(&entry.value, rest, pred)),
        _ => false,
    }
}

/// Appends every string value selected by `selector` to `out`, using the same
/// traversal as [`matches_json`] (duplicate keys included, X22).
pub(crate) fn selected_strings<'a>(
    node: &'a JsonNode,
    selector: &[String],
    out: &mut Vec<&'a str>,
) {
    let Some((seg, rest)) = selector.split_first() else {
        if let JsonValue::Str(s) = &node.value {
            out.push(s);
        }
        return;
    };
    match (seg.as_str(), &node.value) {
        ("[]", JsonValue::Array(items)) => {
            for item in items {
                selected_strings(item, rest, out);
            }
        }
        ("*", JsonValue::Object(entries)) => {
            for entry in entries {
                selected_strings(&entry.value, rest, out);
            }
        }
        (key, JsonValue::Object(entries)) => {
            for entry in entries.iter().filter(|entry| entry.key == key) {
                selected_strings(&entry.value, rest, out);
            }
        }
        _ => {}
    }
}

pub(crate) fn is_non_null_non_empty(node: &JsonNode) -> bool {
    match &node.value {
        JsonValue::Null => false,
        JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::Number => true,
        JsonValue::Str(s) => !s.is_empty(),
        JsonValue::Array(items) => !items.is_empty(),
        JsonValue::Object(entries) => !entries.is_empty(),
    }
}

pub(crate) fn matches_any_literal(
    node: &JsonNode,
    values: &[Literal],
    ignore_ascii_case: bool,
) -> bool {
    values.iter().any(|lit| match (lit, &node.value) {
        (Literal::Bool(a), JsonValue::Bool(b)) => a == b,
        (Literal::Int(a), JsonValue::Int(b)) => a == b,
        (Literal::Str(a), JsonValue::Str(b)) => {
            if ignore_ascii_case {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        }
        _ => false,
    })
}

pub(crate) fn has_key_name(node: &JsonNode, names: &[String]) -> bool {
    match &node.value {
        JsonValue::Object(entries) => entries
            .iter()
            .any(|entry| names.iter().any(|name| name == &entry.key)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use synvak_db::schema::{Literal, Matcher};

    use super::{matches_json, selected_strings};
    use crate::parsers::{JsonMode, JsonNode, parse_json};

    fn parse(src: &[u8]) -> JsonNode {
        parse_json(src, JsonMode::Jsonc).expect("valid jsonc").root
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn file_presence_always_matches() {
        let root = parse(b"{}");
        assert!(matches_json(&Matcher::FilePresence {}, &root));
    }

    #[test]
    fn key_exists_rejects_null_and_empty_values() {
        let root = parse(
            br#"{
            "n": null,
            "empty_s": "",
            "empty_a": [],
            "empty_o": {},
            "ok_b": false,
            "ok_i": 0,
            "ok_s": "x",
            "ok_a": [1],
            "ok_o": {"k": 1}
        }"#,
        );

        for absent in ["missing", "n", "empty_s", "empty_a", "empty_o"] {
            let m = Matcher::KeyExists {
                selector: s(&[absent]),
            };
            assert!(!matches_json(&m, &root), "{absent}");
        }

        for present in ["ok_b", "ok_i", "ok_s", "ok_a", "ok_o"] {
            let m = Matcher::KeyExists {
                selector: s(&[present]),
            };
            assert!(matches_json(&m, &root), "{present}");
        }
    }

    #[test]
    fn key_equals_handles_arrays_wildcards_and_literals() {
        let root = parse(
            br#"{
            "tasks": [
                {"runOptions": {"runOn": "manual"}},
                {"runOptions": {"runOn": "folderOpen"}}
            ],
            "flags": {"a": true, "b": 42}
        }"#,
        );

        let task_match = Matcher::KeyEquals {
            selector: s(&["tasks", "[]", "runOptions", "runOn"]),
            values: vec![Literal::Str("folderOpen".into())],
            ignore_ascii_case: false,
        };
        assert!(matches_json(&task_match, &root));

        let bool_match = Matcher::KeyEquals {
            selector: s(&["flags", "*"]),
            values: vec![Literal::Bool(true)],
            ignore_ascii_case: false,
        };
        assert!(matches_json(&bool_match, &root));

        let int_match = Matcher::KeyEquals {
            selector: s(&["flags", "b"]),
            values: vec![Literal::Int(42)],
            ignore_ascii_case: false,
        };
        assert!(matches_json(&int_match, &root));

        let miss = Matcher::KeyEquals {
            selector: s(&["flags", "b"]),
            values: vec![Literal::Int(99)],
            ignore_ascii_case: false,
        };
        assert!(!matches_json(&miss, &root));

        let mixed = parse(br#"{"runOn": "FolderOpen"}"#);
        let exact = Matcher::KeyEquals {
            selector: s(&["runOn"]),
            values: vec![Literal::Str("folderOpen".into())],
            ignore_ascii_case: false,
        };
        let folded = Matcher::KeyEquals {
            selector: s(&["runOn"]),
            values: vec![Literal::Str("folderOpen".into())],
            ignore_ascii_case: true,
        };
        assert!(!matches_json(&exact, &mixed));
        assert!(matches_json(&folded, &mixed));
    }

    #[test]
    fn key_name_matches_checks_object_keys() {
        let root = parse(br#"{"scripts": {"build": "tsc", "postinstall": "echo hi"}}"#);
        let m = Matcher::KeyNameMatches {
            selector: s(&["scripts"]),
            names: s(&["preinstall", "postinstall"]),
        };
        assert!(matches_json(&m, &root));

        let miss = Matcher::KeyNameMatches {
            selector: s(&["scripts"]),
            names: s(&["preinstall"]),
        };
        assert!(!matches_json(&miss, &root));
    }

    #[test]
    fn duplicate_keys_are_all_inspected_for_x22() {
        let root = parse(
            br#"{
            "scripts": {"build": "tsc"},
            "scripts": {"postinstall": "echo x22"}
        }"#,
        );
        let m = Matcher::KeyNameMatches {
            selector: s(&["scripts"]),
            names: s(&["postinstall"]),
        };
        assert!(matches_json(&m, &root));

        let shadowed = parse(br#"{"runOn": "folderOpen", "runOn": "manual"}"#);
        let eq = Matcher::KeyEquals {
            selector: s(&["runOn"]),
            values: vec![Literal::Str("folderOpen".into())],
            ignore_ascii_case: false,
        };
        assert!(matches_json(&eq, &shadowed));
    }

    #[test]
    fn empty_selector_never_matches_key_matchers() {
        let root = parse(br#"{"a": 1}"#);
        assert!(!matches_json(
            &Matcher::KeyExists { selector: vec![] },
            &root
        ));
    }

    #[test]
    fn selected_strings_collects_strings_across_arrays_and_duplicates() {
        let root = parse(
            br#"{
            "tasks": [{"args": ["a.sh", 1, "b.sh"]}, {"args": "c.sh"}],
            "tasks": [{"args": ["d.sh"]}]
        }"#,
        );
        let mut out = Vec::new();
        selected_strings(&root, &s(&["tasks", "[]", "args", "[]"]), &mut out);
        assert_eq!(out, vec!["a.sh", "b.sh", "d.sh"]);
    }
}
