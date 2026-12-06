//! Minimal RFC 8785 (JCS) writer shared by `synvak-db.json` (ADR-0005) and the
//! `json` report renderer (ADR-0009).
//!
//! Only integer, string, boolean, array, and object values exist here: no
//! floats, so the ECMAScript number formatting part of JCS reduces to integer
//! printing, and absent optional fields are omitted instead of written as `null`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Largest integer JSON consumers can represent exactly (I-JSON, RFC 7493).
pub const MAX_SAFE_INT: i64 = (1 << 53) - 1;

/// JSON value restricted to what canonical DB and report output need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    /// `true` or `false`.
    Bool(bool),
    /// Integer within `±MAX_SAFE_INT`; callers saturate or reject larger values.
    Int(i64),
    /// UTF-8 string, escaped per JCS on output.
    Str(String),
    /// Ordered array.
    Arr(Vec<Json>),
    /// Object with static ASCII keys.
    // JCS sorts keys by UTF-16 code units; `BTreeMap` sorts by UTF-8 bytes.
    // Both orders agree for ASCII, and every key is a static ASCII literal.
    Obj(BTreeMap<&'static str, Json>),
}

impl Json {
    /// Serializes as canonical compact JSON followed by a single LF.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::collections::BTreeMap;
    ///
    /// use synvak_db::canonical::Json;
    ///
    /// let mut map = BTreeMap::new();
    /// map.insert("b", Json::Int(1));
    /// map.insert("a", Json::Str("x".into()));
    /// assert_eq!(Json::Obj(map).to_canonical(), "{\"a\":\"x\",\"b\":1}\n");
    /// ```
    #[must_use]
    pub fn to_canonical(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                debug_assert!(
                    n.unsigned_abs() <= MAX_SAFE_INT.unsigned_abs(),
                    "validated before conversion"
                );
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => write_str(out, s),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Self::Obj(map) => {
                out.push('{');
                for (i, (key, value)) in map.iter().enumerate() {
                    debug_assert!(key.is_ascii(), "object keys are ASCII");
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(out, key);
                    out.push(':');
                    value.write(out);
                }
                out.push('}');
            }
        }
    }
}

/// JCS string escaping: only `"`, `\`, and C0 controls are escaped, using the
/// short forms JSON defines and lowercase `\u00xx` for the rest.
fn write_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\x0c' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::Json;

    #[test]
    fn sorts_keys_and_writes_compact_output_with_trailing_lf() {
        let mut map = BTreeMap::new();
        map.insert("b", Json::Int(-7));
        map.insert(
            "a",
            Json::Arr(vec![Json::Bool(true), Json::Str("x".into())]),
        );
        assert_eq!(
            Json::Obj(map).to_canonical(),
            "{\"a\":[true,\"x\"],\"b\":-7}\n"
        );
    }

    #[test]
    fn escapes_strings_like_rfc_8785() {
        // DEL, U+2028, and non-ASCII stay literal; only quote, backslash, and C0 escape.
        let input = "q\"b\\\x08\t\n\x0c\r\x01\x1f\x7f\u{2028}é";
        let u = "\\u";
        let expected = format!("\"q\\\"b\\\\\\b\\t\\n\\f\\r{u}0001{u}001f\x7f\u{2028}é\"\n");
        assert_eq!(Json::Str(input.into()).to_canonical(), expected);
    }
}
