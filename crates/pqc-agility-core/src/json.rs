//! Strict JSON for untrusted input: a name repeated within one object is refused.
//!
//! RFC 8259 leaves repeated names undefined and parsers disagree (first wins, last wins, error);
//! I-JSON (RFC 7493) forbids them. Two components that read the same text differently could act
//! on different values, so requests, wire envelopes, and policy packs are parsed here.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use zeroize::Zeroize;

/// Why strict parsing failed. Neither variant carries any of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictJsonError {
    /// Not a single, well-formed JSON text.
    Syntax,
    /// A name appears twice in one object.
    DuplicateKey,
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "not JSON",
            Self::DuplicateKey => "a name appears twice in one object",
        })
    }
}

impl std::error::Error for StrictJsonError {}

const DUPLICATE: &str = "pqca: duplicate key";

/// Parses one JSON text, refusing a repeated name in any object at any depth. Partly built values
/// are wiped when parsing fails, as they may hold secrets from the request.
pub fn from_str_strict(json: &str) -> Result<Value, StrictJsonError> {
    let mut d = serde_json::Deserializer::from_str(json);
    let value = Strict.deserialize(&mut d).map_err(classify)?;
    if d.end().is_err() {
        let mut value = value;
        wipe(&mut value);
        return Err(StrictJsonError::Syntax);
    }
    Ok(value)
}

fn classify(e: serde_json::Error) -> StrictJsonError {
    if e.to_string().starts_with(DUPLICATE) {
        StrictJsonError::DuplicateKey
    } else {
        StrictJsonError::Syntax
    }
}

/// Overwrites every string (keys included) of a value before it is dropped.
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(m) => {
            for (mut k, mut x) in std::mem::take(m) {
                k.zeroize();
                wipe(&mut x);
            }
        }
        _ => {}
    }
}

struct Strict;

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("not a finite number"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        loop {
            match seq.next_element_seed(Strict) {
                Ok(Some(v)) => out.push(v),
                Ok(None) => return Ok(Value::Array(out)),
                Err(e) => {
                    wipe(&mut Value::Array(out));
                    return Err(e);
                }
            }
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        let fail = |out: Map<String, Value>, e: A::Error| {
            wipe(&mut Value::Object(out));
            Err(e)
        };
        loop {
            let key = match map.next_key::<String>() {
                Ok(Some(k)) => k,
                Ok(None) => return Ok(Value::Object(out)),
                Err(e) => return fail(out, e),
            };
            if out.contains_key(&key) {
                let mut key = key;
                key.zeroize();
                return fail(out, de::Error::custom(DUPLICATE));
            }
            match map.next_value_seed(Strict) {
                Ok(v) => {
                    out.insert(key, v);
                }
                Err(e) => {
                    let mut key = key;
                    key.zeroize();
                    return fail(out, e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn same_value_as_serde_json_when_names_are_unique() {
        for text in [
            r#"{"a": 1, "b": [true, null, -2, 3.5, "x\u0041"], "c": {"d": {}}}"#,
            "[]",
            "\"s\"",
            "0",
            r#"{"a": {"a": 1}, "b": [{"a": 1}, {"a": 2}]}"#,
            r#"{"big": 18446744073709551615, "neg": -9223372036854775808}"#,
        ] {
            let expected: Value = serde_json::from_str(text).unwrap();
            assert_eq!(from_str_strict(text).unwrap(), expected, "{text}");
        }
    }

    #[test]
    fn repeated_names_are_refused_at_any_depth() {
        for text in [
            r#"{"a": 1, "a": 2}"#,
            r#"{"a": 1, "\u0061": 2}"#,
            r#"{"x": {"k": "s", "k": "s"}}"#,
            r#"[{"ok": 1}, {"b": 1, "c": 2, "b": 3}]"#,
            r#"{"receiver_org_id": "forged", "receiver_org_id": "genuine"}"#,
        ] {
            assert_eq!(
                from_str_strict(text),
                Err(StrictJsonError::DuplicateKey),
                "{text}"
            );
        }
    }

    #[test]
    fn syntax_errors_and_trailing_text_are_refused() {
        for text in [
            "",
            "{",
            r#"{"a": 1} x"#,
            r#"{"a": 1}{"b": 2}"#,
            "NaN",
            "[1,]",
        ] {
            assert_eq!(
                from_str_strict(text),
                Err(StrictJsonError::Syntax),
                "{text}"
            );
        }
    }
}
