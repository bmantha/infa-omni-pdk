// Copyright 2026 Salesforce, Inc. All rights reserved.
//! Gateway-side implementations of the DAM data de-identification techniques, plus the response
//! walker that applies them to MCP / A2A payloads.
//!
//! DAM itself enforces these techniques inside CDI, Data Marketplace, or the data platform
//! (pushdown). There is no DAM enforcement point on API / agent traffic, so this module applies
//! the *same policy decision* at the gateway. Implementations are faithful in intent, not
//! byte-identical to Informatica's engine:
//!
//! | DAM technique                      | Gateway behaviour                                        |
//! |------------------------------------|----------------------------------------------------------|
//! | RETAIN_FUNCTION                    | unchanged                                                |
//! | REDACT_WITH_NULL_FUNCTION          | `null`                                                   |
//! | CONSTANT_TEXT_VALUE_FUNCTION       | `parameters.value` (default `****`)                      |
//! | HASH_FUNCTION                      | hex SHA-256 of seed + value                              |
//! | TOKENISE / NUMERIC_TOKENISE        | deterministic format-preserving token (seeded)           |
//! | SUBSTITUTE_FUNCTION                | tokenized (substitution files aren't available inline)   |
//! | TRUNCATE_FUNCTION                  | keep first (or last) `parameters.length` characters      |
//! | GENERALIZE_DATE_FUNCTION           | collapse to first of YEAR / MONTH                        |
//! | anything else                      | `null` (DAM rule: unavailable -> equal or stronger)      |

use std::collections::HashMap;

use serde_json::Value;

use crate::dam::{Protection, Technique};

// ── SHA-256 (FIPS 180-4), dependency-free so the wasm stays small ──────────────────────────────

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate().take(16) {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(v);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ── Techniques ───────────────────────────────────────────────────────────────────────────────

/// Seeded, deterministic, format-preserving token: digits stay digits, letters stay letters of
/// the same case, everything else (dashes, @, dots, spaces) is kept -- so `jordan.alvarez@x.com`
/// still looks like an email and a tokenized id is still joinable across calls.
fn tokenize(input: &str, seed: &str) -> String {
    let mut stream: Vec<u8> = Vec::new();
    let mut counter: u32 = 0;
    let mut out = String::with_capacity(input.len());
    for (i, ch) in input.chars().enumerate() {
        while stream.len() <= i {
            let mut material = format!("{seed}\u{0}{input}\u{0}").into_bytes();
            material.extend_from_slice(&counter.to_be_bytes());
            stream.extend_from_slice(&sha256(&material));
            counter += 1;
        }
        let k = stream[i];
        out.push(match ch {
            '0'..='9' => (b'0' + ((ch as u8 - b'0') + k % 9 + 1) % 10) as char,
            'a'..='z' => (b'a' + ((ch as u8 - b'a') + k % 25 + 1) % 26) as char,
            'A'..='Z' => (b'A' + ((ch as u8 - b'A') + k % 25 + 1) % 26) as char,
            other => other,
        });
    }
    out
}

fn param_str<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(Value::as_str)
}

fn param_usize(params: &Value, key: &str) -> Option<usize> {
    match params.get(key)? {
        Value::Number(n) => n.as_u64().map(|v| v as usize),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// Splits a date string into (year, month, day) positions according to `date_format` (any
/// single non-digit delimiter, tokens `yyyy`/`MM`/`dd`), defaulting to ISO `yyyy-MM-dd` and
/// ignoring any trailing time component.
fn generalize_date(value: &str, params: &Value) -> Option<String> {
    let format = param_str(params, "date_format").unwrap_or("yyyy-MM-dd");
    let delimiter = format.chars().find(|c| !c.is_ascii_alphabetic())?;
    let date_part: String = value.chars().take(format.len()).collect();
    let parts: Vec<&str> = date_part.split(delimiter).collect();
    let tokens: Vec<&str> = format.split(delimiter).collect();
    if parts.len() != 3 || tokens.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let preserve = param_str(params, "preserve_date_type").unwrap_or("YEAR");
    let rebuilt: Vec<String> = tokens
        .iter()
        .zip(parts.iter())
        .map(|(token, part)| match token.to_ascii_lowercase().as_str() {
            "mm" if preserve.eq_ignore_ascii_case("YEAR") => "01".to_string(),
            "dd" => "01".to_string(),
            _ => part.to_string(),
        })
        .collect();
    Some(rebuilt.join(&delimiter.to_string()))
}

fn looks_like_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10 && b[4] == b'-' && b[7] == b'-' && b[..4].iter().all(u8::is_ascii_digit)
}

fn data_type_of(value: &Value) -> &'static [&'static str] {
    match value {
        Value::String(s) if looks_like_date(s) => &["DATE", "TIMESTAMP", "STRING"],
        Value::String(_) => &["STRING"],
        Value::Number(n) if n.is_i64() || n.is_u64() => &["INTEGER", "DECIMAL"],
        Value::Number(_) => &["DECIMAL"],
        _ => &[],
    }
}

/// Picks the technique for this value's data type: an exact data-type match first, then
/// `UNKNOWN`, then the protection's first technique (applied with type coercion).
fn select_technique<'a>(protection: &'a Protection, value: &Value) -> Option<&'a Technique> {
    let wanted = data_type_of(value);
    wanted
        .iter()
        .find_map(|dt| protection.techniques.iter().find(|t| t.applies_to.eq_ignore_ascii_case(dt)))
        .or_else(|| protection.techniques.iter().find(|t| t.applies_to.eq_ignore_ascii_case("UNKNOWN")))
        .or_else(|| protection.techniques.first())
}

fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Applies `protection` to one value. Objects/arrays under a governed key are redacted whole
/// (except RETAIN): a technique like truncate has no meaning for a nested structure, so the
/// stronger outcome is chosen.
pub fn apply_protection(protection: &Protection, value: &Value, seed: &str) -> Value {
    if value.is_null() {
        return Value::Null;
    }
    let Some(technique) = select_technique(protection, value) else {
        return Value::Null;
    };
    if technique.kind == "RETAIN_FUNCTION" {
        return value.clone();
    }
    let Some(text) = scalar_text(value) else {
        return Value::Null;
    };
    let params = &technique.params;
    match technique.kind.as_str() {
        "REDACT_WITH_NULL_FUNCTION" => Value::Null,
        // CONSTANT_VALUE_FUNCTION is undocumented but present in live orgs (numeric constants).
        "CONSTANT_TEXT_VALUE_FUNCTION" | "CONSTANT_VALUE_FUNCTION" => {
            let constant = param_str(params, "value").unwrap_or("****").to_string();
            match value {
                Value::Number(_) => constant.parse::<serde_json::Number>().map(Value::Number).unwrap_or(Value::String(constant)),
                _ => Value::String(constant),
            }
        }
        "HASH_FUNCTION" => Value::String(hex(&sha256(format!("{seed}\u{0}{text}").as_bytes()))),
        "TOKENISE_FUNCTION" | "NUMERIC_TOKENISE_FUNCTION" | "SUBSTITUTE_FUNCTION" => {
            let token = tokenize(&text, seed);
            match value {
                Value::Number(n) if n.is_i64() || n.is_u64() => token.parse::<i64>().map(Value::from).unwrap_or(Value::String(token)),
                _ => Value::String(token),
            }
        }
        "TRUNCATE_FUNCTION" => {
            let length = param_usize(params, "length").unwrap_or(0);
            let keep_last = param_str(params, "behaviour").is_some_and(|b| b.contains("LAST"));
            let chars: Vec<char> = text.chars().collect();
            let kept: String = if keep_last {
                chars[chars.len().saturating_sub(length)..].iter().collect()
            } else {
                chars.iter().take(length).collect()
            };
            Value::String(kept)
        }
        "GENERALIZE_DATE_FUNCTION" => generalize_date(&text, params).map(Value::String).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

// ── Response walking ─────────────────────────────────────────────────────────────────────────

/// Masks every occurrence of a governed key (ASCII case-insensitive) anywhere in `value`,
/// recursing into strings that themselves hold JSON (MCP `content[].text`, A2A text parts).
/// Returns the number of values masked.
pub fn mask_value(value: &mut Value, fields: &HashMap<String, Protection>, seed: &str) -> usize {
    match value {
        Value::Object(obj) => {
            let mut count = 0;
            for (key, child) in obj.iter_mut() {
                let protection = fields.iter().find(|(f, _)| f.eq_ignore_ascii_case(key)).map(|(_, p)| p);
                match protection {
                    Some(p) => {
                        *child = match &*child {
                            Value::Array(items) => Value::Array(
                                items
                                    .iter()
                                    .map(|i| if i.is_object() || i.is_array() { Value::Null } else { apply_protection(p, i, seed) })
                                    .collect(),
                            ),
                            other => apply_protection(p, other, seed),
                        };
                        count += 1;
                    }
                    None => count += mask_value(child, fields, seed),
                }
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(|i| mask_value(i, fields, seed)).sum(),
        Value::String(s) => {
            let trimmed = s.trim_start();
            if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
                return 0;
            }
            let Ok(mut inner) = serde_json::from_str::<Value>(s) else {
                return 0;
            };
            let count = mask_value(&mut inner, fields, seed);
            if count > 0 {
                *s = inner.to_string();
            }
            count
        }
        _ => 0,
    }
}

#[derive(Debug, PartialEq)]
pub enum MaskOutcome {
    /// Rewritten body and how many values were masked.
    Masked(Vec<u8>, usize),
    /// Parsed fine; no governed field present.
    Unchanged,
    /// Body could not be parsed, so governed fields could not be located.
    Unparseable,
}

/// Masks a whole response body: JSON, or `text/event-stream` whose `data:` lines carry JSON.
pub fn mask_body(body: &[u8], content_type: &str, fields: &HashMap<String, Protection>, seed: &str) -> MaskOutcome {
    if body.iter().all(u8::is_ascii_whitespace) {
        return MaskOutcome::Unchanged;
    }
    if content_type.to_ascii_lowercase().contains("text/event-stream") {
        let Ok(text) = std::str::from_utf8(body) else {
            return MaskOutcome::Unparseable;
        };
        let mut total = 0;
        let mut lines = Vec::new();
        for line in text.split('\n') {
            let (content, cr) = line.strip_suffix('\r').map_or((line, ""), |l| (l, "\r"));
            match content.strip_prefix("data:") {
                Some(data) if !data.trim().is_empty() => {
                    let Ok(mut json) = serde_json::from_str::<Value>(data.trim()) else {
                        return MaskOutcome::Unparseable;
                    };
                    let count = mask_value(&mut json, fields, seed);
                    total += count;
                    lines.push(if count > 0 { format!("data: {json}{cr}") } else { line.to_string() });
                }
                _ => lines.push(line.to_string()),
            }
        }
        return if total > 0 { MaskOutcome::Masked(lines.join("\n").into_bytes(), total) } else { MaskOutcome::Unchanged };
    }
    let Ok(mut json) = serde_json::from_slice::<Value>(body) else {
        return MaskOutcome::Unparseable;
    };
    match mask_value(&mut json, fields, seed) {
        0 => MaskOutcome::Unchanged,
        n => MaskOutcome::Masked(serde_json::to_vec(&json).unwrap_or_default(), n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn protection(kind: &str, applies_to: &str, params: Value) -> Protection {
        Protection {
            name: kind.to_string(),
            techniques: vec![Technique { kind: kind.to_string(), applies_to: applies_to.to_string(), params }],
        }
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(hex(&sha256(long)), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    #[test]
    fn tokenize_is_deterministic_format_preserving_and_seeded() {
        let a = tokenize("P-10293", "seed");
        assert_eq!(a, tokenize("P-10293", "seed"));
        assert_ne!(a, "P-10293");
        assert_ne!(a, tokenize("P-10293", "other-seed"));
        let chars: Vec<char> = a.chars().collect();
        assert!(chars[0].is_ascii_uppercase() && chars[1] == '-' && chars[2..].iter().all(char::is_ascii_digit));
        let email = tokenize("jordan.alvarez@clinic.org", "s");
        assert!(email.contains('@') && email.contains('.'));
        assert!(tokenize("7", "s") != "7", "every char must change");
    }

    #[test]
    fn techniques() {
        let v = json!("Routine psychiatric follow-up");
        assert_eq!(apply_protection(&protection("REDACT_WITH_NULL_FUNCTION", "UNKNOWN", Value::Null), &v, ""), Value::Null);
        assert_eq!(apply_protection(&protection("RETAIN_FUNCTION", "UNKNOWN", Value::Null), &v, ""), v);
        assert_eq!(
            apply_protection(&protection("CONSTANT_TEXT_VALUE_FUNCTION", "STRING", json!({"value": "[REDACTED]"})), &v, ""),
            json!("[REDACTED]")
        );
        assert_eq!(
            apply_protection(&protection("TRUNCATE_FUNCTION", "STRING", json!({"length": "7", "behaviour": "PRESERVE_FIRST_FEW_CHARACTERS"})), &v, ""),
            json!("Routine")
        );
        let hashed = apply_protection(&protection("HASH_FUNCTION", "STRING", json!({})), &v, "s");
        assert_eq!(hashed.as_str().unwrap().len(), 64);
        assert_eq!(
            apply_protection(&protection("GENERALIZE_DATE_FUNCTION", "DATE", json!({"preserve_date_type": "YEAR"})), &json!("1984-07-21"), ""),
            json!("1984-01-01")
        );
        assert_eq!(
            apply_protection(&protection("GENERALIZE_DATE_FUNCTION", "STRING", json!({"preserve_date_type": "MONTH", "date_format": "MM/dd/yyyy"})), &json!("07/21/1984"), ""),
            json!("07/01/1984")
        );
        assert_eq!(apply_protection(&protection("MYSTERY_FUNCTION", "STRING", json!({})), &v, ""), Value::Null);
        let n = apply_protection(&protection("NUMERIC_TOKENISE_FUNCTION", "INTEGER", json!({})), &json!(123456), "s");
        assert!(n.is_i64() && n != json!(123456));
    }

    #[test]
    fn technique_selected_by_data_type() {
        let p = Protection {
            name: "mixed".into(),
            techniques: vec![
                Technique { kind: "TRUNCATE_FUNCTION".into(), applies_to: "STRING".into(), params: json!({"length": 2}) },
                Technique { kind: "GENERALIZE_DATE_FUNCTION".into(), applies_to: "DATE".into(), params: json!({"preserve_date_type": "YEAR"}) },
                Technique { kind: "REDACT_WITH_NULL_FUNCTION".into(), applies_to: "INTEGER".into(), params: Value::Null },
            ],
        };
        assert_eq!(apply_protection(&p, &json!("hello"), ""), json!("he"));
        assert_eq!(apply_protection(&p, &json!("2026-09-18"), ""), json!("2026-01-01"));
        assert_eq!(apply_protection(&p, &json!(42), ""), Value::Null);
    }

    fn fields() -> HashMap<String, Protection> {
        let mut f = HashMap::new();
        f.insert("visitReason".to_string(), protection("REDACT_WITH_NULL_FUNCTION", "UNKNOWN", Value::Null));
        f.insert("patientId".to_string(), protection("TOKENISE_FUNCTION", "STRING", json!({})));
        f
    }

    #[test]
    fn masks_nested_json_text_content() {
        let record = json!({"patientId": "P-10293", "visitReason": "anxiety", "checkInStatus": "CHECKED_IN"});
        let body = json!({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": record.to_string()}],
            "structuredContent": {"records": [record]}
        }});
        let MaskOutcome::Masked(out, n) = mask_body(body.to_string().as_bytes(), "application/json", &fields(), "s") else {
            panic!("expected masking");
        };
        assert_eq!(n, 4);
        let out: Value = serde_json::from_slice(&out).unwrap();
        let text: Value = serde_json::from_str(out["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(text["visitReason"], Value::Null);
        assert_ne!(text["patientId"], json!("P-10293"));
        assert_eq!(text["checkInStatus"], "CHECKED_IN");
        assert_eq!(out["result"]["structuredContent"]["records"][0]["patientId"], text["patientId"], "consistent tokens");
    }

    #[test]
    fn masks_sse_frames_and_flags_unparseable() {
        let frame = json!({"jsonrpc": "2.0", "id": 1, "result": {"records": [{"VISITREASON": "x"}]}});
        let sse = format!("event: message\r\ndata: {frame}\r\n\r\n");
        let MaskOutcome::Masked(out, 1) = mask_body(sse.as_bytes(), "text/event-stream", &fields(), "") else {
            panic!("expected masking");
        };
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("event: message\r\ndata: ") && out.contains("null") && out.ends_with("\r\n\r\n"));

        assert_eq!(mask_body(b"not json", "text/plain", &fields(), ""), MaskOutcome::Unparseable);
        assert_eq!(mask_body(b"{\"other\": 1}", "application/json", &fields(), ""), MaskOutcome::Unchanged);
        assert_eq!(mask_body(b"", "application/json", &fields(), ""), MaskOutcome::Unchanged);
    }
}
