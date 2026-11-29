//! Caller groups from a bearer token's claims (`callerGroupsClaim`).
//!
//! SECURITY: this decodes the JWT payload WITHOUT verifying the signature, `exp`, `iss` or `aud`.
//! It is only safe behind a JWT validation policy (e.g. Flex's JWT Validation against the IdP's
//! JWKS) that runs BEFORE this one and rejects anything unverified. When `callerGroupsClaim` is
//! set the groups header is ignored entirely, so a client cannot assert its own groups.

use serde_json::Value;

use crate::dam::split_csv;

/// Decodes unpadded or padded base64url (RFC 4648 §5). `None` on any invalid character.
fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in input.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The JWT payload of an `Authorization: Bearer <jwt>` value. `None` if it isn't a 3-part JWT.
pub fn bearer_payload(authorization: &str) -> Option<Value> {
    let (scheme, token) = authorization.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let mut parts = token.trim().split('.');
    let (_header, payload, _sig) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    serde_json::from_slice(&b64url_decode(payload)?).ok()
}

/// Looks `path` up in `claims`: the whole string as one key first (claim names such as URLs
/// contain dots), then as a dotted path (Keycloak's `realm_access.roles`).
fn lookup<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(v) = claims.get(path) {
        return Some(v);
    }
    path.split('.').try_fold(claims, |node, key| node.get(key))
}

/// Groups from the claim: an array of strings, or one comma-separated string. Empty when the
/// token is missing/malformed or the claim is absent -- the caller is then anonymous, which DAM
/// treats as "no rule matches" (redact by default), never as exempt.
pub fn groups_from_authorization(authorization: Option<&str>, claim_path: &str) -> Vec<String> {
    let Some(claims) = authorization.and_then(bearer_payload) else {
        return Vec::new();
    };
    match lookup(&claims, claim_path) {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Some(Value::String(s)) => split_csv(Some(s)),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64url(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut s = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |a, (i, b)| a | (*b as u32) << (16 - 8 * i));
            for i in 0..=chunk.len() {
                s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        s
    }

    fn bearer(payload: &str) -> String {
        format!("Bearer {}.{}.sig", b64url(br#"{"alg":"RS256"}"#), b64url(payload.as_bytes()))
    }

    #[test]
    fn decodes_array_claim() {
        let h = bearer(r#"{"sub":"u","groups":["analyst","regulatory-reporting"]}"#);
        assert_eq!(groups_from_authorization(Some(&h), "groups"), vec!["analyst", "regulatory-reporting"]);
    }

    #[test]
    fn dotted_path_and_literal_dotted_key() {
        let h = bearer(r#"{"realm_access":{"roles":["a","b"]},"https://x.io/groups":["c"]}"#);
        assert_eq!(groups_from_authorization(Some(&h), "realm_access.roles"), vec!["a", "b"]);
        assert_eq!(groups_from_authorization(Some(&h), "https://x.io/groups"), vec!["c"]);
    }

    #[test]
    fn csv_string_claim_and_scheme_case() {
        let h = bearer(r#"{"grp":"a, b"}"#).replacen("Bearer", "bearer", 1);
        assert_eq!(groups_from_authorization(Some(&h), "grp"), vec!["a", "b"]);
    }

    #[test]
    fn missing_or_bad_token_is_anonymous_not_exempt() {
        assert!(groups_from_authorization(None, "groups").is_empty());
        assert!(groups_from_authorization(Some("Bearer not-a-jwt"), "groups").is_empty());
        assert!(groups_from_authorization(Some("Basic abc.def.ghi"), "groups").is_empty());
        assert!(groups_from_authorization(Some(&bearer(r#"{"sub":"u"}"#)), "groups").is_empty());
        assert!(groups_from_authorization(Some("Bearer a.b.c.d"), "groups").is_empty());
        assert!(groups_from_authorization(Some("Bearer a.!!.c"), "groups").is_empty());
    }

    #[test]
    fn non_string_entries_are_ignored() {
        let h = bearer(r#"{"groups":["ok", 7, null, {"x":1}]}"#);
        assert_eq!(groups_from_authorization(Some(&h), "groups"), vec!["ok"]);
    }
}
