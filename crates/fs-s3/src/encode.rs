//! Percent-encoding as S3 and SigV4 define it.

/// Decodes `%XX` escapes. `+` is left alone (S3 paths and SigV4 queries use `%20`).
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3)?;
            let v = u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?;
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// SigV4 URI encoding: everything except `A-Z a-z 0-9 - _ . ~` is escaped;
/// `/` too when `encode_slash`.
pub fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        if c.is_ascii_alphanumeric()
            || matches!(c, b'-' | b'_' | b'.' | b'~')
            || (c == b'/' && !encode_slash)
        {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

/// Parses a query string into decoded `(key, value)` pairs, in order.
pub fn query_pairs(q: &str) -> Option<Vec<(String, String)>> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((percent_decode(k)?, percent_decode(v)?))
        })
        .collect()
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        assert_eq!(uri_encode("a b/c+d~é", false), "a%20b/c%2Bd~%C3%A9");
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
        assert_eq!(
            percent_decode("a%20b/c%2Bd~%C3%A9").as_deref(),
            Some("a b/c+d~é")
        );
        assert_eq!(percent_decode("bad%zz"), None);
        assert_eq!(percent_decode("trunc%2"), None);
        let q = query_pairs("list-type=2&prefix=a%2Fb&delete&x=").expect("parse");
        assert_eq!(q[1], ("prefix".into(), "a/b".into()));
        assert_eq!(q[2], ("delete".into(), String::new()));
    }
}
