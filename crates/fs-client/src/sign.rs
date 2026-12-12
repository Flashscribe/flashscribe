//! AWS Signature Version 4 request signing (client side).

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// RFC 3986 encoding as SigV4 wants it.
pub fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `20260101T000000Z` for the given UNIX seconds.
pub fn amz_date(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Signs a request; returns the headers to send (including `host`).
#[allow(clippy::too_many_arguments)]
pub fn sign(
    method: &str,
    host: &str,
    path: &str,
    query: &[(String, String)],
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    region: &str,
    now_secs: u64,
) -> Vec<(String, String)> {
    sign_service(
        "s3",
        method,
        host,
        path,
        query,
        &[],
        body,
        access_key,
        secret_key,
        region,
        now_secs,
    )
}

/// Signs a request to any AWS service; `extra` headers (lower-case names)
/// are signed and returned with the others.
#[allow(clippy::too_many_arguments)]
pub fn sign_service(
    service: &str,
    method: &str,
    host: &str,
    path: &str,
    query: &[(String, String)],
    extra: &[(String, String)],
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    region: &str,
    now_secs: u64,
) -> Vec<(String, String)> {
    let date_time = amz_date(now_secs);
    let date = &date_time[..8];
    let payload = hex(&Sha256::digest(body));
    let mut q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    q.sort();
    let canon_query = q
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut headers = vec![
        ("host".to_string(), host.to_string()),
        ("x-amz-content-sha256".to_string(), payload.clone()),
        ("x-amz-date".to_string(), date_time.clone()),
    ];
    headers.extend(
        extra
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())),
    );
    headers.sort();
    let canon_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical = format!(
        "{method}\n{}\n{canon_query}\n{canon_headers}\n{signed}\n{payload}",
        uri_encode(path, false)
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let k = hmac(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    let k = hmac(&k, b"aws4_request");
    let sig = hex(&hmac(&k, to_sign.as_bytes()));
    headers.push((
        "authorization".into(),
        format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={sig}"),
    ));
    headers
}

/// The signing key for a date and region.
fn key(secret_key: &str, date: &str, region: &str) -> [u8; 32] {
    let k = hmac(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, b"s3");
    hmac(&k, b"aws4_request")
}

fn canonical_query(query: &[(String, String)]) -> String {
    let mut q: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    q.sort();
    q.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Credentials and region for signing.
#[derive(Debug, Clone)]
pub struct Signer {
    /// Access key.
    pub access_key: String,
    /// Secret key.
    pub secret_key: String,
    /// Region.
    pub region: String,
    /// The session token of temporary credentials.
    pub session_token: Option<String>,
}

impl Signer {
    /// Signs a request with header authentication. `headers` are signed
    /// (with `host`); `payload` is the body's SHA-256 hex or
    /// `UNSIGNED-PAYLOAD`. Returns the headers to add.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        method: &str,
        host: &str,
        path: &str,
        query: &[(String, String)],
        headers: &[(String, String)],
        payload: &str,
        now_secs: u64,
    ) -> Vec<(String, String)> {
        let date_time = amz_date(now_secs);
        let date = &date_time[..8];
        let mut all: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        all.push(("host".into(), host.to_string()));
        all.push(("x-amz-content-sha256".into(), payload.to_string()));
        all.push(("x-amz-date".into(), date_time.clone()));
        if let Some(t) = &self.session_token {
            all.push(("x-amz-security-token".into(), t.clone()));
        }
        all.sort();
        let canon_headers: String = all.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed = all
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let canonical = format!(
            "{method}\n{}\n{}\n{canon_headers}\n{signed}\n{payload}",
            uri_encode(path, false),
            canonical_query(query)
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let sig = hex(&hmac(
            &key(&self.secret_key, date, &self.region),
            to_sign.as_bytes(),
        ));
        let mut out = vec![
            ("x-amz-content-sha256".into(), payload.to_string()),
            ("x-amz-date".into(), date_time),
            (
                "authorization".into(),
                format!(
                    "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
                    self.access_key
                ),
            ),
        ];
        if let Some(t) = &self.session_token {
            out.push(("x-amz-security-token".into(), t.clone()));
        }
        out
    }

    /// A presigned URL query (to append to `path`), valid for `expires` seconds.
    pub fn presign(
        &self,
        method: &str,
        host: &str,
        path: &str,
        expires: u64,
        now_secs: u64,
    ) -> String {
        self.presign_with(method, host, path, &[], expires, now_secs)
    }

    /// [`Self::presign`] with more query parameters signed in (e.g. `versionId`).
    pub fn presign_with(
        &self,
        method: &str,
        host: &str,
        path: &str,
        extra: &[(String, String)],
        expires: u64,
        now_secs: u64,
    ) -> String {
        let date_time = amz_date(now_secs);
        let date = &date_time[..8];
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let mut q = vec![
            (
                "X-Amz-Algorithm".to_string(),
                "AWS4-HMAC-SHA256".to_string(),
            ),
            (
                "X-Amz-Credential".to_string(),
                format!("{}/{scope}", self.access_key),
            ),
            ("X-Amz-Date".to_string(), date_time.clone()),
            ("X-Amz-Expires".to_string(), expires.to_string()),
            ("X-Amz-SignedHeaders".to_string(), "host".to_string()),
        ];
        if let Some(t) = &self.session_token {
            q.push(("X-Amz-Security-Token".to_string(), t.clone()));
        }
        q.extend(extra.iter().cloned());
        let canonical = format!(
            "{method}\n{}\n{}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD",
            uri_encode(path, false),
            canonical_query(&q)
        );
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let sig = hex(&hmac(
            &key(&self.secret_key, date, &self.region),
            to_sign.as_bytes(),
        ));
        q.push(("X-Amz-Signature".into(), sig));
        canonical_query(&q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(amz_date(1_767_225_600), "20260101T000000Z");
        assert_eq!(amz_date(951_782_400 + 3661), "20000229T010101Z");
    }
}
