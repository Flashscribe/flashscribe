//! AWS signature verification: Signature Version 4 (header and presigned
//! forms) and the legacy Version 2 (header and presigned forms; boto3 still
//! generates V2 presigned URLs by default, and MinIO accepts them).
//!
//! For V4 it also
//! hands the derived signing key to the body decoder so that
//! `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` chunk and trailer signatures can be
//! verified (see `body.rs`).

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use sha2::{Digest, Sha256};

use crate::encode::{hex, query_pairs, uri_encode};
use crate::error::S3Error;
use crate::time::parse_amz_date;

/// SHA-256 of the empty string.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const MAX_SKEW_SECS: u64 = 15 * 60;
const MAX_PRESIGN_SECS: u64 = 7 * 24 * 3600;

/// Where signatures find secrets.
pub trait SecretStore {
    /// The secret of an access key that may sign requests now.
    fn secret(&self, access_key: &str) -> Option<String>;

    /// The session token an access key must be used with (temporary
    /// credentials).
    fn session_token(&self, _access_key: &str) -> Option<String> {
        None
    }
}

/// Checks the session token a request carries (`x-amz-security-token`,
/// header or query) against the one its access key needs.
pub fn check_session_token(expected: Option<&str>, given: Option<&str>) -> Result<(), S3Error> {
    match (expected, given) {
        (None, None) => Ok(()),
        (Some(e), Some(g)) if ct_eq(e.as_bytes(), g.trim().as_bytes()) => Ok(()),
        (None, Some(_)) => Err(S3Error::invalid_token(
            "The provided token is not valid for these credentials.",
        )),
        // As MinIO: 403 InvalidTokenId.
        (Some(_), _) => Err(S3Error::invalid_token_id()),
    }
}

/// A fixed set of access keys and their secrets.
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    keys: BTreeMap<String, String>,
}

impl Credentials {
    /// Adds a key pair.
    pub fn insert(&mut self, access_key: impl Into<String>, secret: impl Into<String>) {
        self.keys.insert(access_key.into(), secret.into());
    }

    /// The key pairs.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.keys.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

impl SecretStore for Credentials {
    fn secret(&self, access_key: &str) -> Option<String> {
        self.keys.get(access_key).cloned()
    }
}

/// The client certificate a TLS connection presented (the server puts it
/// in the request's extensions; `AssumeRoleWithCertificate` uses it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    /// The subject's common name.
    pub common_name: String,
    /// When the certificate expires (ms since the epoch).
    pub not_after_ms: u64,
}

/// How the request payload is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// `UNSIGNED-PAYLOAD`.
    Unsigned,
    /// The body's SHA-256 (hex), to be verified.
    Sha256(String),
    /// `STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER]`: signed aws-chunked.
    StreamingSigned {
        /// Whether a signed trailer follows the final chunk.
        trailer: bool,
    },
    /// `STREAMING-UNSIGNED-PAYLOAD-TRAILER`: unsigned aws-chunked with a trailer.
    StreamingUnsignedTrailer,
}

/// An authenticated request.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// The caller's access key (empty for an anonymous request).
    pub access_key: String,
    /// Payload protection mode.
    pub payload: Payload,
    /// Signing state for streaming chunk signatures.
    pub signer: ChunkSigner,
}

/// State needed to verify chained chunk signatures.
#[derive(Debug, Clone)]
pub struct ChunkSigner {
    key: [u8; 32],
    amz_date: String,
    scope: String,
    /// The previous signature in the chain (starts as the request signature).
    pub prev: String,
}

impl ChunkSigner {
    /// A signer for requests that cannot carry signed chunks (SigV2).
    pub fn unused() -> Self {
        Self {
            key: [0; 32],
            amz_date: String::new(),
            scope: String::new(),
            prev: String::new(),
        }
    }

    /// Verifies one chunk's signature and advances the chain.
    pub fn verify_chunk(&mut self, data: &[u8], signature: &str) -> Result<(), S3Error> {
        let sts = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{EMPTY_SHA256}\n{}",
            self.amz_date,
            self.scope,
            self.prev,
            hex(&Sha256::digest(data))
        );
        self.check(&sts, signature)
    }

    /// Verifies the trailer signature over canonical trailer lines (`name:value\n`...).
    pub fn verify_trailer(
        &mut self,
        canonical_trailers: &str,
        signature: &str,
    ) -> Result<(), S3Error> {
        let sts = format!(
            "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}",
            self.amz_date,
            self.scope,
            self.prev,
            hex(&Sha256::digest(canonical_trailers.as_bytes()))
        );
        self.check(&sts, signature)
    }

    fn check(&mut self, string_to_sign: &str, signature: &str) -> Result<(), S3Error> {
        let expected = hex(&hmac(&self.key, string_to_sign.as_bytes()));
        if !ct_eq(expected.as_bytes(), signature.as_bytes()) {
            return Err(S3Error::signature_mismatch());
        }
        self.prev = expected;
        Ok(())
    }
}

pub(crate) fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub(crate) fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    hmac(&k, b"aws4_request")
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// The parts of a request that SigV4 covers.
#[derive(Debug)]
pub struct SignedRequest<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Decoded path.
    pub path: &'a str,
    /// Raw query string (undecoded), if any.
    pub raw_query: Option<&'a str>,
    /// Request headers.
    pub headers: &'a HeaderMap,
    /// Raw (still percent-encoded) path, as V2 signs it.
    pub raw_path: &'a str,
    /// Bucket taken from the Host header (virtual-host style), if any.
    pub host_bucket: Option<&'a str>,
}

struct Parsed {
    access_key: String,
    date: String,
    region: String,
    service: String,
    signed_headers: Vec<String>,
    signature: String,
    amz_date: String,
}

fn parse_credential(cred: &str) -> Result<(String, String, String, String), S3Error> {
    let parts: Vec<&str> = cred.split('/').collect();
    match parts[..] {
        [ak, date, region, service, "aws4_request"] => Ok((
            ak.to_string(),
            date.to_string(),
            region.to_string(),
            service.to_string(),
        )),
        _ => Err(S3Error::auth_malformed(format!(
            "The Credential is mal-formed: {cred}"
        ))),
    }
}

/// Authenticates a request. `now_secs` is the server's wall-clock time.
pub fn authenticate(
    req: &SignedRequest<'_>,
    creds: &dyn SecretStore,
    now_secs: u64,
) -> Result<AuthContext, S3Error> {
    let ctx = authenticate_signature(req, creds, now_secs)?;
    if !ctx.access_key.is_empty() {
        let given = header_str(req.headers, "x-amz-security-token")
            .map(str::to_string)
            .or_else(|| {
                req.raw_query.and_then(query_pairs).and_then(|q| {
                    q.into_iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("x-amz-security-token"))
                        .map(|(_, v)| v)
                })
            });
        check_session_token(
            creds.session_token(&ctx.access_key).as_deref(),
            given.as_deref(),
        )?;
    }
    Ok(ctx)
}

fn authenticate_signature(
    req: &SignedRequest<'_>,
    creds: &dyn SecretStore,
    now_secs: u64,
) -> Result<AuthContext, S3Error> {
    let query = req
        .raw_query
        .map(query_pairs)
        .unwrap_or(Some(Vec::new()))
        .ok_or_else(|| {
            S3Error::invalid_argument("The query string is not valid percent-encoding.")
        })?;
    let presigned = query.iter().any(|(k, _)| k == "X-Amz-Algorithm");
    let v2_query = !presigned && query.iter().any(|(k, _)| k == "AWSAccessKeyId");
    let v2_header = header_str(req.headers, "authorization").is_some_and(|a| a.starts_with("AWS "));
    // No credentials at all: an anonymous request (authorization decides).
    if !presigned
        && !v2_query
        && !req.headers.contains_key("authorization")
        && !query
            .iter()
            .any(|(k, _)| k == "Signature" || k == "X-Amz-Credential")
    {
        return Ok(AuthContext {
            access_key: String::new(),
            payload: match header_str(req.headers, "x-amz-content-sha256") {
                Some(h) if h.starts_with("STREAMING-") => Payload::Unsigned,
                Some(h) if h.len() == 64 => Payload::Sha256(h.to_string()),
                _ => Payload::Unsigned,
            },
            signer: ChunkSigner::unused(),
        });
    }
    if v2_query || v2_header {
        return authenticate_v2(req, &query, creds, now_secs, v2_query);
    }

    let (p, payload_hash) = if presigned {
        let q = |name: &str| {
            query
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .ok_or_else(|| {
                    S3Error::auth_malformed(format!("Query-string authentication requires {name}."))
                })
        };
        if q("X-Amz-Algorithm")? != ALGORITHM {
            return Err(S3Error::auth_malformed("Unsupported X-Amz-Algorithm."));
        }
        let (access_key, date, region, service) = parse_credential(&q("X-Amz-Credential")?)?;
        let amz_date = q("X-Amz-Date")?;
        // AWS answers every bad expiry with 403.
        let expires: u64 = q("X-Amz-Expires")?
            .parse()
            .ok()
            .filter(|e| *e >= 1)
            .ok_or_else(|| {
                S3Error::access_denied().with_message("X-Amz-Expires must be a positive integer.")
            })?;
        if expires > MAX_PRESIGN_SECS {
            return Err(S3Error::access_denied()
                .with_message("X-Amz-Expires must be less than a week (604800 seconds)."));
        }
        let t = parse_amz_date(&amz_date)
            .ok_or_else(|| S3Error::auth_malformed("Invalid X-Amz-Date."))?;
        if now_secs > t + expires {
            return Err(S3Error::expired());
        }
        if t > now_secs + MAX_SKEW_SECS {
            return Err(S3Error::access_denied().with_message("Request is not valid yet"));
        }
        let signed_headers = q("X-Amz-SignedHeaders")?
            .split(';')
            .map(str::to_string)
            .collect();
        let parsed = Parsed {
            access_key,
            date,
            region,
            service,
            signed_headers,
            signature: q("X-Amz-Signature")?,
            amz_date,
        };
        let hash = header_str(req.headers, "x-amz-content-sha256")
            .unwrap_or("UNSIGNED-PAYLOAD")
            .to_string();
        (parsed, hash)
    } else {
        let auth = header_str(req.headers, "authorization").ok_or_else(S3Error::access_denied)?;
        let rest = auth.strip_prefix(ALGORITHM).ok_or_else(|| {
            S3Error::access_denied().with_message("Only AWS Signature Version 4 is supported.")
        })?;
        let mut fields = BTreeMap::new();
        for part in rest.split(',') {
            let (k, v) = part
                .trim()
                .split_once('=')
                .ok_or_else(|| S3Error::auth_malformed("The authorization header is malformed."))?;
            fields.insert(k.trim(), v.trim());
        }
        let field = |k: &str| {
            fields.get(k).map(|v| (*v).to_string()).ok_or_else(|| {
                S3Error::auth_malformed(format!("The authorization header is missing {k}."))
            })
        };
        let (access_key, date, region, service) = parse_credential(&field("Credential")?)?;
        // x-amz-date, or else the Date header (botocore signs with Date when one is set).
        let amz_date = match header_str(req.headers, "x-amz-date") {
            Some(d) => d.to_string(),
            None => header_str(req.headers, "date")
                .and_then(crate::time::parse_http_date)
                .map(|ms| crate::time::amz_basic(ms / 1000))
                .ok_or_else(|| {
                    S3Error::access_denied()
                        .with_message("AWS authentication requires a valid x-amz-date header")
                })?,
        };
        let t = parse_amz_date(&amz_date)
            .ok_or_else(|| S3Error::access_denied().with_message("Invalid x-amz-date"))?;
        if t.abs_diff(now_secs) > MAX_SKEW_SECS {
            return Err(S3Error::time_skewed());
        }
        let signed_headers = field("SignedHeaders")?
            .split(';')
            .map(str::to_string)
            .collect();
        let parsed = Parsed {
            access_key,
            date,
            region,
            service,
            signed_headers,
            signature: field("Signature")?,
            amz_date,
        };
        let hash = header_str(req.headers, "x-amz-content-sha256")
            .unwrap_or(EMPTY_SHA256)
            .to_string();
        (parsed, hash)
    };

    if !p.amz_date.starts_with(&p.date) {
        return Err(S3Error::auth_malformed(
            "The credential date does not match the request date.",
        ));
    }
    if !matches!(p.service.as_str(), "s3" | "sts" | "s3vectors") {
        return Err(S3Error::auth_malformed(format!(
            "The credential service must be s3 (or sts, s3vectors), not {}.",
            p.service
        )));
    }
    if !p.signed_headers.iter().any(|h| h == "host") {
        return Err(S3Error::access_denied().with_message("The host header must be signed."));
    }
    let secret = creds
        .secret(&p.access_key)
        .ok_or_else(S3Error::invalid_access_key)?;

    // Canonical request.
    let mut canon_query: Vec<(String, String)> = query
        .iter()
        .filter(|(k, _)| !(presigned && k == "X-Amz-Signature"))
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    canon_query.sort();
    let canon_query = canon_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let mut canon_headers = String::new();
    for name in &p.signed_headers {
        let values: Vec<String> = req
            .headers
            .get_all(name.as_str())
            .iter()
            .map(|v| {
                String::from_utf8_lossy(v.as_bytes())
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        canon_headers.push_str(&format!("{name}:{}\n", values.join(",")));
    }
    let canonical = format!(
        "{}\n{}\n{canon_query}\n{canon_headers}\n{}\n{payload_hash}",
        req.method,
        // Services other than S3 encode the (already encoded) path again.
        if p.service == "s3vectors" {
            uri_encode(req.raw_path, false)
        } else {
            uri_encode(req.path, false)
        },
        p.signed_headers.join(";"),
    );
    let scope = format!("{}/{}/{}/aws4_request", p.date, p.region, p.service);
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{scope}\n{}",
        p.amz_date,
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let key = signing_key(&secret, &p.date, &p.region, &p.service);
    let expected = hex(&hmac(&key, string_to_sign.as_bytes()));
    if !ct_eq(expected.as_bytes(), p.signature.as_bytes()) {
        return Err(S3Error::signature_mismatch());
    }

    let payload = match payload_hash.as_str() {
        "UNSIGNED-PAYLOAD" => Payload::Unsigned,
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => Payload::StreamingSigned { trailer: false },
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => Payload::StreamingSigned { trailer: true },
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => Payload::StreamingUnsignedTrailer,
        h if h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()) => {
            Payload::Sha256(h.to_ascii_lowercase())
        }
        other => {
            return Err(S3Error::invalid_argument(format!(
                "x-amz-content-sha256 must be a SHA-256 or a supported mode, got {other:?}"
            )));
        }
    };
    Ok(AuthContext {
        access_key: p.access_key,
        payload,
        signer: ChunkSigner {
            key,
            amz_date: p.amz_date,
            scope,
            prev: p.signature,
        },
    })
}

/// Sub-resources included in the V2 canonical resource.
const V2_SUBRESOURCES: &[&str] = &[
    "acl",
    "cors",
    "delete",
    "encryption",
    "legal-hold",
    "lifecycle",
    "location",
    "logging",
    "notification",
    "object-lock",
    "partNumber",
    "policy",
    "requestPayment",
    "response-cache-control",
    "response-content-disposition",
    "response-content-encoding",
    "response-content-language",
    "response-content-type",
    "response-expires",
    "restore",
    "retention",
    "select",
    "select-type",
    "tagging",
    "torrent",
    "uploadId",
    "uploads",
    "versionId",
    "versioning",
    "versions",
    "website",
];

pub(crate) fn hmac_sha1_b64(key: &[u8], data: &[u8]) -> String {
    use base64::Engine;
    let mut mac =
        <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

fn authenticate_v2(
    req: &SignedRequest<'_>,
    query: &[(String, String)],
    creds: &dyn SecretStore,
    now_secs: u64,
    presigned: bool,
) -> Result<AuthContext, S3Error> {
    let q = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let (access_key, signature, date_line) = if presigned {
        let expires = q("Expires").ok_or_else(|| {
            S3Error::access_denied().with_message("Query-string authentication requires Expires")
        })?;
        let exp: u64 = expires
            .parse()
            .map_err(|_| S3Error::access_denied().with_message("Invalid Expires"))?;
        if now_secs > exp {
            return Err(S3Error::expired());
        }
        (
            q("AWSAccessKeyId").unwrap_or_default().to_string(),
            q("Signature")
                .ok_or_else(|| S3Error::access_denied().with_message("Missing Signature"))?
                .to_string(),
            expires.to_string(),
        )
    } else {
        let auth = header_str(req.headers, "authorization").unwrap_or_default();
        let (ak, sig) = auth
            .strip_prefix("AWS ")
            .and_then(|r| r.rsplit_once(':'))
            .ok_or_else(|| S3Error::auth_malformed("The authorization header is malformed."))?;
        // Freshness: x-amz-date (if present) or Date, within 15 minutes.
        let date =
            header_str(req.headers, "x-amz-date").or_else(|| header_str(req.headers, "date"));
        let t = date
            .and_then(|d| {
                crate::time::parse_http_date(d)
                    .map(|ms| ms / 1000)
                    .or_else(|| parse_amz_date(d))
            })
            .ok_or_else(|| {
                S3Error::access_denied()
                    .with_message("AWS authentication requires a valid Date or x-amz-date header")
            })?;
        if t.abs_diff(now_secs) > MAX_SKEW_SECS {
            return Err(S3Error::time_skewed());
        }
        let date_line = if req.headers.contains_key("x-amz-date") {
            String::new()
        } else {
            date.unwrap_or_default().to_string()
        };
        (ak.to_string(), sig.to_string(), date_line)
    };
    let secret = creds
        .secret(&access_key)
        .ok_or_else(S3Error::invalid_access_key)?;

    let mut amz: Vec<(String, String)> = Vec::new();
    for (name, value) in req.headers {
        let n = name.as_str();
        if n.starts_with("x-amz-") && !(presigned && n == "x-amz-date") {
            let v = String::from_utf8_lossy(value.as_bytes()).trim().to_string();
            match amz.iter_mut().find(|(k, _)| k == n) {
                Some((_, existing)) => {
                    existing.push(',');
                    existing.push_str(&v);
                }
                None => amz.push((n.to_string(), v)),
            }
        }
    }
    amz.sort();
    let mut resource = String::new();
    if let Some(b) = req.host_bucket {
        resource.push('/');
        resource.push_str(b);
    }
    resource.push_str(req.raw_path);
    // A bucket-level resource is "/bucket/" (botocore signs it that way even
    // though it sends "/bucket").
    if req.host_bucket.is_none() && resource.len() > 1 && !resource[1..].contains('/') {
        resource.push('/');
    }
    let mut subs: Vec<&(String, String)> = query
        .iter()
        .filter(|(k, _)| V2_SUBRESOURCES.contains(&k.as_str()))
        .collect();
    subs.sort();
    for (i, (k, v)) in subs.iter().enumerate() {
        resource.push(if i == 0 { '?' } else { '&' });
        resource.push_str(k);
        if !v.is_empty() {
            resource.push('=');
            resource.push_str(v);
        }
    }
    let sts = format!(
        "{}\n{}\n{}\n{}\n{}{}",
        req.method,
        header_str(req.headers, "content-md5").unwrap_or_default(),
        header_str(req.headers, "content-type").unwrap_or_default(),
        date_line,
        amz.iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>(),
        resource
    );
    let expected = hmac_sha1_b64(secret.as_bytes(), sts.as_bytes());
    if !ct_eq(expected.as_bytes(), signature.as_bytes()) {
        return Err(S3Error::signature_mismatch());
    }
    Ok(AuthContext {
        access_key,
        payload: Payload::Unsigned,
        signer: ChunkSigner::unused(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    /// The worked example from the AWS SigV2 documentation (GET object).
    #[test]
    fn aws_v2_example() {
        let mut creds = Credentials::default();
        creds.insert(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let mut h = HeaderMap::new();
        h.insert(
            "host",
            HeaderValue::from_static("awsexamplebucket1.us-west-1.s3.amazonaws.com"),
        );
        h.insert(
            "date",
            HeaderValue::from_static("Tue, 27 Mar 2007 19:36:42 +0000"),
        );
        h.insert(
            "authorization",
            HeaderValue::from_static("AWS AKIAIOSFODNN7EXAMPLE:qgk2+6Sv9/oM7G3qLEjTH1a1l1g="),
        );
        let req = SignedRequest {
            method: "GET",
            path: "/photos/puppy.jpg",
            raw_query: None,
            headers: &h,
            raw_path: "/photos/puppy.jpg",
            host_bucket: Some("awsexamplebucket1"),
        };
        let t =
            crate::time::parse_http_date("Tue, 27 Mar 2007 19:36:42 +0000").expect("date") / 1000;
        authenticate(&req, &creds, t).expect("documented V2 signature must verify");
        assert_eq!(
            authenticate(&req, &creds, t + 3600).err(),
            Some(S3Error::time_skewed())
        );
    }

    /// The worked example from the AWS S3 SigV4 documentation
    /// ("GET Object" with a Range header).
    #[test]
    fn aws_documentation_example() {
        let mut creds = Credentials::default();
        creds.insert(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let mut h = HeaderMap::new();
        h.insert(
            "host",
            HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
        );
        h.insert("range", HeaderValue::from_static("bytes=0-9"));
        h.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static(EMPTY_SHA256),
        );
        h.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        h.insert(
            "authorization",
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
                 SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,\
                 Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            ),
        );
        let req = SignedRequest {
            method: "GET",
            path: "/test.txt",
            raw_query: None,
            headers: &h,
            raw_path: "/test.txt",
            host_bucket: None,
        };
        let now = parse_amz_date("20130524T000000Z").expect("date");
        let ctx = authenticate(&req, &creds, now).expect("documented signature must verify");
        assert_eq!(ctx.access_key, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(
            authenticate(&req, &creds, now + 3600).err(),
            Some(S3Error::time_skewed())
        );

        let mut bad = h.clone();
        bad.insert("range", HeaderValue::from_static("bytes=0-10"));
        let req = SignedRequest {
            method: "GET",
            path: "/test.txt",
            raw_query: None,
            headers: &bad,
            raw_path: "/test.txt",
            host_bucket: None,
        };
        assert_eq!(
            authenticate(&req, &creds, now).err(),
            Some(S3Error::signature_mismatch())
        );
    }

    /// The presigned-URL example from the AWS documentation.
    #[test]
    fn aws_presigned_example() {
        let mut creds = Credentials::default();
        creds.insert(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let mut h = HeaderMap::new();
        h.insert(
            "host",
            HeaderValue::from_static("examplebucket.s3.amazonaws.com"),
        );
        let q = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        let req = SignedRequest {
            method: "GET",
            path: "/test.txt",
            raw_query: Some(q),
            headers: &h,
            raw_path: "/test.txt",
            host_bucket: None,
        };
        let t = parse_amz_date("20130524T000000Z").expect("date");
        authenticate(&req, &creds, t + 60).expect("documented presigned URL must verify");
        assert_eq!(
            authenticate(&req, &creds, t + 86_401).err(),
            Some(S3Error::expired())
        );
    }

    /// The streaming (aws-chunked) example from the AWS documentation:
    /// the seed signature and the first chunk's signature.
    #[test]
    fn aws_streaming_example() {
        let mut creds = Credentials::default();
        creds.insert(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("s3.amazonaws.com"));
        h.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        h.insert(
            "x-amz-storage-class",
            HeaderValue::from_static("REDUCED_REDUNDANCY"),
        );
        h.insert(
            "x-amz-content-sha256",
            HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        );
        h.insert("content-encoding", HeaderValue::from_static("aws-chunked"));
        h.insert(
            "x-amz-decoded-content-length",
            HeaderValue::from_static("66560"),
        );
        h.insert("content-length", HeaderValue::from_static("66824"));
        h.insert(
            "authorization",
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
                 SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,\
                 Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
            ),
        );
        let req = SignedRequest {
            method: "PUT",
            path: "/examplebucket/chunkObject.txt",
            raw_query: None,
            headers: &h,
            raw_path: "/examplebucket/chunkObject.txt",
            host_bucket: None,
        };
        let now = parse_amz_date("20130524T000000Z").expect("date");
        let mut ctx = authenticate(&req, &creds, now).expect("seed signature must verify");
        assert_eq!(ctx.payload, Payload::StreamingSigned { trailer: false });
        ctx.signer
            .verify_chunk(
                &[b'a'; 65536],
                "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
            )
            .expect("first chunk signature");
        ctx.signer
            .verify_chunk(
                &[b'a'; 1024],
                "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
            )
            .expect("second chunk signature");
        ctx.signer
            .verify_chunk(
                b"",
                "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
            )
            .expect("final chunk signature");
    }
}
