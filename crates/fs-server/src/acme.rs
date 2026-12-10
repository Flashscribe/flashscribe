//! Automatic certificates over ACME (RFC 8555), e.g. from Let's Encrypt.
//!
//! With `--acme-domain`, the server answers HTTP-01 challenges on a small
//! HTTP listener (`--acme-http`, default `:80`), obtains a certificate for
//! the domains, and writes it to the certs directory as `public.crt` and
//! `private.key`, where the TLS layer picks it up without a restart. It is
//! renewed when less than 30 days remain. Until the first certificate
//! arrives the server presents a temporary self-signed one.
//!
//! The account key (ES256) is kept in `<certs>/acme/account.key`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Let's Encrypt's production directory.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Renew when less than this remains.
const RENEW_BEFORE: Duration = Duration::from_secs(30 * 86_400);

/// ACME settings.
#[derive(Debug, Clone)]
pub struct AcmeOpts {
    /// DNS names for the certificate.
    pub domains: Vec<String>,
    /// Contact email (optional).
    pub email: Option<String>,
    /// Directory URL.
    pub directory: String,
    /// Listen address for HTTP-01 challenges.
    pub http_address: String,
    /// Extra CA to trust for the ACME server (test CAs).
    pub ca_file: Option<String>,
}

/// Pending HTTP-01 answers: token -> key authorization.
pub type Challenges = Arc<RwLock<HashMap<String, String>>>;

/// An ACME account session.
struct Client {
    agent: ureq::Agent,
    key: EcdsaKeyPair,
    rng: SystemRandom,
    jwk: Value,
    kid: Option<String>,
    nonce: Option<String>,
    new_nonce: String,
    new_account: String,
    new_order: String,
}

/// A response: status, `Location`, `Replay-Nonce`, body.
struct Reply {
    status: u16,
    location: Option<String>,
    body: String,
}

fn agent(ca_file: Option<&str>) -> Result<ureq::Agent, String> {
    fs_client::agent(ca_file)
}

impl Client {
    fn new(opts: &AcmeOpts, account_key: &[u8]) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, account_key, &rng)
            .map_err(|e| format!("account key: {e}"))?;
        let public = key.public_key().as_ref();
        if public.len() != 65 {
            return Err("account key: unexpected public key".into());
        }
        let jwk = json!({
            "crv": "P-256",
            "kty": "EC",
            "x": B64U.encode(&public[1..33]),
            "y": B64U.encode(&public[33..65]),
        });
        let agent = agent(opts.ca_file.as_deref())?;
        let dir: Value = agent
            .get(&opts.directory)
            .call()
            .map_err(|e| format!("ACME directory {}: {e}", opts.directory))?
            .into_string()
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .ok_or("ACME directory: not JSON")?;
        let url = |k: &str| {
            dir[k]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| format!("ACME directory has no {k}"))
        };
        Ok(Self {
            agent,
            key,
            rng,
            jwk,
            kid: None,
            nonce: None,
            new_nonce: url("newNonce")?,
            new_account: url("newAccount")?,
            new_order: url("newOrder")?,
        })
    }

    /// The JWK thumbprint (RFC 7638) for key authorizations.
    fn thumbprint(&self) -> String {
        // Members in lexicographic order, no whitespace.
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            self.jwk["x"].as_str().unwrap_or(""),
            self.jwk["y"].as_str().unwrap_or("")
        );
        B64U.encode(Sha256::digest(canonical.as_bytes()))
    }

    fn nonce(&mut self) -> Result<String, String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let r = self
            .agent
            .head(&self.new_nonce)
            .call()
            .map_err(|e| format!("ACME nonce: {e}"))?;
        r.header("replay-nonce")
            .map(str::to_string)
            .ok_or_else(|| "ACME server sent no nonce".into())
    }

    /// A signed POST (`payload: None` is POST-as-GET).
    fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Reply, String> {
        for attempt in 0..3 {
            let mut protected = json!({"alg": "ES256", "nonce": self.nonce()?, "url": url});
            match &self.kid {
                Some(k) => protected["kid"] = k.clone().into(),
                None => protected["jwk"] = self.jwk.clone(),
            }
            let p64 = B64U.encode(protected.to_string());
            let b64 = payload.map_or(String::new(), |v| B64U.encode(v.to_string()));
            let sig = self
                .key
                .sign(&self.rng, format!("{p64}.{b64}").as_bytes())
                .map_err(|e| format!("sign: {e}"))?;
            let body = json!({"protected": p64, "payload": b64, "signature": B64U.encode(sig)});
            let resp = match self
                .agent
                .post(url)
                .set("content-type", "application/jose+json")
                .send_string(&body.to_string())
            {
                Ok(r) | Err(ureq::Error::Status(_, r)) => r,
                Err(e) => return Err(format!("ACME {url}: {e}")),
            };
            self.nonce = resp.header("replay-nonce").map(str::to_string);
            let status = resp.status();
            let location = resp.header("location").map(str::to_string);
            let text = resp.into_string().map_err(|e| e.to_string())?;
            if status >= 400 {
                let err: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                if err["type"].as_str() == Some("urn:ietf:params:acme:error:badNonce")
                    && attempt < 2
                {
                    continue;
                }
                return Err(format!(
                    "ACME {url}: {status} {}",
                    err["detail"].as_str().unwrap_or(&text)
                ));
            }
            return Ok(Reply {
                status,
                location,
                body: text,
            });
        }
        Err(format!("ACME {url}: repeated bad nonces"))
    }

    fn post_json(&mut self, url: &str, payload: Option<&Value>) -> Result<(Value, Reply), String> {
        let r = self.post(url, payload)?;
        let v = serde_json::from_str(&r.body).map_err(|e| format!("ACME {url}: {e}"))?;
        Ok((v, r))
    }

    fn account(&mut self, email: Option<&str>) -> Result<(), String> {
        let mut req = json!({"termsOfServiceAgreed": true});
        if let Some(e) = email {
            req["contact"] = json!([format!("mailto:{e}")]);
        }
        let url = self.new_account.clone();
        let r = self.post(&url, Some(&req))?;
        if !(r.status == 200 || r.status == 201) {
            return Err(format!("ACME account: status {}", r.status));
        }
        self.kid = Some(r.location.ok_or("ACME account: no Location")?);
        Ok(())
    }

    /// Polls `url` (POST-as-GET) until its status leaves `pending`/`processing`.
    fn poll(&mut self, url: &str, sleep: Duration) -> Result<Value, String> {
        for _ in 0..60 {
            let (v, _) = self.post_json(url, None)?;
            match v["status"].as_str() {
                Some("pending" | "processing") => std::thread::sleep(sleep),
                _ => return Ok(v),
            }
        }
        Err(format!("ACME {url}: still pending"))
    }
}

/// Loads or creates the account key (PKCS#8 DER).
fn account_key(dir: &Path) -> Result<Vec<u8>, String> {
    let p = dir.join("acme").join("account.key");
    if let Ok(k) = std::fs::read(&p) {
        return Ok(k);
    }
    let k = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .map_err(|e| format!("account key: {e}"))?;
    write_private(&p, k.as_ref())?;
    Ok(k.as_ref().to_vec())
}

fn write_private(p: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Obtains a certificate: `(chain PEM, key PEM)`.
pub fn obtain(
    opts: &AcmeOpts,
    certs: &Path,
    challenges: &Challenges,
    poll: Duration,
) -> Result<(String, String), String> {
    let mut c = Client::new(opts, &account_key(certs)?)?;
    c.account(opts.email.as_deref())?;
    let ids: Vec<Value> = opts
        .domains
        .iter()
        .map(|d| json!({"type": "dns", "value": d}))
        .collect();
    let url = c.new_order.clone();
    let (order, r) = c.post_json(&url, Some(&json!({"identifiers": ids})))?;
    let order_url = r.location.ok_or("ACME order: no Location")?;
    let thumb = c.thumbprint();
    let mut tokens = Vec::new();
    for a in order["authorizations"].as_array().into_iter().flatten() {
        let a = a
            .as_str()
            .ok_or("ACME order: bad authorization")?
            .to_string();
        let (authz, _) = c.post_json(&a, None)?;
        if authz["status"].as_str() == Some("valid") {
            continue;
        }
        let ch = authz["challenges"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| x["type"].as_str() == Some("http-01"))
            .ok_or_else(|| {
                format!(
                    "ACME: no http-01 challenge for {}",
                    authz["identifier"]["value"]
                )
            })?;
        let token = ch["token"].as_str().ok_or("ACME challenge: no token")?;
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("ACME challenge: invalid token".into());
        }
        challenges
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(token.to_string(), format!("{token}.{thumb}"));
        tokens.push(token.to_string());
        let ch_url = ch["url"]
            .as_str()
            .ok_or("ACME challenge: no url")?
            .to_string();
        c.post(&ch_url, Some(&json!({})))?;
        let done = c.poll(&a, poll)?;
        if done["status"].as_str() != Some("valid") {
            return Err(format!(
                "ACME: validation of {} failed: {}",
                done["identifier"]["value"], done["challenges"]
            ));
        }
    }
    let result = finish(&mut c, opts, &order, &order_url, poll);
    let mut g = challenges
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for t in tokens {
        g.remove(&t);
    }
    result
}

fn finish(
    c: &mut Client,
    opts: &AcmeOpts,
    order: &Value,
    order_url: &str,
    poll: Duration,
) -> Result<(String, String), String> {
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(opts.domains.clone()).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
    let fin = order["finalize"]
        .as_str()
        .ok_or("ACME order: no finalize")?;
    c.post(fin, Some(&json!({"csr": B64U.encode(csr.der())})))?;
    let done = c.poll(order_url, poll)?;
    if done["status"].as_str() != Some("valid") {
        return Err(format!("ACME order not valid: {}", done["status"]));
    }
    let cert_url = done["certificate"]
        .as_str()
        .ok_or("ACME order: no certificate")?;
    let r = c.post(cert_url, None)?;
    if !r.body.contains("-----BEGIN CERTIFICATE-----") {
        return Err("ACME: the certificate download is not PEM".into());
    }
    Ok((r.body, key.serialize_pem()))
}

/// The `notAfter` of the first certificate in a PEM chain, in seconds since
/// the epoch.
pub fn not_after(pem: &str) -> Option<u64> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;
    let der = CertificateDer::pem_slice_iter(pem.as_bytes())
        .next()?
        .ok()?;
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version?,
    // serial, signature, issuer, validity SEQUENCE { notBefore, notAfter } ...
    let (_, cert, _) = der_item(&der)?;
    let (_, tbs, _) = der_item(cert)?;
    let mut rest = tbs;
    let mut fields = Vec::new();
    while !rest.is_empty() && fields.len() < 6 {
        let (tag, body, next) = der_item(rest)?;
        fields.push((tag, body));
        rest = next;
    }
    let skip = usize::from(fields.first()?.0 == 0xa0);
    let (_, validity) = fields.get(skip + 3)?;
    let (_, _, after) = der_item(validity)?;
    let (tag, t, _) = der_item(after)?;
    parse_time(tag, std::str::from_utf8(t).ok()?)
}

/// One DER item: `(tag, contents, rest)`.
fn der_item(d: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *d.first()?;
    let first = *d.get(1)?;
    let (len, hdr) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for b in d.get(2..2 + n)? {
            len = (len << 8) | usize::from(*b);
        }
        (len, 2 + n)
    };
    let body = d.get(hdr..hdr + len)?;
    Some((tag, body, &d[hdr + len..]))
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
fn parse_time(tag: u8, s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    let (y, rest) = match tag {
        0x17 => {
            let yy: i64 = s.get(..2)?.parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, s.get(2..)?)
        }
        0x18 => (s.get(..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let n = |i: usize| -> Option<i64> { rest.get(i..i + 2)?.parse().ok() };
    let (m, d, hh, mm, ss) = (n(0)?, n(2)?, n(4)?, n(6)?, n(8)?);
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss).ok()
}

/// Whether the certificate in `dir` should be (re)issued.
fn needs_certificate(dir: &Path, domains: &[String]) -> bool {
    let Ok(pem) = std::fs::read_to_string(dir.join(crate::tls::CERT)) else {
        return true;
    };
    // A certificate for other names (or the temporary one) is replaced.
    let state = std::fs::read_to_string(dir.join("acme").join("domains")).unwrap_or_default();
    if state.trim() != domains.join(",") {
        return true;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    not_after(&pem).is_none_or(|t| t < now + RENEW_BEFORE.as_secs())
}

/// Prepares the certs directory so TLS can start: a temporary self-signed
/// certificate when none is there yet.
pub fn prepare(dir: &Path, domains: &[String]) -> Result<(), String> {
    if !dir.join(crate::tls::CERT).exists() {
        crate::tls::generate(dir, domains)?;
    }
    Ok(())
}

/// Serves HTTP-01 challenge answers.
pub async fn serve_challenges(address: String, challenges: Challenges) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind(&address)
        .await
        .map_err(|e| format!("ACME challenge listener {address}: {e}"))?;
    eprintln!("acme: answering HTTP-01 challenges on {address}");
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            let challenges = challenges.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut n = 0;
                while n < buf.len() {
                    match tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf[n..])).await
                    {
                        Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                        Ok(Ok(k)) => n += k,
                    }
                    if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let answer = path
                    .strip_prefix("/.well-known/acme-challenge/")
                    .and_then(|t| {
                        challenges
                            .read()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(t)
                            .cloned()
                    });
                let resp = match answer {
                    Some(a) => format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{a}",
                        a.len()
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .into()
                    }
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(())
}

/// Obtains and renews the certificate forever.
pub async fn maintain(opts: AcmeOpts, dir: PathBuf, challenges: Challenges) {
    loop {
        let (o, d, ch) = (opts.clone(), dir.clone(), challenges.clone());
        let wait = match tokio::task::spawn_blocking(move || -> Result<bool, String> {
            if !needs_certificate(&d, &o.domains) {
                return Ok(false);
            }
            let (chain, key) = obtain(&o, &d, &ch, Duration::from_secs(2))?;
            // Key first: the reloader reads both once the certificate changes.
            write_private(&d.join(crate::tls::KEY), key.as_bytes())?;
            let cert = d.join(crate::tls::CERT);
            let tmp = cert.with_extension("tmp");
            std::fs::write(&tmp, chain).map_err(|e| format!("{}: {e}", tmp.display()))?;
            std::fs::rename(&tmp, &cert).map_err(|e| format!("{}: {e}", cert.display()))?;
            std::fs::write(d.join("acme").join("domains"), o.domains.join(","))
                .map_err(|e| e.to_string())?;
            Ok(true)
        })
        .await
        {
            Ok(Ok(true)) => {
                eprintln!("acme: certificate issued for {}", opts.domains.join(", "));
                Duration::from_secs(12 * 3600)
            }
            Ok(Ok(false)) => Duration::from_secs(12 * 3600),
            Ok(Err(e)) => {
                eprintln!("acme: {e}; retrying in an hour");
                Duration::from_secs(3600)
            }
            Err(e) => {
                eprintln!("acme: {e}");
                Duration::from_secs(3600)
            }
        };
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    use super::*;

    #[derive(Default)]
    struct Ca {
        jwk: Option<Value>,
        nonces: u64,
        validated: bool,
        finalized: bool,
        challenge_port: u16,
        base: String,
    }

    /// Verifies a JWS and returns its payload (`Null` for POST-as-GET).
    fn verify(ca: &mut Ca, body: &str) -> Value {
        let jws: Value = serde_json::from_str(body).expect("jws");
        let p64 = jws["protected"].as_str().expect("protected");
        let b64 = jws["payload"].as_str().expect("payload");
        let protected: Value =
            serde_json::from_slice(&B64U.decode(p64).expect("b64")).expect("protected json");
        assert_eq!(protected["alg"], "ES256");
        assert!(
            protected["nonce"]
                .as_str()
                .is_some_and(|n| n.starts_with("n"))
        );
        if let Some(j) = protected.get("jwk") {
            ca.jwk = Some(j.clone());
        } else {
            assert_eq!(protected["kid"], format!("{}/acct/1", ca.base));
        }
        let jwk = ca.jwk.clone().expect("jwk");
        let mut public = vec![4u8];
        public.extend(B64U.decode(jwk["x"].as_str().expect("x")).expect("x"));
        public.extend(B64U.decode(jwk["y"].as_str().expect("y")).expect("y"));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public)
            .verify(
                format!("{p64}.{b64}").as_bytes(),
                &B64U
                    .decode(jws["signature"].as_str().expect("sig"))
                    .expect("sig"),
            )
            .expect("signature verifies");
        if b64.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&B64U.decode(b64).expect("payload")).expect("payload json")
        }
    }

    fn handle(
        ca: &Mutex<Ca>,
        method: &str,
        path: &str,
        body: &str,
    ) -> (u16, Vec<(String, String)>, String) {
        let mut ca = ca.lock().expect("ca");
        ca.nonces += 1;
        let mut h = vec![("replay-nonce".to_string(), format!("n{}", ca.nonces))];
        let base = ca.base.clone();
        let j = |v: Value| v.to_string();
        let r = match (method, path) {
            ("GET", "/dir") => j(json!({
                "newNonce": format!("{base}/nonce"),
                "newAccount": format!("{base}/acct"),
                "newOrder": format!("{base}/order"),
            })),
            ("HEAD", "/nonce") => String::new(),
            ("POST", "/acct") => {
                let p = verify(&mut ca, body);
                assert_eq!(p["termsOfServiceAgreed"], true);
                assert_eq!(p["contact"][0], "mailto:ops@example.com");
                h.push(("location".into(), format!("{base}/acct/1")));
                return (201, h, "{}".into());
            }
            ("POST", "/order") => {
                let p = verify(&mut ca, body);
                assert_eq!(p["identifiers"][0]["value"], "s3.example.com");
                h.push(("location".into(), format!("{base}/order/1")));
                return (
                    201,
                    h,
                    j(
                        json!({"status": "pending", "authorizations": [format!("{base}/authz/1")],
                             "finalize": format!("{base}/finalize")}),
                    ),
                );
            }
            ("POST", "/authz/1") => {
                assert!(verify(&mut ca, body).is_null());
                let status = if ca.validated { "valid" } else { "pending" };
                j(
                    json!({"status": status, "identifier": {"type": "dns", "value": "s3.example.com"},
                         "challenges": [{"type": "dns-01", "url": format!("{base}/x"), "token": "nope"},
                                        {"type": "http-01", "url": format!("{base}/chal/1"), "token": "tok_123-abc"}]}),
                )
            }
            ("POST", "/chal/1") => {
                assert_eq!(verify(&mut ca, body), json!({}));
                // Validate like a CA: fetch the answer over HTTP.
                let mut s = std::net::TcpStream::connect(("127.0.0.1", ca.challenge_port))
                    .expect("connect");
                s.write_all(b"GET /.well-known/acme-challenge/tok_123-abc HTTP/1.1\r\nhost: s3.example.com\r\n\r\n")
                    .expect("write");
                let mut got = String::new();
                s.read_to_string(&mut got).expect("read");
                let jwk = ca.jwk.clone().expect("jwk");
                let thumb = B64U.encode(Sha256::digest(
                    format!(
                        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
                        jwk["x"].as_str().expect("x"),
                        jwk["y"].as_str().expect("y")
                    )
                    .as_bytes(),
                ));
                assert!(
                    got.ends_with(&format!("\r\n\r\ntok_123-abc.{thumb}")),
                    "{got}"
                );
                ca.validated = true;
                j(json!({"status": "valid"}))
            }
            ("POST", "/finalize") => {
                let p = verify(&mut ca, body);
                assert!(p["csr"].as_str().is_some_and(|c| c.len() > 100));
                ca.finalized = true;
                j(json!({"status": "processing"}))
            }
            ("POST", "/order/1") => {
                verify(&mut ca, body);
                j(
                    json!({"status": if ca.finalized { "valid" } else { "processing" },
                         "certificate": format!("{base}/cert")}),
                )
            }
            ("POST", "/cert") => {
                verify(&mut ca, body);
                let key = rcgen::KeyPair::generate().expect("key");
                let mut p =
                    rcgen::CertificateParams::new(vec!["s3.example.com".into()]).expect("params");
                p.not_after = rcgen::date_time_ymd(2031, 6, 15);
                p.self_signed(&key).expect("cert").pem()
            }
            _ => return (404, h, String::new()),
        };
        (200, h, r)
    }

    fn fake_ca(ca: Arc<Mutex<Ca>>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let base = format!("http://{}", l.local_addr().expect("addr"));
        ca.lock().expect("ca").base = base.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let mut r = BufReader::new(s.try_clone().expect("clone"));
                let mut line = String::new();
                if r.read_line(&mut line).is_err() {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let (method, path) = (
                    parts.next().unwrap_or("").to_string(),
                    parts.next().unwrap_or("").to_string(),
                );
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).expect("header");
                    let h = h.trim_end();
                    if h.is_empty() {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length: ") {
                        len = v.parse().expect("len");
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).expect("body");
                let (status, headers, out) =
                    handle(&ca, &method, &path, &String::from_utf8_lossy(&body));
                let mut resp = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n",
                    out.len()
                );
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                resp.push_str(&out);
                let _ = s.write_all(resp.as_bytes());
            }
        });
        base
    }

    #[test]
    fn issues_through_http01() {
        let ca = Arc::new(Mutex::new(Ca::default()));
        let base = fake_ca(ca.clone());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let challenges: Challenges = Arc::default();
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr").port()
        };
        rt.block_on(serve_challenges(
            format!("127.0.0.1:{port}"),
            challenges.clone(),
        ))
        .expect("listener");
        ca.lock().expect("ca").challenge_port = port;
        let dir = std::env::temp_dir().join(format!("fs-acme-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let opts = AcmeOpts {
            domains: vec!["s3.example.com".into()],
            email: Some("ops@example.com".into()),
            directory: format!("{base}/dir"),
            http_address: String::new(),
            ca_file: None,
        };
        let (chain, key) =
            obtain(&opts, &dir, &challenges, Duration::from_millis(10)).expect("obtain");
        assert!(key.contains("PRIVATE KEY"));
        assert_eq!(not_after(&chain), Some(1_939_248_000), "2031-06-15");
        assert!(
            challenges.read().expect("lock").is_empty(),
            "answers removed"
        );
        assert!(dir.join("acme/account.key").exists());
        // The temporary certificate does not count as issued.
        prepare(&dir, &opts.domains).expect("prepare");
        assert!(needs_certificate(&dir, &opts.domains));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_der_times() {
        assert_eq!(parse_time(0x17, "260102030405Z"), Some(1_767_323_045));
        assert_eq!(parse_time(0x18, "20260102030405Z"), Some(1_767_323_045));
        assert_eq!(parse_time(0x17, "bad"), None);
    }
}
