//! Key management for SSE-KMS (and SSE-S3): data keys wrapped by a key
//! management service.
//!
//! Each encrypted version gets a fresh 256-bit data-encryption key (DEK),
//! wrapped by a named KMS key; the wrapped DEK is stored in the version's
//! record. The DEK, with the bucket and object name, derives the key that
//! seals the version's object key (see `sse`), so the KMS sees one call per
//! write and nothing of the content, and rotating a KMS key only rewraps a
//! DEK (no data is rewritten).
//!
//! Backends:
//! - `builtin`: keys derived from the server's secret key
//!   (`FLASHSCRIBE_KMS_SECRET_KEY`); every key name exists.
//! - `kes`: MinIO's KES (`/v1/key/encrypt|decrypt|create|list`), mutual TLS.
//! - `vault`: HashiCorp Vault's transit engine (token or AppRole).
//! - `aws`: AWS KMS (`Encrypt` / `Decrypt`, SigV4); also LocalStack.
//! - `gcp`: Google Cloud KMS (service-account OAuth).
//! - `azure`: Azure Key Vault (`wrapkey` / `unwrapkey`, RSA-OAEP-256;
//!   client-credentials OAuth).
//!
//! The encryption context (the object's ARN and any client-supplied
//! `x-amz-server-side-encryption-context`) is bound to the wrapped DEK where
//! the service supports it (builtin, KES, AWS, GCP).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use fs_core_io::Clock;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

/// An encryption context (sorted, so its encoding is canonical).
pub type Context = BTreeMap<String, String>;

/// The context's canonical bytes.
pub fn context_bytes(ctx: &Context) -> Vec<u8> {
    serde_json::to_vec(ctx).unwrap_or_default()
}

/// A key management service.
pub trait Kms: Send + Sync + std::fmt::Debug {
    /// `builtin`, `kes`, `vault`, `aws`, `gcp` or `azure`.
    fn kind(&self) -> &'static str;
    /// Where it is (for status).
    fn endpoint(&self) -> String;
    /// The key SSE-S3 uses, and SSE-KMS when no key is named.
    fn default_key(&self) -> &str;
    /// Wraps a data key under KMS key `key`.
    fn wrap(&self, key: &str, plain: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, String>;
    /// Unwraps a data key.
    fn unwrap(&self, key: &str, wrapped: &[u8], ctx: &Context) -> Result<[u8; 32], String>;
    /// Creates a key.
    fn create_key(&self, key: &str) -> Result<(), String>;
    /// Key names starting with `prefix`.
    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String>;
}

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

fn key32(v: &[u8]) -> Result<[u8; 32], String> {
    v.try_into()
        .map_err(|_| format!("the KMS returned a {}-byte key (32 expected)", v.len()))
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The service's own message from an error response.
fn http_error(what: &str, e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, r) => {
            let body = r.into_string().unwrap_or_default();
            let msg = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v["message"]
                        .as_str()
                        .or_else(|| v["error"]["message"].as_str())
                        .or_else(|| v["errors"][0].as_str())
                        .or_else(|| v["Message"].as_str())
                        .or_else(|| v["error_description"].as_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| body.chars().take(300).collect());
            format!("{what}: HTTP {code}: {msg}")
        }
        e => format!("{what}: {e}"),
    }
}

fn json_body(r: Result<ureq::Response, ureq::Error>, what: &str) -> Result<Value, String> {
    let text = r
        .map_err(|e| http_error(what, e))?
        .into_string()
        .map_err(err)?;
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| format!("{what}: {e}"))
}

fn b64(v: &Value, what: &str) -> Result<Vec<u8>, String> {
    B64.decode(
        v.as_str()
            .ok_or_else(|| format!("{what}: missing in the response"))?,
    )
    .map_err(|e| format!("{what}: {e}"))
}

/// Runs a blocking call without stalling the async runtime's other tasks.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

// --- the handle the service uses --------------------------------------------

/// A KMS with a cache of unwrapped data keys.
pub struct KmsHandle {
    kms: Arc<dyn Kms>,
    cache: Mutex<HashMap<Vec<u8>, [u8; 32]>>,
}

impl std::fmt::Debug for KmsHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KmsHandle({})", self.kms.kind())
    }
}

/// Unwrapped keys kept.
const CACHE: usize = 10_000;

impl KmsHandle {
    /// Wraps `kms`.
    pub fn new(kms: Arc<dyn Kms>) -> Arc<Self> {
        Arc::new(Self {
            kms,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// The service.
    pub fn kms(&self) -> &dyn Kms {
        &*self.kms
    }

    fn cache_key(key: &str, wrapped: &[u8], ctx: &Context) -> Vec<u8> {
        let mut k = hmac256(key.as_bytes(), wrapped).to_vec();
        k.extend(hmac256(b"ctx", &context_bytes(ctx)));
        k
    }

    /// Wraps a data key.
    pub fn wrap(&self, key: &str, plain: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, String> {
        let w = blocking(|| self.kms.wrap(key, plain, ctx))?;
        self.remember(Self::cache_key(key, &w, ctx), *plain);
        Ok(w)
    }

    /// Unwraps a data key (cached).
    pub fn unwrap(&self, key: &str, wrapped: &[u8], ctx: &Context) -> Result<[u8; 32], String> {
        let ck = Self::cache_key(key, wrapped, ctx);
        if let Some(k) = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ck)
        {
            return Ok(*k);
        }
        let k = blocking(|| self.kms.unwrap(key, wrapped, ctx))?;
        self.remember(ck, k);
        Ok(k)
    }

    fn remember(&self, ck: Vec<u8>, k: [u8; 32]) {
        let mut c = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if c.len() >= CACHE {
            c.clear();
        }
        c.insert(ck, k);
    }

    /// Creates a key.
    pub fn create_key(&self, key: &str) -> Result<(), String> {
        blocking(|| self.kms.create_key(key))
    }

    /// Key names.
    pub fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        blocking(|| self.kms.list_keys(prefix))
    }

    /// Wraps and unwraps a probe key with `key`: whether it can be used.
    pub fn check(&self, key: &str) -> Result<(), String> {
        let probe = hmac256(b"flashscribe-kms-probe", key.as_bytes());
        let ctx: Context = [("probe".to_string(), "flashscribe".to_string())].into();
        let w = blocking(|| self.kms.wrap(key, &probe, &ctx))?;
        let back = blocking(|| self.kms.unwrap(key, &w, &ctx))?;
        if back == probe {
            Ok(())
        } else {
            Err("the key did not unwrap to the wrapped value".into())
        }
    }
}

/// Shows the kind and endpoint only (never credentials).
macro_rules! debug_kms {
    ($($t:ty),*) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}({})", self.kind(), self.endpoint())
            }
        }
    )*};
}
debug_kms!(Kes, Vault, Aws, Gcp, Azure);

// --- builtin ----------------------------------------------------------------

/// The built-in KMS's default key name when the secret key has none.
pub const BUILTIN_DEFAULT: &str = "flashscribe-default";

/// Keys derived from one secret.
pub struct Builtin {
    master: [u8; 32],
    name: String,
}

impl std::fmt::Debug for Builtin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Builtin({})", self.name)
    }
}

impl Builtin {
    /// From the secret key; `name` is the default key's name.
    pub fn new(name: &str, master: [u8; 32]) -> Self {
        Self {
            master,
            name: name.to_string(),
        }
    }

    fn kek(&self, key: &str) -> [u8; 32] {
        hmac256(&self.master, format!("flashscribe-kms\0{key}").as_bytes())
    }
}

impl Kms for Builtin {
    fn kind(&self) -> &'static str {
        "builtin"
    }

    fn endpoint(&self) -> String {
        "FLASHSCRIBE_KMS_SECRET_KEY".into()
    }

    fn default_key(&self) -> &str {
        &self.name
    }

    fn wrap(&self, key: &str, plain: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, String> {
        let kek = self.kek(key);
        let aad = context_bytes(ctx);
        // A synthetic nonce: it repeats only for the same key and context.
        let mut n = plain.to_vec();
        n.extend(&aad);
        let nonce: [u8; 12] = hmac256(&kek, &n)[..12]
            .try_into()
            .map_err(|_| "nonce".to_string())?;
        let sealed = Aes256Gcm::new((&kek).into())
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| "wrap failed".to_string())?;
        Ok([nonce.as_slice(), &sealed].concat())
    }

    fn unwrap(&self, key: &str, wrapped: &[u8], ctx: &Context) -> Result<[u8; 32], String> {
        if wrapped.len() < 12 {
            return Err("the wrapped key is too short".into());
        }
        let (nonce, sealed) = wrapped.split_at(12);
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| "nonce".to_string())?;
        let plain = Aes256Gcm::new((&self.kek(key)).into())
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: &context_bytes(ctx),
                },
            )
            .map_err(|_| format!("key {key} cannot unwrap this data key"))?;
        key32(&plain)
    }

    fn create_key(&self, _key: &str) -> Result<(), String> {
        Ok(())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        Ok(if self.name.starts_with(prefix) {
            vec![self.name.clone()]
        } else {
            Vec::new()
        })
    }
}

// --- KES --------------------------------------------------------------------

/// MinIO KES.
pub struct Kes {
    endpoints: Vec<String>,
    agent: ureq::Agent,
    default: String,
}

impl Kes {
    /// `endpoints`: comma-separated `https://host:port`; `agent` carries the
    /// client certificate.
    pub fn new(endpoints: &str, agent: ureq::Agent, default_key: &str) -> Result<Self, String> {
        let endpoints: Vec<String> = endpoints
            .split(',')
            .map(|e| e.trim().trim_end_matches('/').to_string())
            .filter(|e| !e.is_empty())
            .collect();
        if endpoints.is_empty() {
            return Err("KES: no endpoint".into());
        }
        Ok(Self {
            endpoints,
            agent,
            default: default_key.to_string(),
        })
    }

    /// Tries each endpoint while they cannot be reached.
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<String, String> {
        let mut last = String::new();
        for ep in &self.endpoints {
            let req = self
                .agent
                .request(method, &format!("{ep}{path}"))
                .set("content-type", "application/json");
            let r = match body {
                Some(b) => req.send_string(&b.to_string()),
                None => req.call(),
            };
            match r {
                Ok(r) => return r.into_string().map_err(err),
                Err(e @ ureq::Error::Status(..)) => return Err(http_error("KES", e)),
                Err(e) => last = http_error(&format!("KES {ep}"), e),
            }
        }
        Err(last)
    }

    fn json(&self, path: &str, body: &Value) -> Result<Value, String> {
        let t = self.call("POST", path, Some(body))?;
        serde_json::from_str(&t).map_err(|e| format!("KES: {e}"))
    }
}

fn path_seg(s: &str) -> String {
    crate::encode::uri_encode(s, true)
}

impl Kms for Kes {
    fn kind(&self) -> &'static str {
        "kes"
    }

    fn endpoint(&self) -> String {
        self.endpoints.join(",")
    }

    fn default_key(&self) -> &str {
        &self.default
    }

    fn wrap(&self, key: &str, plain: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, String> {
        let r = self.json(
            &format!("/v1/key/encrypt/{}", path_seg(key)),
            &json!({"plaintext": B64.encode(plain), "context": B64.encode(context_bytes(ctx))}),
        )?;
        b64(&r["ciphertext"], "KES ciphertext")
    }

    fn unwrap(&self, key: &str, wrapped: &[u8], ctx: &Context) -> Result<[u8; 32], String> {
        let r = self.json(
            &format!("/v1/key/decrypt/{}", path_seg(key)),
            &json!({"ciphertext": B64.encode(wrapped), "context": B64.encode(context_bytes(ctx))}),
        )?;
        key32(&b64(&r["plaintext"], "KES plaintext")?)
    }

    fn create_key(&self, key: &str) -> Result<(), String> {
        self.call("POST", &format!("/v1/key/create/{}", path_seg(key)), None)
            .map(|_| ())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let t = self.call("GET", &format!("/v1/key/list/{}*", path_seg(prefix)), None)?;
        let mut out = Vec::new();
        // NDJSON of {"name": ...}, or one object with "names".
        if let Ok(v) = serde_json::from_str::<Value>(&t)
            && let Some(a) = v["names"].as_array()
        {
            out.extend(a.iter().filter_map(Value::as_str).map(str::to_string));
        } else {
            for l in t.lines().filter(|l| !l.trim().is_empty()) {
                let v: Value = serde_json::from_str(l).map_err(|e| format!("KES list: {e}"))?;
                if let Some(e) = v["error"].as_str().filter(|e| !e.is_empty()) {
                    return Err(format!("KES list: {e}"));
                }
                if let Some(n) = v["name"].as_str() {
                    out.push(n.to_string());
                }
            }
        }
        out.retain(|n| n.starts_with(prefix));
        out.sort();
        Ok(out)
    }
}

// --- Vault transit ----------------------------------------------------------

/// How to log in to Vault.
#[derive(Debug, Clone)]
pub enum VaultAuth {
    /// A token.
    Token(String),
    /// AppRole (`role_id`, `secret_id`), at `auth/approle`.
    AppRole(String, String),
}

/// HashiCorp Vault's transit secrets engine.
pub struct Vault {
    endpoint: String,
    mount: String,
    namespace: String,
    auth: VaultAuth,
    agent: ureq::Agent,
    default: String,
    clock: Arc<dyn Clock>,
    token: Mutex<Option<(String, u64)>>,
    /// Keys known to exist (transit's encrypt would create a missing one).
    known: Mutex<HashSet<String>>,
}

impl Vault {
    /// A client.
    pub fn new(
        endpoint: &str,
        mount: &str,
        namespace: &str,
        auth: VaultAuth,
        agent: ureq::Agent,
        default_key: &str,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            mount: mount.trim_matches('/').to_string(),
            namespace: namespace.to_string(),
            auth,
            agent,
            default: default_key.to_string(),
            clock,
            token: Mutex::new(None),
            known: Mutex::new(HashSet::new()),
        }
    }

    /// Refuses a key that does not exist, rather than letting transit's
    /// encrypt create it (a misspelled key name must fail, as on KES).
    fn check_exists(&self, key: &str) -> Result<(), String> {
        let lock = || {
            self.known
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if lock().contains(key) {
            return Ok(());
        }
        match self.call("GET", &format!("keys/{}", path_seg(key)), None) {
            Ok(_) => {
                lock().insert(key.to_string());
                Ok(())
            }
            Err(e) if e.contains("HTTP 404") => Err(format!("Vault: key {key} does not exist")),
            Err(e) => Err(e),
        }
    }

    fn now_s(&self) -> u64 {
        u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0)
    }

    fn token(&self) -> Result<String, String> {
        let (role, secret) = match &self.auth {
            VaultAuth::Token(t) => return Ok(t.clone()),
            VaultAuth::AppRole(r, s) => (r, s),
        };
        let now = self.now_s();
        let mut t = self
            .token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((tok, exp)) = t.as_ref()
            && now + 30 < *exp
        {
            return Ok(tok.clone());
        }
        let mut req = self
            .agent
            .post(&format!("{}/v1/auth/approle/login", self.endpoint));
        if !self.namespace.is_empty() {
            req = req.set("x-vault-namespace", &self.namespace);
        }
        let r = json_body(
            req.send_string(&json!({"role_id": role, "secret_id": secret}).to_string()),
            "Vault login",
        )?;
        let tok = r["auth"]["client_token"]
            .as_str()
            .ok_or("Vault login: no client_token")?
            .to_string();
        let ttl = r["auth"]["lease_duration"].as_u64().unwrap_or(300);
        *t = Some((tok.clone(), now + ttl));
        Ok(tok)
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let mut req = self
            .agent
            .request(
                method,
                &format!("{}/v1/{}/{path}", self.endpoint, self.mount),
            )
            .set("x-vault-token", &self.token()?);
        if !self.namespace.is_empty() {
            req = req.set("x-vault-namespace", &self.namespace);
        }
        let r = match body {
            Some(b) => req
                .set("content-type", "application/json")
                .send_string(&b.to_string()),
            None => req.call(),
        };
        json_body(r, "Vault")
    }
}

impl Kms for Vault {
    fn kind(&self) -> &'static str {
        "vault"
    }

    fn endpoint(&self) -> String {
        format!("{}/v1/{}", self.endpoint, self.mount)
    }

    fn default_key(&self) -> &str {
        &self.default
    }

    fn wrap(&self, key: &str, plain: &[u8; 32], _ctx: &Context) -> Result<Vec<u8>, String> {
        self.check_exists(key)?;
        let r = self.call(
            "POST",
            &format!("encrypt/{}", path_seg(key)),
            Some(&json!({"plaintext": B64.encode(plain)})),
        )?;
        Ok(r["data"]["ciphertext"]
            .as_str()
            .ok_or("Vault: no ciphertext")?
            .as_bytes()
            .to_vec())
    }

    fn unwrap(&self, key: &str, wrapped: &[u8], _ctx: &Context) -> Result<[u8; 32], String> {
        let ct = std::str::from_utf8(wrapped).map_err(|_| "Vault: bad ciphertext".to_string())?;
        let r = self.call(
            "POST",
            &format!("decrypt/{}", path_seg(key)),
            Some(&json!({"ciphertext": ct})),
        )?;
        key32(&b64(&r["data"]["plaintext"], "Vault plaintext")?)
    }

    fn create_key(&self, key: &str) -> Result<(), String> {
        self.call(
            "POST",
            &format!("keys/{}", path_seg(key)),
            Some(&json!({"type": "aes256-gcm96"})),
        )
        .map(|_| ())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let r = match self.call("GET", "keys?list=true", None) {
            Ok(r) => r,
            // No keys yet.
            Err(e) if e.contains("HTTP 404") => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out: Vec<String> = r["data"]["keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        out.retain(|n| n.starts_with(prefix));
        out.sort();
        Ok(out)
    }
}

// --- AWS KMS ----------------------------------------------------------------

/// AWS KMS (or a compatible service such as LocalStack).
pub struct Aws {
    endpoint: String,
    region: String,
    access_key: String,
    secret_key: String,
    session_token: String,
    agent: ureq::Agent,
    default: String,
    clock: Arc<dyn Clock>,
}

impl Aws {
    /// A client; `endpoint` empty for `https://kms.{region}.amazonaws.com`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        endpoint: &str,
        region: &str,
        access_key: &str,
        secret_key: &str,
        session_token: &str,
        agent: ureq::Agent,
        default_key: &str,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let endpoint = if endpoint.is_empty() {
            format!("https://kms.{region}.amazonaws.com")
        } else {
            endpoint.trim_end_matches('/').to_string()
        };
        Self {
            endpoint,
            region: region.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            session_token: session_token.to_string(),
            agent,
            default: default_key.to_string(),
            clock,
        }
    }

    fn call(&self, action: &str, body: &Value) -> Result<Value, String> {
        let body = body.to_string();
        let host = self
            .endpoint
            .split_once("://")
            .map_or(self.endpoint.as_str(), |(_, h)| h)
            .split('/')
            .next()
            .unwrap_or_default();
        let mut extra = vec![
            (
                "content-type".to_string(),
                "application/x-amz-json-1.1".to_string(),
            ),
            ("x-amz-target".to_string(), format!("TrentService.{action}")),
        ];
        if !self.session_token.is_empty() {
            extra.push((
                "x-amz-security-token".to_string(),
                self.session_token.clone(),
            ));
        }
        let now = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0);
        let headers = fs_client::sign::sign_service(
            "kms",
            "POST",
            host,
            "/",
            &[],
            &extra,
            body.as_bytes(),
            &self.access_key,
            &self.secret_key,
            &self.region,
            now,
        );
        let mut req = self.agent.post(&format!("{}/", self.endpoint));
        for (k, v) in &headers {
            if k != "host" {
                req = req.set(k, v);
            }
        }
        json_body(req.send_string(&body), &format!("AWS KMS {action}"))
    }

    /// A key name as AWS takes it: ids, ARNs and `alias/...` as given, other
    /// names as aliases.
    fn key_id(key: &str) -> String {
        let id_like = key.starts_with("arn:")
            || key.starts_with("alias/")
            || (key.len() == 36 && key.chars().filter(|c| *c == '-').count() == 4);
        if id_like {
            key.to_string()
        } else {
            format!("alias/{key}")
        }
    }
}

impl Kms for Aws {
    fn kind(&self) -> &'static str {
        "aws"
    }

    fn endpoint(&self) -> String {
        self.endpoint.clone()
    }

    fn default_key(&self) -> &str {
        &self.default
    }

    fn wrap(&self, key: &str, plain: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, String> {
        let r = self.call(
            "Encrypt",
            &json!({"KeyId": Self::key_id(key), "Plaintext": B64.encode(plain), "EncryptionContext": ctx}),
        )?;
        b64(&r["CiphertextBlob"], "AWS KMS CiphertextBlob")
    }

    fn unwrap(&self, key: &str, wrapped: &[u8], ctx: &Context) -> Result<[u8; 32], String> {
        let r = self.call(
            "Decrypt",
            &json!({"KeyId": Self::key_id(key), "CiphertextBlob": B64.encode(wrapped), "EncryptionContext": ctx}),
        )?;
        key32(&b64(&r["Plaintext"], "AWS KMS Plaintext")?)
    }

    fn create_key(&self, key: &str) -> Result<(), String> {
        let r = self.call(
            "CreateKey",
            &json!({"KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "ENCRYPT_DECRYPT",
                    "Description": format!("flashscribe {key}")}),
        )?;
        let id = r["KeyMetadata"]["KeyId"]
            .as_str()
            .ok_or("AWS KMS CreateKey: no KeyId")?;
        self.call(
            "CreateAlias",
            &json!({"AliasName": Self::key_id(key), "TargetKeyId": id}),
        )
        .map(|_| ())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut body = json!({"Limit": 100});
            if let Some(m) = &marker {
                body["Marker"] = json!(m);
            }
            let r = self.call("ListAliases", &body)?;
            for a in r["Aliases"].as_array().cloned().unwrap_or_default() {
                if let Some(n) = a["AliasName"]
                    .as_str()
                    .and_then(|n| n.strip_prefix("alias/"))
                    && !n.starts_with("aws/")
                    && n.starts_with(prefix)
                {
                    out.push(n.to_string());
                }
            }
            match r["NextMarker"].as_str() {
                Some(m) if r["Truncated"].as_bool() == Some(true) => marker = Some(m.to_string()),
                _ => break,
            }
        }
        out.sort();
        Ok(out)
    }
}

// --- Google Cloud KMS -------------------------------------------------------

/// Google Cloud KMS.
pub struct Gcp {
    endpoint: String,
    key_ring: String,
    credentials: String,
    agent: ureq::Agent,
    default: String,
    clock: Arc<dyn Clock>,
    token: Mutex<Option<(String, u64)>>,
}

impl Gcp {
    /// A client: `key_ring` is `projects/P/locations/L/keyRings/R`;
    /// `credentials` a service-account JSON key (empty: no authentication,
    /// for emulators).
    pub fn new(
        endpoint: &str,
        key_ring: &str,
        credentials: &str,
        agent: ureq::Agent,
        default_key: &str,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let endpoint = if endpoint.is_empty() {
            "https://cloudkms.googleapis.com".to_string()
        } else {
            endpoint.trim_end_matches('/').to_string()
        };
        Self {
            endpoint,
            key_ring: key_ring.trim_matches('/').to_string(),
            credentials: credentials.to_string(),
            agent,
            default: default_key.to_string(),
            clock,
            token: Mutex::new(None),
        }
    }

    fn token(&self) -> Result<Option<String>, String> {
        if self.credentials.trim().is_empty() {
            return Ok(None);
        }
        let now = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0);
        let mut cached = self
            .token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((t, exp)) = cached.as_ref()
            && now + 60 < *exp
        {
            return Ok(Some(t.clone()));
        }
        let (t, exp) = crate::tier::google_token(
            &self.agent,
            &self.credentials,
            "https://www.googleapis.com/auth/cloudkms",
            now,
        )?;
        *cached = Some((t.clone(), exp));
        Ok(Some(t))
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let mut req = self
            .agent
            .request(method, &format!("{}/v1/{path}", self.endpoint));
        if let Some(t) = self.token()? {
            req = req.set("authorization", &format!("Bearer {t}"));
        }
        let r = match body {
            Some(b) => req
                .set("content-type", "application/json")
                .send_string(&b.to_string()),
            None => req.call(),
        };
        json_body(r, "Cloud KMS")
    }
}

impl Kms for Gcp {
    fn kind(&self) -> &'static str {
        "gcp"
    }

    fn endpoint(&self) -> String {
        format!("{}/v1/{}", self.endpoint, self.key_ring)
    }

    fn default_key(&self) -> &str {
        &self.default
    }

    fn wrap(&self, key: &str, plain: &[u8; 32], ctx: &Context) -> Result<Vec<u8>, String> {
        let r = self.call(
            "POST",
            &format!("{}/cryptoKeys/{}:encrypt", self.key_ring, path_seg(key)),
            Some(&json!({"plaintext": B64.encode(plain),
                         "additionalAuthenticatedData": B64.encode(context_bytes(ctx))})),
        )?;
        b64(&r["ciphertext"], "Cloud KMS ciphertext")
    }

    fn unwrap(&self, key: &str, wrapped: &[u8], ctx: &Context) -> Result<[u8; 32], String> {
        let r = self.call(
            "POST",
            &format!("{}/cryptoKeys/{}:decrypt", self.key_ring, path_seg(key)),
            Some(&json!({"ciphertext": B64.encode(wrapped),
                         "additionalAuthenticatedData": B64.encode(context_bytes(ctx))})),
        )?;
        key32(&b64(&r["plaintext"], "Cloud KMS plaintext")?)
    }

    fn create_key(&self, key: &str) -> Result<(), String> {
        self.call(
            "POST",
            &format!("{}/cryptoKeys?cryptoKeyId={}", self.key_ring, path_seg(key)),
            Some(&json!({"purpose": "ENCRYPT_DECRYPT"})),
        )
        .map(|_| ())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut page = String::new();
        loop {
            let q = if page.is_empty() {
                String::new()
            } else {
                format!("?pageToken={}", path_seg(&page))
            };
            let r = self.call("GET", &format!("{}/cryptoKeys{q}", self.key_ring), None)?;
            for k in r["cryptoKeys"].as_array().cloned().unwrap_or_default() {
                if let Some(n) = k["name"].as_str().and_then(|n| n.rsplit('/').next())
                    && n.starts_with(prefix)
                {
                    out.push(n.to_string());
                }
            }
            match r["nextPageToken"].as_str() {
                Some(t) if !t.is_empty() => page = t.to_string(),
                _ => break,
            }
        }
        out.sort();
        Ok(out)
    }
}

// --- Azure Key Vault --------------------------------------------------------

/// Azure Key Vault (RSA keys wrap data keys).
pub struct Azure {
    vault: String,
    login: String,
    tenant: String,
    client_id: String,
    client_secret: String,
    agent: ureq::Agent,
    default: String,
    clock: Arc<dyn Clock>,
    token: Mutex<Option<(String, u64)>>,
}

const AZURE_API: &str = "api-version=7.4";

impl Azure {
    /// A client: `vault` is `https://NAME.vault.azure.net`; `login` empty
    /// for `https://login.microsoftonline.com`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        vault: &str,
        login: &str,
        tenant: &str,
        client_id: &str,
        client_secret: &str,
        agent: ureq::Agent,
        default_key: &str,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            vault: vault.trim_end_matches('/').to_string(),
            login: if login.is_empty() {
                "https://login.microsoftonline.com".into()
            } else {
                login.trim_end_matches('/').to_string()
            },
            tenant: tenant.to_string(),
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            agent,
            default: default_key.to_string(),
            clock,
            token: Mutex::new(None),
        }
    }

    fn token(&self) -> Result<String, String> {
        let now = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0);
        let mut cached = self
            .token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((t, exp)) = cached.as_ref()
            && now + 60 < *exp
        {
            return Ok(t.clone());
        }
        let enc = |s: &str| crate::encode::uri_encode(s, true);
        let form = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
            enc(&self.client_id),
            enc(&self.client_secret),
            enc("https://vault.azure.net/.default")
        );
        let r = json_body(
            self.agent
                .post(&format!("{}/{}/oauth2/v2.0/token", self.login, self.tenant))
                .set("content-type", "application/x-www-form-urlencoded")
                .send_string(&form),
            "Azure login",
        )?;
        let t = r["access_token"]
            .as_str()
            .ok_or("Azure login: no access_token")?
            .to_string();
        let exp = now + r["expires_in"].as_u64().unwrap_or(3600);
        *cached = Some((t.clone(), exp));
        Ok(t)
    }

    fn call(&self, method: &str, url: &str, body: Option<&Value>) -> Result<Value, String> {
        if !url.starts_with(&format!("{}/", self.vault)) {
            return Err(format!("Azure Key Vault: {url} is not in {}", self.vault));
        }
        let sep = if url.contains('?') { '&' } else { '?' };
        let req = self
            .agent
            .request(method, &format!("{url}{sep}{AZURE_API}"))
            .set("authorization", &format!("Bearer {}", self.token()?));
        let r = match body {
            Some(b) => req
                .set("content-type", "application/json")
                .send_string(&b.to_string()),
            None => req.call(),
        };
        json_body(r, "Azure Key Vault")
    }
}

impl Kms for Azure {
    fn kind(&self) -> &'static str {
        "azure"
    }

    fn endpoint(&self) -> String {
        self.vault.clone()
    }

    fn default_key(&self) -> &str {
        &self.default
    }

    fn wrap(&self, key: &str, plain: &[u8; 32], _ctx: &Context) -> Result<Vec<u8>, String> {
        let r = self.call(
            "POST",
            &format!("{}/keys/{}/wrapkey", self.vault, path_seg(key)),
            Some(&json!({"alg": "RSA-OAEP-256", "value": B64URL.encode(plain)})),
        )?;
        // The key version that wrapped it is needed to unwrap.
        let kid = r["kid"].as_str().ok_or("Azure Key Vault: no kid")?;
        let value = r["value"].as_str().ok_or("Azure Key Vault: no value")?;
        Ok(json!({"kid": kid, "value": value}).to_string().into_bytes())
    }

    fn unwrap(&self, _key: &str, wrapped: &[u8], _ctx: &Context) -> Result<[u8; 32], String> {
        let w: Value =
            serde_json::from_slice(wrapped).map_err(|_| "Azure Key Vault: bad wrapped key")?;
        let kid = w["kid"].as_str().ok_or("Azure Key Vault: no kid")?;
        let r = self.call(
            "POST",
            &format!("{kid}/unwrapkey"),
            Some(&json!({"alg": "RSA-OAEP-256", "value": w["value"]})),
        )?;
        let v = r["value"].as_str().ok_or("Azure Key Vault: no value")?;
        key32(&B64URL.decode(v.trim_end_matches('=')).map_err(err)?)
    }

    fn create_key(&self, key: &str) -> Result<(), String> {
        self.call(
            "POST",
            &format!("{}/keys/{}/create", self.vault, path_seg(key)),
            Some(&json!({"kty": "RSA", "key_size": 2048, "key_ops": ["wrapKey", "unwrapKey"]})),
        )
        .map(|_| ())
    }

    fn list_keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let mut out = Vec::new();
        let mut url = format!("{}/keys", self.vault);
        loop {
            let r = self.call("GET", &url, None)?;
            for k in r["value"].as_array().cloned().unwrap_or_default() {
                if let Some(n) = k["kid"].as_str().and_then(|n| n.rsplit('/').next())
                    && n.starts_with(prefix)
                {
                    out.push(n.to_string());
                }
            }
            match r["nextLink"].as_str() {
                // The link carries its own api-version.
                Some(l) if !l.is_empty() => {
                    url = l
                        .replace(&format!("&{AZURE_API}"), "")
                        .replace(&format!("?{AZURE_API}"), "");
                }
                _ => break,
            }
        }
        out.sort();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_wraps_with_its_context() {
        let k = Builtin::new("default", [9u8; 32]);
        let ctx: Context = [("aws:s3:arn".to_string(), "arn:aws:s3:::b/k".to_string())].into();
        let other: Context = [("aws:s3:arn".to_string(), "arn:aws:s3:::b/j".to_string())].into();
        let w = k.wrap("a", &[5u8; 32], &ctx).expect("wrap");
        assert_eq!(k.unwrap("a", &w, &ctx).expect("unwrap"), [5u8; 32]);
        assert!(k.unwrap("a", &w, &other).is_err(), "another context");
        assert!(k.unwrap("b", &w, &ctx).is_err(), "another key");
        let h = KmsHandle::new(Arc::new(k));
        h.check("x").expect("check");
        assert_eq!(h.list_keys("").expect("list"), vec!["default".to_string()]);
    }

    #[test]
    fn aws_key_ids() {
        assert_eq!(Aws::key_id("mykey"), "alias/mykey");
        assert_eq!(Aws::key_id("alias/x"), "alias/x");
        assert_eq!(
            Aws::key_id("1234abcd-12ab-34cd-56ef-1234567890ab"),
            "1234abcd-12ab-34cd-56ef-1234567890ab"
        );
        assert!(Aws::key_id("arn:aws:kms:us-east-1:1:key/x").starts_with("arn:"));
    }
}
