//! Remote tiers for lifecycle transitions: S3 (any S3-compatible service,
//! MinIO and Flashscribe included), Azure Blob Storage and Google Cloud
//! Storage.
//!
//! A lifecycle rule's `Transition` (or `NoncurrentVersionTransition`) names
//! a tier as its `StorageClass`. When it is due, the version's stored
//! content (already compressed or encrypted, as stored) is copied to one
//! object on the tier and the local copy is freed; the version keeps its
//! metadata and reads through the tier (see [`fs_store::TierBackend`]).
//! `RestoreObject` brings a copy back for a number of days. Removing a
//! transitioned version queues its remote object for deletion
//! ([`gc_pass`]).
//!
//! Tiers are configured with the admin API (`tier/add`, `tier/list`,
//! `tier/edit`, `tier/remove`) and kept in the system setting [`CONFIG`].

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex, Weak};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use fs_core_io::{Clock, Disk};
use fs_store::{BodySource, ObjectRecord, ObjectStore, StoreError, TierBackend, TierRead};
use serde_json::{Value, json};

/// The system setting holding the tiers (a JSON list).
pub const CONFIG: &str = "tiers";

/// Storage classes that are not tier names.
const RESERVED: &[&str] = &["STANDARD", "REDUCED_REDUNDANCY", "GLACIER", "DEEP_ARCHIVE"];

/// Where a tier keeps objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An S3 bucket.
    S3,
    /// An Azure Blob Storage container.
    Azure,
    /// A Google Cloud Storage bucket.
    Gcs,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Azure => "azure",
            Self::Gcs => "gcs",
        }
    }
}

/// One remote tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier {
    /// Name (upper case): the `StorageClass` lifecycle rules use.
    pub name: String,
    /// Service.
    pub kind: Kind,
    /// Endpoint URL (defaults: AWS S3, `https://{account}.blob.core.windows.net`,
    /// `https://storage.googleapis.com`).
    pub endpoint: String,
    /// Bucket (or Azure container).
    pub bucket: String,
    /// Prefix of every object this server puts there.
    pub prefix: String,
    /// Region (S3).
    pub region: String,
    /// S3 access key, or Azure account name.
    pub access_key: String,
    /// S3 secret key, or Azure account key (base64).
    pub secret_key: String,
    /// S3 storage class of the remote objects (optional).
    pub storage_class: String,
    /// GCS service account key (JSON); empty: no authentication (emulators).
    pub credentials: String,
}

/// Validates a tier name; returns it upper-cased.
pub fn tier_name(n: &str) -> Result<String, String> {
    let up = n.trim().to_ascii_uppercase();
    if up.is_empty()
        || up.len() > 63
        || !up
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid tier name {n:?}"));
    }
    if RESERVED.contains(&up.as_str()) {
        return Err(format!("{up} is a storage class, not a tier name"));
    }
    Ok(up)
}

impl Tier {
    /// From an admin request or the stored list.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let s = |k: &str| v[k].as_str().unwrap_or_default().trim().to_string();
        let kind = match s("type").to_ascii_lowercase().as_str() {
            "s3" | "minio" => Kind::S3,
            "azure" => Kind::Azure,
            "gcs" => Kind::Gcs,
            t => return Err(format!("unknown tier type {t:?} (s3, azure or gcs)")),
        };
        let mut t = Self {
            name: tier_name(&s("name"))?,
            kind,
            endpoint: s("endpoint").trim_end_matches('/').to_string(),
            bucket: s("bucket"),
            prefix: s("prefix"),
            region: s("region"),
            access_key: s("accessKey"),
            secret_key: s("secretKey"),
            storage_class: s("storageClass"),
            credentials: v["credentials"].as_str().unwrap_or_default().to_string(),
        };
        if t.bucket.is_empty() {
            return Err("a bucket is required".into());
        }
        if !t.prefix.is_empty() && !t.prefix.ends_with('/') {
            t.prefix.push('/');
        }
        if t.prefix.split('/').any(|p| p == ".." || p == ".") {
            return Err("invalid prefix".into());
        }
        match kind {
            Kind::S3 if t.access_key.is_empty() || t.secret_key.is_empty() => {
                return Err("S3 tiers need an access key and a secret key".into());
            }
            Kind::Azure if t.access_key.is_empty() || B64.decode(&t.secret_key).is_err() => {
                return Err("Azure tiers need an account name and its (base64) account key".into());
            }
            Kind::Gcs if !t.credentials.trim().is_empty() => {
                let c: Value = serde_json::from_str(&t.credentials)
                    .map_err(|_| "the GCS credentials are not JSON".to_string())?;
                if c["client_email"].as_str().is_none() || c["private_key"].as_str().is_none() {
                    return Err("the GCS credentials need client_email and private_key".into());
                }
            }
            _ => {}
        }
        if t.endpoint.is_empty() {
            t.endpoint = match kind {
                Kind::S3 => format!(
                    "https://s3.{}.amazonaws.com",
                    if t.region.is_empty() {
                        "us-east-1"
                    } else {
                        &t.region
                    }
                ),
                Kind::Azure => format!("https://{}.blob.core.windows.net", t.access_key),
                Kind::Gcs => "https://storage.googleapis.com".into(),
            };
        }
        Ok(t)
    }

    /// As stored (secrets included).
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "type": self.kind.name(), "endpoint": self.endpoint,
               "bucket": self.bucket, "prefix": self.prefix, "region": self.region,
               "accessKey": self.access_key, "secretKey": self.secret_key,
               "storageClass": self.storage_class, "credentials": self.credentials})
    }

    /// As listed (no secrets).
    pub fn public_json(&self) -> Value {
        json!({"name": self.name, "type": self.kind.name(), "endpoint": self.endpoint,
               "bucket": self.bucket, "prefix": self.prefix, "region": self.region,
               "accessKey": if self.kind == Kind::Azure { self.access_key.as_str() } else { "" },
               "storageClass": self.storage_class})
    }
}

/// The configured tiers, from the stored setting.
pub fn parse_tiers(doc: Option<&str>) -> Vec<Tier> {
    doc.and_then(|d| serde_json::from_str::<Value>(d).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|t| Tier::from_json(t).ok())
        .collect()
}

/// The configured tiers.
pub fn load<D>(store: &ObjectStore<D>) -> Result<Vec<Tier>, StoreError>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    Ok(parse_tiers(store.sys_get(CONFIG)?.as_deref()))
}

/// Stores the tiers.
pub fn save<D>(store: &ObjectStore<D>, tiers: &[Tier]) -> Result<(), StoreError>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let v: Vec<Value> = tiers.iter().map(Tier::to_json).collect();
    store.sys_set(CONFIG, Some(&Value::Array(v).to_string()))
}

// --- clients -------------------------------------------------------------

/// A connection to one tier. Calls block (run them off the async runtime).
pub struct Client {
    tier: Tier,
    agent: ureq::Agent,
    s3: Option<fs_client::Client>,
    clock: Arc<dyn Clock>,
    /// GCS: the OAuth access token and when it expires (s).
    token: Mutex<Option<(String, u64)>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tier::Client({})", self.tier.name)
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn status_error(what: &str, e: ureq::Error) -> (u16, String) {
    match e {
        ureq::Error::Status(s, r) => {
            let body = r.into_string().unwrap_or_default();
            (
                s,
                format!(
                    "{what}: HTTP {s}: {}",
                    body.chars().take(300).collect::<String>()
                ),
            )
        }
        e => (0, format!("{what}: {e}")),
    }
}

/// Reads `start..end` of a GET answer, whether the server honoured the
/// range (206) or sent everything (200).
fn read_range(r: ureq::Response, start: u64, end: u64) -> Result<Vec<u8>, String> {
    let skip = if r.status() == 206 { 0 } else { start };
    let mut reader = r.into_reader();
    if skip > 0 {
        std::io::copy(&mut (&mut reader).take(skip), &mut std::io::sink()).map_err(err)?;
    }
    let mut out = Vec::with_capacity(usize::try_from(end - start).unwrap_or(0));
    reader
        .take(end - start)
        .read_to_end(&mut out)
        .map_err(err)?;
    Ok(out)
}

const AZURE_VERSION: &str = "2021-08-06";
/// Azure: content above this goes up in blocks of this size.
const AZURE_BLOCK: u64 = 64 << 20;

impl Client {
    /// Connects (nothing is sent until the first call).
    pub fn new(tier: Tier, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let agent = fs_client::agent(None)?;
        let s3 = (tier.kind == Kind::S3).then(|| {
            fs_client::Client::new(
                agent.clone(),
                &tier.endpoint,
                &tier.access_key,
                &tier.secret_key,
            )
        });
        Ok(Self {
            tier,
            agent,
            s3,
            clock,
            token: Mutex::new(None),
        })
    }

    /// The tier.
    pub fn tier(&self) -> &Tier {
        &self.tier
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0)
    }

    /// Uploads `size` bytes from `body` as `key`.
    pub fn put(&self, key: &str, body: Box<dyn Read + Send>, size: u64) -> Result<(), String> {
        match self.tier.kind {
            Kind::S3 => {
                let mut h = Vec::new();
                if !self.tier.storage_class.is_empty() {
                    h.push(("x-amz-storage-class", self.tier.storage_class.clone()));
                }
                self.s3()?
                    .put(&self.tier.bucket, key, body, Some(size), &h)
                    .map(|_| ())
                    .map_err(err)
            }
            Kind::Azure => self.azure_put(key, body, size),
            Kind::Gcs => {
                let url = format!(
                    "{}/upload/storage/v1/b/{}/o?uploadType=media&name={}",
                    self.tier.endpoint,
                    crate::encode::uri_encode(&self.tier.bucket, true),
                    crate::encode::uri_encode(key, true)
                );
                let mut req = self
                    .agent
                    .post(&url)
                    .set("content-type", "application/octet-stream")
                    .set("content-length", &size.to_string());
                if let Some(t) = self.gcs_token()? {
                    req = req.set("authorization", &format!("Bearer {t}"));
                }
                req.send(body)
                    .map(|_| ())
                    .map_err(|e| status_error("GCS upload", e).1)
            }
        }
    }

    /// Bytes `start..end` of `key`.
    pub fn get(&self, key: &str, start: u64, end: u64) -> Result<Vec<u8>, String> {
        if end <= start {
            return Ok(Vec::new());
        }
        let range = format!("bytes={}-{}", start, end - 1);
        match self.tier.kind {
            Kind::S3 => {
                let r = self
                    .s3()?
                    .call(
                        "GET",
                        &self.tier.bucket,
                        key,
                        &[],
                        &[("range", range)],
                        fs_client::Body::Empty,
                    )
                    .map_err(err)?;
                read_range(r, start, end)
            }
            Kind::Azure => {
                let r = self
                    .azure("GET", key, &[], &[("x-ms-range", range)], 0)?
                    .call()
                    .map_err(|e| status_error("Azure read", e).1)?;
                read_range(r, start, end)
            }
            Kind::Gcs => {
                let url = format!(
                    "{}/storage/v1/b/{}/o/{}?alt=media",
                    self.tier.endpoint,
                    crate::encode::uri_encode(&self.tier.bucket, true),
                    crate::encode::uri_encode(key, true)
                );
                let mut req = self.agent.get(&url).set("range", &range);
                if let Some(t) = self.gcs_token()? {
                    req = req.set("authorization", &format!("Bearer {t}"));
                }
                let r = req.call().map_err(|e| status_error("GCS read", e).1)?;
                read_range(r, start, end)
            }
        }
    }

    /// Deletes `key` (a missing object is not an error).
    pub fn delete(&self, key: &str) -> Result<(), String> {
        let r = match self.tier.kind {
            Kind::S3 => {
                return match self.s3()?.call(
                    "DELETE",
                    &self.tier.bucket,
                    key,
                    &[],
                    &[],
                    fs_client::Body::Empty,
                ) {
                    Ok(_) => Ok(()),
                    Err(e) if e.status == 404 => Ok(()),
                    Err(e) => Err(e.to_string()),
                };
            }
            Kind::Azure => self.azure("DELETE", key, &[], &[], 0)?.call(),
            Kind::Gcs => {
                let url = format!(
                    "{}/storage/v1/b/{}/o/{}",
                    self.tier.endpoint,
                    crate::encode::uri_encode(&self.tier.bucket, true),
                    crate::encode::uri_encode(key, true)
                );
                let mut req = self.agent.delete(&url);
                if let Some(t) = self.gcs_token()? {
                    req = req.set("authorization", &format!("Bearer {t}"));
                }
                req.call()
            }
        };
        match r {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(404, _)) => Ok(()),
            Err(e) => Err(status_error("delete", e).1),
        }
    }

    /// Checks that objects can be written, read and deleted.
    pub fn check(&self) -> Result<(), String> {
        let key = format!("{}.flashscribe-tier-check", self.tier.prefix);
        let data = b"flashscribe tier check".to_vec();
        let n = data.len() as u64;
        self.put(&key, Box::new(std::io::Cursor::new(data.clone())), n)?;
        let back = self.get(&key, 0, n)?;
        self.delete(&key)?;
        if back != data {
            return Err("the tier returned different content".into());
        }
        Ok(())
    }

    fn s3(&self) -> Result<&fs_client::Client, String> {
        self.s3.as_ref().ok_or_else(|| "not an S3 tier".to_string())
    }

    // --- Azure: Shared Key authorization ---

    fn azure(
        &self,
        method: &str,
        key: &str,
        query: &[(&str, String)],
        headers: &[(&str, String)],
        length: u64,
    ) -> Result<ureq::Request, String> {
        let path = format!(
            "/{}/{}",
            crate::encode::uri_encode(&self.tier.bucket, true),
            crate::encode::uri_encode(key, false)
        );
        let (origin, base_path) = split_url(&self.tier.endpoint);
        let full_path = format!("{base_path}{path}");
        let mut h: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        h.push(("x-ms-date".into(), crate::time::http_date(self.now_ms())));
        h.push(("x-ms-version".into(), AZURE_VERSION.into()));
        h.sort();
        let header = |n: &str| {
            h.iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let canon_headers: String = h
            .iter()
            .filter(|(k, _)| k.starts_with("x-ms-"))
            .map(|(k, v)| format!("{k}:{}\n", v.trim()))
            .collect();
        let mut q: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        q.sort();
        let mut resource = format!("/{}{full_path}", self.tier.access_key);
        for (k, v) in &q {
            resource.push_str(&format!("\n{k}:{v}"));
        }
        let length = if length == 0 {
            String::new()
        } else {
            length.to_string()
        };
        let sts = format!(
            "{method}\n{}\n{}\n{length}\n{}\n{}\n\n{}\n{}\n{}\n{}\n{}\n{canon_headers}{resource}",
            header("content-encoding"),
            header("content-language"),
            header("content-md5"),
            header("content-type"),
            header("if-modified-since"),
            header("if-match"),
            header("if-none-match"),
            header("if-unmodified-since"),
            header("range"),
        );
        let key_bytes = B64.decode(&self.tier.secret_key).map_err(err)?;
        let sig = B64.encode(crate::auth::hmac(&key_bytes, sts.as_bytes()));
        let qs: Vec<String> = query
            .iter()
            .map(|(k, v)| format!("{k}={}", crate::encode::uri_encode(v, true)))
            .collect();
        let url = format!(
            "{origin}{full_path}{}{}",
            if qs.is_empty() { "" } else { "?" },
            qs.join("&")
        );
        let mut req = self.agent.request(method, &url);
        for (k, v) in &h {
            req = req.set(k, v);
        }
        Ok(req.set(
            "authorization",
            &format!("SharedKey {}:{sig}", self.tier.access_key),
        ))
    }

    fn azure_put(
        &self,
        key: &str,
        mut body: Box<dyn Read + Send>,
        size: u64,
    ) -> Result<(), String> {
        let put = |q: &[(&str, String)], h: &[(&str, String)], data: Vec<u8>| {
            let len = data.len() as u64;
            self.azure("PUT", key, q, h, len)?
                .send_bytes(&data)
                .map(|_| ())
                .map_err(|e| status_error("Azure upload", e).1)
        };
        if size <= AZURE_BLOCK {
            let mut data = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            body.read_to_end(&mut data).map_err(err)?;
            return put(&[], &[("x-ms-blob-type", "BlockBlob".into())], data);
        }
        let mut ids = Vec::new();
        let mut left = size;
        while left > 0 {
            let n = left.min(AZURE_BLOCK);
            let mut data = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
            (&mut body).take(n).read_to_end(&mut data).map_err(err)?;
            if data.len() as u64 != n {
                return Err("the content ended early".into());
            }
            let id = B64.encode(format!("block-{:08}", ids.len()));
            put(
                &[("blockid", id.clone()), ("comp", "block".into())],
                &[],
                data,
            )?;
            ids.push(id);
            left -= n;
        }
        let list: String = ids
            .iter()
            .map(|i| format!("<Latest>{i}</Latest>"))
            .collect();
        let xml =
            format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>{list}</BlockList>");
        put(&[("comp", "blocklist".into())], &[], xml.into_bytes())
    }

    // --- GCS: service account OAuth ---

    fn gcs_token(&self) -> Result<Option<String>, String> {
        if self.tier.credentials.trim().is_empty() {
            return Ok(None);
        }
        let now = self.now_ms() / 1000;
        let mut cached = self
            .token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((t, exp)) = cached.as_ref()
            && now + 60 < *exp
        {
            return Ok(Some(t.clone()));
        }
        let (t, exp) = google_token(
            &self.agent,
            &self.tier.credentials,
            "https://www.googleapis.com/auth/devstorage.read_write",
            now,
        )?;
        *cached = Some((t.clone(), exp));
        Ok(Some(t))
    }
}

/// `(scheme://host[:port], path)` of a URL.
fn split_url(u: &str) -> (&str, &str) {
    let after = u.find("://").map_or(0, |i| i + 3);
    match u[after..].find('/') {
        Some(i) => u.split_at(after + i),
        None => (u, ""),
    }
}

/// A Google OAuth access token for a service account (its JSON key), with
/// `scope`: the token and when it expires (s).
pub(crate) fn google_token(
    agent: &ureq::Agent,
    credentials: &str,
    scope: &str,
    now: u64,
) -> Result<(String, u64), String> {
    let c: Value = serde_json::from_str(credentials).map_err(err)?;
    let email = c["client_email"].as_str().unwrap_or_default();
    let token_uri = c["token_uri"]
        .as_str()
        .unwrap_or("https://oauth2.googleapis.com/token");
    let jwt = gcs_jwt(
        c["private_key"].as_str().unwrap_or_default(),
        email,
        token_uri,
        scope,
        now,
    )?;
    let form = format!(
        "grant_type={}&assertion={}",
        crate::encode::uri_encode("urn:ietf:params:oauth:grant-type:jwt-bearer", true),
        jwt
    );
    let r: Value = agent
        .post(token_uri)
        .set("content-type", "application/x-www-form-urlencoded")
        .send_string(&form)
        .map_err(|e| status_error("Google token", e).1)?
        .into_string()
        .map_err(err)
        .and_then(|t| serde_json::from_str(&t).map_err(err))?;
    let t = r["access_token"]
        .as_str()
        .ok_or("the token endpoint returned no access_token")?
        .to_string();
    Ok((t, now + r["expires_in"].as_u64().unwrap_or(3600)))
}

/// A signed JWT asking for a token with `scope`.
fn gcs_jwt(pem: &str, email: &str, aud: &str, scope: &str, now: u64) -> Result<String, String> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{SignatureEncoding, Signer};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = b64.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = b64.encode(
        json!({"iss": email, "scope": scope,
               "aud": aud, "iat": now, "exp": now + 3600})
        .to_string(),
    );
    let input = format!("{header}.{claims}");
    let key = rsa::PrivateKey::from_pkcs8_pem(pem)
        .map_err(|e| format!("the GCS private key cannot be read: {e}"))?;
    let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key);
    let sig = signer.sign(input.as_bytes()).to_vec();
    Ok(format!("{input}.{}", b64.encode(sig)))
}

// --- the store's view ------------------------------------------------------

/// Reads transitioned content for the store, from the current tier list.
#[allow(missing_debug_implementations)]
pub struct Backend<D: Disk> {
    store: Weak<ObjectStore<D>>,
    clock: Arc<dyn Clock>,
    /// Clients by tier name, and the configuration they were made from.
    cache: Mutex<(String, HashMap<String, Arc<Client>>)>,
}

impl<D> Backend<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Installs a backend on `store`.
    pub fn install(store: &Arc<ObjectStore<D>>, clock: Arc<dyn Clock>) -> Arc<Self> {
        let b = Arc::new(Self {
            store: Arc::downgrade(store),
            clock,
            cache: Mutex::new((String::new(), HashMap::new())),
        });
        store.set_tier_backend(b.clone());
        b
    }

    /// A client for tier `name`.
    pub fn client(&self, name: &str) -> Result<Arc<Client>, String> {
        let store = self.store.upgrade().ok_or("the server is stopping")?;
        let doc = store.sys_get(CONFIG).map_err(err)?.unwrap_or_default();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.0 != doc {
            let mut m = HashMap::new();
            for t in parse_tiers(Some(&doc)) {
                let name = t.name.clone();
                m.insert(name, Arc::new(Client::new(t, self.clock.clone())?));
            }
            *cache = (doc, m);
        }
        cache
            .1
            .get(name)
            .cloned()
            .ok_or_else(|| format!("no tier named {name}"))
    }
}

struct Remote {
    client: Arc<Client>,
    key: String,
}

impl TierRead for Remote {
    fn read(&self, start: u64, end: u64) -> fs_store::ReadFuture {
        let (c, k) = (self.client.clone(), self.key.clone());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || c.get(&k, start, end))
                .await
                .map_err(std::io::Error::other)?
                .map_err(std::io::Error::other)
        })
    }
}

impl<D> TierBackend for Backend<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    fn open(&self, tier: &str, remote_key: &str, _size: u64) -> std::io::Result<Arc<dyn TierRead>> {
        let client = self.client(tier).map_err(std::io::Error::other)?;
        Ok(Arc::new(Remote {
            client,
            key: remote_key.to_string(),
        }))
    }
}

// --- transition, restore, remote GC ---------------------------------------

/// Reads a content stream from a blocking thread.
/// (The async side sends with `send().await`: a blocking send there would
/// hold a runtime thread the stream's own reads need.)
pub(crate) struct ChannelReader {
    pub(crate) rx: tokio::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    pub(crate) buf: Vec<u8>,
    pub(crate) at: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.at >= self.buf.len() {
            match self.rx.blocking_recv() {
                Some(Ok(c)) => {
                    self.buf = c;
                    self.at = 0;
                }
                Some(Err(e)) => return Err(e),
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// The name a transitioned version gets on its tier.
fn remote_key(t: &Tier, bucket: &str, key: &str, rec: &ObjectRecord, salt: u64) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
    }
    format!(
        "{}{bucket}/{h:016x}/{}-{salt:016x}",
        t.prefix,
        rec.version_label()
    )
}

/// Moves one version's content to tier `tier`. Returns whether it did (a
/// version that changed meanwhile is left as it is).
pub async fn transition<D>(
    store: &ObjectStore<D>,
    backend: &Backend<D>,
    bucket: &str,
    key: &str,
    rec: &ObjectRecord,
    tier: &str,
    salt: u64,
) -> Result<bool, String>
where
    D: Disk + Clone + 'static,
    D::File: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    if rec.delete_marker || rec.tiered().is_some() || rec.size == 0 {
        return Ok(false);
    }
    let client = backend.client(tier)?;
    let reader = store
        .open_version(bucket, key, Some(rec.version_label()))
        .await
        .map_err(err)?;
    if reader.record.etag != rec.etag || reader.record.tiered().is_some() {
        return Ok(false);
    }
    let size = reader.record.size;
    let mut stream = reader.stream(0, size, 1 << 20);
    let rkey = remote_key(client.tier(), bucket, key, rec, salt);
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let pump = tokio::spawn(async move {
        loop {
            match stream.next().await {
                Ok(Some(c)) => {
                    if tx.send(Ok(c)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }
    });
    let (c, k) = (client.clone(), rkey.clone());
    let put = tokio::task::spawn_blocking(move || {
        c.put(
            &k,
            Box::new(ChannelReader {
                rx,
                buf: Vec::new(),
                at: 0,
            }),
            size,
        )
    })
    .await
    .map_err(err)?;
    pump.abort();
    put?;
    match store
        .transition_version(bucket, key, rec.version_label(), &rec.etag, tier, &rkey)
        .await
    {
        Ok(_) => Ok(true),
        Err(e) => {
            let (c, k) = (client, rkey);
            let _ = tokio::task::spawn_blocking(move || c.delete(&k)).await;
            match e {
                StoreError::PreconditionFailed
                | StoreError::NoSuchVersion
                | StoreError::NoSuchKey => Ok(false),
                e => Err(e.to_string()),
            }
        }
    }
}

/// A store content stream as an upload body.
struct StreamBody<F>(fs_store::ContentStream<F>);

impl<F> BodySource for StreamBody<F>
where
    F: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.0
            .next()
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))
    }
}

/// Restores a transitioned version for `days` days (`day_ms` long).
/// Returns whether a copy was already there (only its expiry moved).
pub async fn restore<D>(
    store: &ObjectStore<D>,
    bucket: &str,
    key: &str,
    version_id: &str,
    now_ms: u64,
    days: u64,
    day_ms: u64,
) -> Result<bool, StoreError>
where
    D: Disk + Clone + 'static,
    D::File: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    let rec = store.head_version(bucket, key, Some(version_id))?;
    let was = !rec.content_remote();
    // Kept until midnight UTC after `days` days, as on S3.
    let until = (now_ms + days * day_ms).div_ceil(day_ms) * day_ms;
    let mut body = if rec.content_remote() {
        let r = store.open_version(bucket, key, Some(version_id)).await?;
        let size = r.record.size;
        Some(StreamBody(r.stream(0, size, 1 << 20)))
    } else {
        None
    };
    match &mut body {
        Some(b) => {
            store
                .restore_version(bucket, key, version_id, b, until)
                .await?
        }
        None => {
            let mut empty = fs_store::ChunkedBody::whole(Vec::new());
            store
                .restore_version(bucket, key, version_id, &mut empty, until)
                .await?
        }
    };
    Ok(was)
}

/// Deletes remote objects of removed transitioned versions. Returns how
/// many went.
pub async fn gc_pass<D>(store: &ObjectStore<D>, backend: &Backend<D>) -> usize
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let mut n = 0;
    let mut after: Option<String> = None;
    loop {
        let Ok(page) = store.tier_gc_pending(after.as_deref(), 200) else {
            return n;
        };
        let last = page.len() < 200;
        for (name, tier, key) in &page {
            let client = match backend.client(tier) {
                Ok(c) => c,
                // The tier was removed: nothing to delete it from.
                Err(e) if e.starts_with("no tier") => {
                    let _ = store.tier_gc_done(name);
                    continue;
                }
                Err(_) => continue,
            };
            let k = key.clone();
            let r = tokio::task::spawn_blocking(move || client.delete(&k)).await;
            if matches!(r, Ok(Ok(()))) && store.tier_gc_done(name).is_ok() {
                n += 1;
            }
        }
        after = page.last().map(|p| p.0.clone());
        if last {
            return n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_config_checks() {
        let t = Tier::from_json(&json!({"name": "warm", "type": "s3", "bucket": "b",
            "prefix": "p", "accessKey": "k", "secretKey": "s", "endpoint": "http://h:9000/"}))
        .expect("valid");
        assert_eq!(
            (t.name.as_str(), t.prefix.as_str(), t.endpoint.as_str()),
            ("WARM", "p/", "http://h:9000")
        );
        assert_eq!(Tier::from_json(&t.to_json()).expect("round trip"), t);
        assert!(Tier::from_json(&json!({"name": "STANDARD", "type": "s3", "bucket": "b", "accessKey": "k", "secretKey": "s"})).is_err());
        assert!(Tier::from_json(&json!({"name": "x", "type": "azure", "bucket": "b", "accessKey": "acct", "secretKey": "!!"})).is_err());
        assert!(
            Tier::from_json(&json!({"name": "x", "type": "gcs", "bucket": "b", "prefix": "../up"}))
                .is_err()
        );
        let g =
            Tier::from_json(&json!({"name": "cold", "type": "gcs", "bucket": "b"})).expect("gcs");
        assert_eq!(g.endpoint, "https://storage.googleapis.com");
    }

    #[test]
    fn gcs_jwt_is_signed_rs256() {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::Verifier;
        // A key generated for this test only (PKCS#8 DER, base64), framed as PEM.
        let der = include_str!("../testdata/gcs-test-key.pkcs8.b64").trim();
        let lines: Vec<String> = der
            .as_bytes()
            .chunks(64)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        let pem = format!(
            "-----BEGIN {0}-----\n{1}\n-----END {0}-----\n",
            "PRIVATE KEY",
            lines.join("\n")
        );
        let pem = pem.as_str();
        let jwt = gcs_jwt(
            pem,
            "sa@example.iam.gserviceaccount.com",
            "https://oauth2.googleapis.com/token",
            "https://www.googleapis.com/auth/devstorage.read_write",
            1_700_000_000,
        )
        .expect("jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let claims: Value =
            serde_json::from_slice(&b64.decode(parts[1]).expect("b64")).expect("json");
        assert_eq!(claims["iss"], "sa@example.iam.gserviceaccount.com");
        assert_eq!(claims["exp"], 1_700_003_600u64);
        let key = rsa::PrivateKey::from_pkcs8_pem(pem).expect("key");
        let verifier = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key.to_public_key());
        let sig = rsa::pkcs1v15::Signature::try_from(b64.decode(parts[2]).expect("sig").as_slice())
            .expect("signature");
        verifier
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .expect("verifies");
        assert!(gcs_jwt("not a key", "x", "y", "z", 0).is_err());
    }

    #[test]
    fn urls_split() {
        assert_eq!(
            split_url("http://127.0.0.1:10000/devstoreaccount1"),
            ("http://127.0.0.1:10000", "/devstoreaccount1")
        );
        assert_eq!(
            split_url("https://a.blob.core.windows.net"),
            ("https://a.blob.core.windows.net", "")
        );
    }
}
