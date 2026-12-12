//! SSE-S3 and SSE-C on the request paths: choosing and sealing a data key
//! for writes, recovering it for reads, and the encrypting/decrypting
//! stream wrappers (see `crate::sse` for the scheme).

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http::HeaderMap;
use md5::{Digest, Md5};

use fs_core_io::{Disk, DiskFile, EntropyExt};
use fs_store::{BodySource, BucketRecord, ObjectRecord};

use super::{S3Service, header};
use crate::config;
use crate::error::S3Error;
use crate::kms::{Context, KmsHandle};
use crate::sse::{
    self, Keystream, Kind, ObjectKey, Sealer, c_kek, customer_key_mac, dek_kek, s3_kek,
};

/// Headers to return about a version's encryption.
pub(crate) type SseHeaders = Vec<(&'static str, String)>;

/// A data key ready for use, with the system metadata that records it.
#[derive(Debug)]
pub(crate) struct WriteKey {
    pub key: ObjectKey,
    pub sys: Vec<(String, String)>,
    pub headers: SseHeaders,
}

/// SSE-C headers of a request (`prefix` is `""` or `"x-amz-copy-source-"`).
fn customer_key(headers: &HeaderMap, prefix: &str) -> Result<Option<([u8; 32], String)>, S3Error> {
    let base = if prefix.is_empty() { "x-amz-" } else { prefix };
    let h = |n: &str| {
        header(
            headers,
            &format!("{base}server-side-encryption-customer-{n}"),
        )
    };
    let (alg, key, md5) = (h("algorithm"), h("key"), h("key-md5"));
    if alg.is_none() && key.is_none() && md5.is_none() {
        return Ok(None);
    }
    if alg != Some("AES256") {
        return Err(S3Error::invalid_argument(
            "The encryption request you specified is not valid. The valid value is AES256.",
        ));
    }
    let key = key.ok_or_else(|| {
        S3Error::invalid_argument("Requests specifying Server Side Encryption with Customer provided keys must provide an appropriate secret key.")
    })?;
    let raw = B64
        .decode(key.trim())
        .ok()
        .filter(|k| k.len() == 32)
        .ok_or_else(|| {
            S3Error::invalid_argument("The secret key was invalid for the specified algorithm.")
        })?;
    let digest = B64.encode(Md5::digest(&raw));
    match md5 {
        Some(m) if m.trim() == digest => {}
        _ => {
            return Err(S3Error::invalid_argument(
                "The calculated MD5 hash of the key did not match the hash that was provided.",
            ));
        }
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(Some((k, digest)))
}

/// The bucket's default encryption `(algorithm, KMS key id)`, if configured.
fn bucket_default(b: &BucketRecord) -> Option<(String, Option<String>)> {
    let doc = b.config("encryption")?;
    let d = config::parse(doc).ok()?;
    let rule = config::children(d.root_element(), "Rule").next()?;
    let by_default = config::children(rule, "ApplyServerSideEncryptionByDefault").next()?;
    Some((
        config::child_text(by_default, "SSEAlgorithm")?,
        config::child_text(by_default, "KMSMasterKeyID"),
    ))
}

fn sse_c_headers(md5: &str) -> SseHeaders {
    vec![
        (
            "x-amz-server-side-encryption-customer-algorithm",
            "AES256".into(),
        ),
        ("x-amz-server-side-encryption-customer-key-md5", md5.into()),
    ]
}

fn s3_headers(alg: &str, key_id: Option<&str>, context: Option<&str>) -> SseHeaders {
    let mut h = vec![("x-amz-server-side-encryption", alg.to_string())];
    if let Some(k) = key_id {
        h.push(("x-amz-server-side-encryption-aws-kms-key-id", k.to_string()));
    }
    if let Some(c) = context {
        h.push(("x-amz-server-side-encryption-context", c.to_string()));
    }
    h
}

/// The KMS encryption context of an object: its ARN, and the context the
/// client gave (`x-amz-server-side-encryption-context`, base64 JSON).
fn kms_context(bucket: &str, key: &str, user: Option<&str>) -> Result<Context, S3Error> {
    let bad = || {
        S3Error::invalid_argument(
            "The encryption context must be base64-encoded JSON of string values",
        )
    };
    let mut ctx = Context::new();
    if let Some(u) = user {
        let raw = B64.decode(u.trim()).map_err(|_| bad())?;
        let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| bad())?;
        for (k, v) in v.as_object().ok_or_else(bad)? {
            ctx.insert(k.clone(), v.as_str().ok_or_else(bad)?.to_string());
        }
    }
    ctx.insert("aws:s3:arn".into(), format!("arn:aws:s3:::{bucket}/{key}"));
    Ok(ctx)
}

/// A KMS failure as an S3 error.
fn kms_error(e: String) -> S3Error {
    let missing = e.contains("HTTP 404")
        || e.contains("not found")
        || e.contains("NotFound")
        || e.contains("does not exist");
    if missing {
        S3Error {
            status: 400,
            code: "KMS.NotFoundException",
            message: format!("KMS key not found: {e}"),
            headers: Vec::new(),
        }
    } else {
        S3Error::internal().with_message(format!("KMS: {e}"))
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// The key management service (`None`: SSE-S3 and SSE-KMS are refused).
    pub(crate) fn kms(&self) -> Result<&std::sync::Arc<KmsHandle>, S3Error> {
        self.cfg.kms.as_ref().ok_or_else(|| S3Error {
            status: 400,
            code: "InvalidRequest",
            message: "Server-side encryption with server-managed keys needs a KMS: set FLASHSCRIBE_KMS_SECRET_KEY (or a KMS such as KES or Vault) on the server.".into(),
            headers: Vec::new(),
        })
    }

    /// The KMS that wrapped a data key: the configured one, or the built-in
    /// one (from the master key) for keys it wrapped before an external KMS
    /// was configured.
    fn kms_for(&self, kind: Option<&str>) -> Result<std::sync::Arc<KmsHandle>, S3Error> {
        let current = self.kms()?;
        match kind {
            Some(k) if k != current.kms().kind() => {
                if k != "builtin" {
                    return Err(S3Error::internal().with_message(format!(
                        "the object's key was wrapped by a {k} KMS, but a {} KMS is configured",
                        current.kms().kind()
                    )));
                }
                Ok(KmsHandle::new(std::sync::Arc::new(
                    crate::kms::Builtin::new(crate::kms::BUILTIN_DEFAULT, self.master_key()?),
                )))
            }
            _ => Ok(current.clone()),
        }
    }

    /// Seals object key `ok` under a fresh data key wrapped by KMS key
    /// `kms_key`: the system metadata recording it.
    pub(crate) fn seal_with_kms(
        &self,
        ok: &ObjectKey,
        bucket: &str,
        key: &str,
        alg: &str,
        kms_key: &str,
        user_context: Option<&str>,
    ) -> Result<Vec<(String, String)>, S3Error> {
        let ctx = kms_context(bucket, key, user_context)?;
        let dek = self.random::<32>();
        let wrapped = self.kms()?.wrap(kms_key, &dek, &ctx).map_err(kms_error)?;
        let mut sys = vec![
            ("sse".to_string(), Kind::S3.as_str().to_string()),
            (
                "sse-key".to_string(),
                ok.seal(&dek_kek(&dek, bucket, key), &self.random::<12>()),
            ),
            ("sse-alg".to_string(), alg.to_string()),
            ("sse-kms-key".to_string(), kms_key.to_string()),
            ("sse-kms".to_string(), self.kms()?.kms().kind().to_string()),
            ("sse-dek".to_string(), B64.encode(wrapped)),
        ];
        sys.extend(format_sys(ok));
        if alg.starts_with("aws:kms") {
            sys.push(("sse-kms-key-id".to_string(), kms_key.to_string()));
        }
        if let Some(c) = user_context {
            sys.push(("sse-context".to_string(), c.trim().to_string()));
        }
        Ok(sys)
    }

    fn master_key(&self) -> Result<[u8; 32], S3Error> {
        self.cfg.sse_master_key.ok_or_else(|| S3Error {
            status: 400,
            code: "InvalidRequest",
            message: "Server-side encryption with server-managed keys needs a master key: set FLASHSCRIBE_KMS_SECRET_KEY on the server.".into(),
            headers: Vec::new(),
        })
    }

    /// Customer keys travel only over HTTPS (unless configured otherwise).
    pub(crate) fn check_secure<T>(&self, customer: Option<&T>) -> Result<(), S3Error> {
        if customer.is_some() && !self.cfg.tls && !self.cfg.sse_c_over_http {
            return Err(S3Error::invalid_request(
                "Requests specifying Server Side Encryption with Customer provided keys must be made over a secure connection.",
            ));
        }
        Ok(())
    }

    pub(crate) fn random<const N: usize>(&self) -> [u8; N] {
        let mut b = [0u8; N];
        self.entropy.fill_bytes(&mut b);
        b
    }

    /// The encryption a write requests (headers, else the bucket default).
    pub(crate) fn write_key(
        &self,
        b: &BucketRecord,
        bucket: &str,
        key: &str,
        headers: &HeaderMap,
    ) -> Result<Option<WriteKey>, S3Error> {
        let sse = header(headers, "x-amz-server-side-encryption");
        let customer = customer_key(headers, "")?;
        self.check_secure(customer.as_ref())?;
        if sse.is_some() && customer.is_some() {
            return Err(S3Error::invalid_argument(
                "Server Side Encryption with Customer provided key is incompatible with the encryption method specified",
            ));
        }
        let mut key_id =
            header(headers, "x-amz-server-side-encryption-aws-kms-key-id").map(str::to_string);
        if key_id.is_some() && sse != Some("aws:kms") && sse != Some("aws:kms:dsse") {
            return Err(S3Error::invalid_argument(
                "Server Side Encryption with KMS managed key requires HTTP header x-amz-server-side-encryption : aws:kms",
            ));
        }
        let ok = ObjectKey::generate(&self.random::<48>());
        let nonce = self.random::<12>();
        if let Some((ck, md5)) = customer {
            let salt = self.random::<16>();
            let mut sys = vec![
                ("sse".to_string(), Kind::C.as_str().to_string()),
                (
                    "sse-key".to_string(),
                    ok.seal(&c_kek(&ck, bucket, key), &nonce),
                ),
                ("sse-c-salt".to_string(), B64.encode(salt)),
                ("sse-c-mac".to_string(), customer_key_mac(&ck, &salt)),
                ("sse-c-md5".to_string(), md5.clone()),
            ];
            sys.extend(format_sys(&ok));
            return Ok(Some(WriteKey {
                key: ok,
                sys,
                headers: sse_c_headers(&md5),
            }));
        }
        let alg = match sse {
            Some(a @ ("AES256" | "aws:kms" | "aws:kms:dsse")) => a.to_string(),
            Some(_) => {
                return Err(S3Error::invalid_argument(
                    "The encryption method specified is not supported",
                ));
            }
            None => match bucket_default(b) {
                Some((a, k)) => {
                    if key_id.is_none() {
                        key_id = k;
                    }
                    a
                }
                None => return Ok(None),
            },
        };
        let context = header(headers, "x-amz-server-side-encryption-context");
        if context.is_some() && !alg.starts_with("aws:kms") {
            return Err(S3Error::invalid_argument(
                "An encryption context requires x-amz-server-side-encryption: aws:kms",
            ));
        }
        let kms = self.kms()?;
        let kms_key = match (alg.starts_with("aws:kms"), key_id) {
            (true, Some(k)) => k,
            _ => kms.kms().default_key().to_string(),
        };
        let sys = self.seal_with_kms(&ok, bucket, key, &alg, &kms_key, context)?;
        let shown = alg.starts_with("aws:kms").then_some(kms_key.as_str());
        Ok(Some(WriteKey {
            key: ok,
            headers: s3_headers(&alg, shown, context),
            sys,
        }))
    }

    /// Recovers the data key of a version (or an upload, from its system
    /// metadata) for reading or for more parts. `prefix` selects copy-source
    /// SSE-C headers.
    pub(crate) fn read_key(
        &self,
        sys: &[(String, String)],
        bucket: &str,
        key: &str,
        headers: &HeaderMap,
        prefix: &str,
    ) -> Result<Option<(ObjectKey, SseHeaders)>, S3Error> {
        let get = |n: &str| sys.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        let customer = customer_key(headers, prefix)?;
        self.check_secure(customer.as_ref())?;
        let Some(kind) = get("sse").and_then(Kind::parse) else {
            if customer.is_some() {
                return Err(S3Error::invalid_request(
                    "The encryption parameters are not applicable to this object.",
                ));
            }
            return Ok(None);
        };
        let sealed =
            get("sse-key").ok_or_else(|| S3Error::internal().with_message("missing sealed key"))?;
        match kind {
            Kind::C => {
                let (ck, md5) = customer.ok_or_else(|| {
                    S3Error::invalid_request(
                        "The object was stored using a form of Server Side Encryption. The correct parameters must be provided to retrieve the object.",
                    )
                })?;
                let salt = get("sse-c-salt")
                    .and_then(|s| B64.decode(s).ok())
                    .unwrap_or_default();
                if get("sse-c-mac") != Some(customer_key_mac(&ck, &salt).as_str()) {
                    return Err(S3Error::invalid_request(
                        "The provided encryption key does not match the key used to encrypt the object.",
                    ));
                }
                let ok = ObjectKey::unseal(&c_kek(&ck, bucket, key), sealed)
                    .ok_or_else(S3Error::access_denied)?;
                Ok(Some((ok, sse_c_headers(&md5))))
            }
            Kind::S3 => {
                let kek = match get("sse-dek") {
                    // A data key wrapped by the KMS.
                    Some(w) => {
                        let wrapped = B64.decode(w).map_err(|_| {
                            S3Error::internal().with_message("bad wrapped data key")
                        })?;
                        let ctx = kms_context(bucket, key, get("sse-context"))?;
                        let kms_key = get("sse-kms-key").unwrap_or_default();
                        let dek = self
                            .kms_for(get("sse-kms"))?
                            .unwrap(kms_key, &wrapped, &ctx)
                            .map_err(kms_error)?;
                        dek_kek(&dek, bucket, key)
                    }
                    // Written before the KMS: sealed under the master key.
                    None => s3_kek(&self.master_key()?, bucket, key),
                };
                let ok = ObjectKey::unseal(&kek, sealed).ok_or_else(|| {
                    S3Error::internal().with_message("cannot unseal the object key")
                })?;
                Ok(Some((
                    ok,
                    s3_headers(
                        get("sse-alg").unwrap_or("AES256"),
                        get("sse-kms-key-id"),
                        get("sse-context"),
                    ),
                )))
            }
        }
    }
}

/// The encryption response headers of a stored version, without needing
/// its key (for responses that do not return content).
pub(crate) fn stored_headers(rec: &ObjectRecord) -> SseHeaders {
    match rec.sys("sse").and_then(Kind::parse) {
        Some(Kind::C) => sse_c_headers(rec.sys("sse-c-md5").unwrap_or("")),
        Some(Kind::S3) => s3_headers(
            rec.sys("sse-alg").unwrap_or("AES256"),
            rec.sys("sse-kms-key-id"),
            rec.sys("sse-context"),
        ),
        None => Vec::new(),
    }
}

/// `sys` key: the content format of an encrypted version or upload ("2"
/// for authenticated packages; absent for format 1). Only sizes are read
/// from it; the format that decrypts is the one sealed with the key.
pub(crate) const SYS_FORMAT: &str = "sse-format";

/// The system metadata recording `key`'s content format.
pub(crate) fn format_sys(key: &ObjectKey) -> Option<(String, String)> {
    key.authenticated()
        .then(|| (SYS_FORMAT.to_string(), key.format().to_string()))
}

/// Whether content described by `sys` is stored in sealed packages.
pub(crate) fn packaged(sys: &[(String, String)]) -> bool {
    sys.iter()
        .any(|(k, v)| k == SYS_FORMAT && v.parse::<u8>().is_ok_and(|f| f >= 2))
}

/// The plaintext size of a part stored in `stored` bytes, for a version or
/// upload with system metadata `sys`.
pub(crate) fn part_plain_size(sys: &[(String, String)], stored: u64) -> u64 {
    if packaged(sys) {
        sse::plain_size(stored).unwrap_or(stored)
    } else {
        stored
    }
}

enum Mode {
    Plain,
    Ctr(Keystream),
    Packages(Sealer, bool),
}

/// Encrypts a body source on the fly (when given a key) and reports the
/// plaintext MD5 as the ETag; without a key it passes data through.
pub(crate) struct EncryptBody<'a, B> {
    inner: &'a mut B,
    mode: Mode,
    md5: Md5,
    expected_md5: Option<[u8; 16]>,
    etag: Option<String>,
}

impl<'a, B: BodySource> EncryptBody<'a, B> {
    /// Encrypts `inner` as part `part` (1 for single PUTs). `expected_md5`
    /// (`Content-MD5`) is checked against the plaintext. `nonce` is random
    /// for each body.
    pub fn new(
        inner: &'a mut B,
        key: Option<&ObjectKey>,
        part: u32,
        expected_md5: Option<[u8; 16]>,
        nonce: [u8; 8],
    ) -> Self {
        let mode = match key {
            None => Mode::Plain,
            Some(k) if k.authenticated() => Mode::Packages(k.sealer(part, nonce), false),
            Some(k) => Mode::Ctr(k.stream(part, 0)),
        };
        Self {
            inner,
            mode,
            md5: Md5::new(),
            expected_md5,
            etag: None,
        }
    }

    fn finish_md5(&mut self) -> io::Result<()> {
        let digest: [u8; 16] = std::mem::take(&mut self.md5).finalize().into();
        if self.expected_md5.is_some_and(|m| m != digest) {
            return Err(io::Error::other(S3Error::bad_digest()));
        }
        self.etag = Some(digest.iter().map(|b| format!("{b:02x}")).collect());
        Ok(())
    }
}

impl<B: BodySource> BodySource for EncryptBody<'_, B> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            let chunk = match &self.mode {
                Mode::Packages(_, true) => return Ok(None),
                _ => self.inner.next_chunk().await?,
            };
            match (&mut self.mode, chunk) {
                (Mode::Plain, c) => return Ok(c),
                (Mode::Ctr(ks), Some(mut c)) => {
                    self.md5.update(&c);
                    ks.apply(&mut c);
                    return Ok(Some(c));
                }
                (Mode::Ctr(_), None) => {
                    self.finish_md5()?;
                    return Ok(None);
                }
                (Mode::Packages(s, _), Some(c)) => {
                    self.md5.update(&c);
                    let out = s.update(&c);
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                }
                (Mode::Packages(s, done), None) => {
                    let out = s.finish();
                    *done = true;
                    self.finish_md5()?;
                    return Ok(Some(out));
                }
            }
        }
    }

    fn trailing_headers(&self) -> Vec<(String, String)> {
        self.inner.trailing_headers()
    }

    fn etag_override(&self) -> Option<String> {
        // A compressing source underneath knows the plaintext's MD5.
        self.inner.etag_override().or_else(|| self.etag.clone())
    }

    fn trailing_sys(&self) -> Vec<(String, String)> {
        self.inner.trailing_sys()
    }
}

/// One part of a version's content: where it is stored, where its
/// (decrypted) bytes sit in the content, and its number.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Segment {
    stored: (u64, u64),
    inner: (u64, u64),
    part: u32,
}

/// The parts of a version's content, in stored and decrypted coordinates.
#[derive(Debug, Clone)]
pub(crate) struct Segments {
    segs: Vec<Segment>,
    packaged: bool,
}

impl Segments {
    /// The segments of `rec`. Packaged content must have possible stored
    /// sizes and increasing part numbers.
    pub fn of(rec: &ObjectRecord) -> Result<Self, S3Error> {
        let packaged = packaged(&rec.sys);
        let parts = rec.parts();
        let list: Vec<(u64, u32)> = if parts.is_empty() {
            vec![(rec.size, 1)]
        } else {
            parts.iter().map(|p| (p.size, p.number)).collect()
        };
        let corrupt = || S3Error::internal().with_message("corrupt encrypted object layout");
        let (mut at, mut inner, mut last) = (0u64, 0u64, 0u32);
        let mut segs = Vec::with_capacity(list.len());
        for (size, part) in list {
            let plain = if packaged {
                if part <= last {
                    return Err(corrupt());
                }
                sse::plain_size(size).ok_or_else(corrupt)?
            } else {
                size
            };
            segs.push(Segment {
                stored: (at, at + size),
                inner: (inner, inner + plain),
                part,
            });
            at += size;
            inner += plain;
            last = part;
        }
        Ok(Self { segs, packaged })
    }

    /// Size of the decrypted content.
    pub fn inner_size(&self) -> u64 {
        self.segs.last().map_or(0, |s| s.inner.1)
    }

    /// The stored range `[s, e)` holding decrypted content `[start, end)`
    /// (whole packages for packaged content).
    pub fn stored_range(&self, start: u64, end: u64) -> (u64, u64) {
        if !self.packaged {
            return (start, end);
        }
        if start >= end {
            return (0, 0);
        }
        let find = |x: u64| {
            self.segs
                .iter()
                .find(|s| s.inner.0 <= x && x < s.inner.1)
                .copied()
        };
        let s = find(start).map_or(0, |g| {
            g.stored.0 + (start - g.inner.0) / sse::PACKAGE * sse::SEALED
        });
        let e = find(end - 1).map_or(s, |g| {
            (g.stored.0 + ((end - 1 - g.inner.0) / sse::PACKAGE + 1) * sse::SEALED).min(g.stored.1)
        });
        (s, e)
    }
}

/// The sizes the record's `sys` claims must match the key's format (the
/// key's sealed format is authoritative).
pub(crate) fn check_format(rec: &ObjectRecord, key: Option<&ObjectKey>) -> Result<(), S3Error> {
    match key {
        Some(k) if k.authenticated() != packaged(&rec.sys) => Err(S3Error::internal()
            .with_message("the encrypted object's format does not match its key")),
        _ => Ok(()),
    }
}

/// Decrypts a content stream: for format 1, from stored byte `start`
/// (stored and decrypted offsets are the same); for packaged content, the
/// stored range from [`Segments::stored_range`], verifying every package and
/// returning decrypted bytes `[start, end)`. Passes data through without a
/// key.
pub(crate) struct DecryptStream<F> {
    inner: fs_store::ContentStream<F>,
    key: Option<ObjectKey>,
    segments: Segments,
    /// Stored position (packaged) or content position (format 1).
    pos: u64,
    stored_end: u64,
    want: (u64, u64),
    buf: Vec<u8>,
}

impl<F: DiskFile> DecryptStream<F> {
    pub fn new(
        inner: fs_store::ContentStream<F>,
        key: Option<ObjectKey>,
        segments: Segments,
        (start, end): (u64, u64),
        stored: (u64, u64),
    ) -> Self {
        let packaged = key.as_ref().is_some_and(ObjectKey::authenticated);
        Self {
            inner,
            key,
            segments,
            pos: if packaged { stored.0 } else { start },
            stored_end: stored.1,
            want: (start, end),
            buf: Vec::new(),
        }
    }

    fn decrypt_ctr(&mut self, key: &ObjectKey, data: &mut [u8]) {
        let mut done = 0usize;
        while done < data.len() {
            let pos = self.pos;
            let Some(g) = self
                .segments
                .segs
                .iter()
                .find(|g| g.stored.0 <= pos && pos < g.stored.1)
            else {
                break;
            };
            let n =
                usize::try_from((g.stored.1 - pos).min((data.len() - done) as u64)).unwrap_or(0);
            key.stream(g.part, pos - g.stored.0)
                .apply(&mut data[done..done + n]);
            done += n;
            self.pos += n as u64;
        }
    }

    async fn next_package(&mut self, key: &ObjectKey) -> fs_store::Result<Option<Vec<u8>>> {
        let corrupt = |m: &str| fs_store::StoreError::Corrupt(m.to_string());
        loop {
            if self.pos >= self.stored_end {
                return Ok(None);
            }
            let pos = self.pos;
            let g = self
                .segments
                .segs
                .iter()
                .find(|g| g.stored.0 <= pos && pos < g.stored.1)
                .copied()
                .ok_or_else(|| corrupt("encrypted read outside the content"))?;
            let seq = (pos - g.stored.0) / sse::SEALED;
            let len = (g.stored.1 - pos).min(sse::SEALED);
            let last = pos + len == g.stored.1;
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            while self.buf.len() < len {
                match self.inner.next().await? {
                    Some(c) => self.buf.extend_from_slice(&c),
                    None => return Err(corrupt("encrypted content ended early")),
                }
            }
            let plain = key
                .opener(g.part)
                .open(seq, last, &self.buf[..len])
                .ok_or_else(|| {
                    corrupt("encrypted content failed authentication (altered or corrupt)")
                })?;
            self.buf.drain(..len);
            self.pos += len as u64;
            // Trim to the bytes asked for.
            let at = g.inner.0 + seq * sse::PACKAGE;
            let s = usize::try_from(self.want.0.saturating_sub(at)).unwrap_or(usize::MAX);
            let e = usize::try_from(self.want.1.saturating_sub(at)).unwrap_or(usize::MAX);
            let e = e.min(plain.len());
            if s < e {
                return Ok(Some(plain[s..e].to_vec()));
            }
        }
    }

    /// The next decrypted chunk.
    pub async fn next(&mut self) -> fs_store::Result<Option<Vec<u8>>> {
        let Some(key) = self.key.clone() else {
            return self.inner.next().await;
        };
        if key.authenticated() {
            return self.next_package(&key).await;
        }
        match self.inner.next().await? {
            Some(mut c) => {
                self.decrypt_ctr(&key, &mut c);
                Ok(Some(c))
            }
            None => Ok(None),
        }
    }
}

impl<F: DiskFile + std::fmt::Debug + 'static> BodySource for DecryptStream<F> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.next()
            .await
            .map_err(|e| io::Error::other(e.to_string()))
    }
}
