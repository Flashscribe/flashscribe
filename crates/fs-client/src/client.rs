//! A small S3 client over `ureq`: signed requests with streaming bodies,
//! error decoding, listings, and multipart uploads for large objects.

use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::sign::{Signer, hex, uri_encode};

/// Objects above this size are uploaded in parts.
pub const MULTIPART_THRESHOLD: u64 = 64 * 1024 * 1024;
/// Part size for multipart uploads.
pub const PART_SIZE: usize = 16 * 1024 * 1024;

/// A request body.
pub enum Body {
    /// No body.
    Empty,
    /// In-memory bytes (signed with their SHA-256).
    Bytes(Vec<u8>),
    /// A stream of known length (sent as UNSIGNED-PAYLOAD).
    Reader(Box<dyn Read + Send>, u64),
}

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => f.write_str("Empty"),
            Self::Bytes(b) => write!(f, "Bytes({})", b.len()),
            Self::Reader(_, n) => write!(f, "Reader({n})"),
        }
    }
}

/// A client for one server.
#[derive(Debug)]
pub struct Client {
    agent: ureq::Agent,
    base: String,
    host: String,
    signer: Signer,
}

/// What [`Client::put_checked`] stored.
#[derive(Debug, Clone)]
pub struct Stored {
    /// The target's ETag, without quotes.
    pub etag: String,
    /// MD5 of the whole content, hex.
    pub md5: String,
    /// The target's version id, when the bucket is versioned.
    pub version_id: Option<String>,
}

/// An S3 error response.
#[derive(Debug, Clone)]
pub struct S3Error {
    /// HTTP status.
    pub status: u16,
    /// S3 error code.
    pub code: String,
    /// Message.
    pub message: String,
}

impl std::fmt::Display for S3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code.is_empty() {
            write!(f, "server returned {}", self.status)
        } else {
            write!(f, "{} ({}): {}", self.code, self.status, self.message)
        }
    }
}

impl From<S3Error> for String {
    fn from(e: S3Error) -> Self {
        e.to_string()
    }
}

/// Text of the first `<tag>` element in `xml` (unescaped).
pub fn tag(xml: &str, tag: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    doc.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == tag)
        .map(|n| n.text().unwrap_or("").to_string())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One listed object (or version).
#[derive(Debug, Clone, Default)]
pub struct Entry {
    /// Key (or common prefix, ending in the delimiter).
    pub key: String,
    /// Size.
    pub size: u64,
    /// ETag without quotes.
    pub etag: String,
    /// `LastModified` as given.
    pub modified: String,
    /// Storage class.
    pub class: String,
    /// A common prefix rather than an object.
    pub prefix: bool,
    /// Version id (version listings).
    pub version_id: Option<String>,
    /// Whether the version is the latest.
    pub latest: bool,
    /// A delete marker (version listings).
    pub delete_marker: bool,
}

impl Client {
    /// A client for `url` with these credentials.
    pub fn new(agent: ureq::Agent, url: &str, access_key: &str, secret_key: &str) -> Self {
        let base = url.trim_end_matches('/').to_string();
        let host = base
            .split_once("://")
            .map_or(base.as_str(), |(_, h)| h)
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string();
        Self {
            agent,
            base,
            host,
            signer: Signer {
                access_key: access_key.to_string(),
                secret_key: secret_key.to_string(),
                region: "us-east-1".into(),
                session_token: None,
            },
        }
    }

    /// Uses temporary credentials' session token.
    #[must_use]
    pub fn with_session_token(mut self, token: Option<String>) -> Self {
        self.signer.session_token = token.filter(|t| !t.is_empty());
        self
    }

    /// The path for a bucket and key.
    fn path(bucket: &str, key: &str) -> String {
        match (bucket.is_empty(), key.is_empty()) {
            (true, _) => "/".into(),
            (false, true) => format!("/{bucket}"),
            (false, false) => format!("/{bucket}/{key}"),
        }
    }

    /// Sends a request; non-2xx answers become errors.
    pub fn call(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: Body,
    ) -> Result<ureq::Response, S3Error> {
        let path = Self::path(bucket, key);
        let q: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let payload = match &body {
            Body::Empty => hex(&sha2::Digest::finalize(
                <sha2::Sha256 as sha2::Digest>::new(),
            )),
            Body::Bytes(b) => hex(&<sha2::Sha256 as sha2::Digest>::digest(b)),
            Body::Reader(..) => "UNSIGNED-PAYLOAD".into(),
        };
        // Every request with a body in memory carries its Content-MD5 (S3
        // requires it on legal hold, retention, multi-object delete and
        // other configuration calls; MinIO enforces that), unless the
        // caller set one.
        let mut headers: Vec<(&str, String)> = headers.to_vec();
        if let Body::Bytes(b) = &body
            && !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-md5"))
        {
            use base64::Engine;
            use md5::Digest;
            let md5 = md5::Md5::digest(b);
            headers.push((
                "content-md5",
                base64::engine::general_purpose::STANDARD.encode(md5),
            ));
        }
        let headers = &headers[..];
        // A repeated header keeps its last value: that is what the HTTP
        // client sends, so it is what gets signed.
        let headers: Vec<(&str, String)> = headers
            .iter()
            .enumerate()
            .filter(|(i, (k, _))| {
                !headers[i + 1..]
                    .iter()
                    .any(|(later, _)| later.eq_ignore_ascii_case(k))
            })
            .map(|(_, h)| h.clone())
            .collect();
        let signed: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| {
                let k = k.to_ascii_lowercase();
                k.starts_with("x-amz-") || k == "content-md5" || k == "content-type"
            })
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        let auth = self
            .signer
            .sign(method, &self.host, &path, &q, &signed, &payload, now_secs());
        let qs = q
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    uri_encode(k, true)
                } else {
                    format!("{}={}", uri_encode(k, true), uri_encode(v, true))
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        let url = format!(
            "{}{}{}{qs}",
            self.base,
            uri_encode(&path, false),
            if qs.is_empty() { "" } else { "?" }
        );
        let mut req = self.agent.request(method, &url);
        for (k, v) in &headers {
            req = req.set(k, v);
        }
        for (k, v) in &auth {
            req = req.set(k, v);
        }
        let result = match body {
            Body::Empty => req.call(),
            Body::Bytes(b) => req.send_bytes(&b),
            Body::Reader(r, len) => req.set("content-length", &len.to_string()).send(r),
        };
        match result {
            Ok(r) => Ok(r),
            Err(ureq::Error::Status(status, r)) => {
                let text = r.into_string().unwrap_or_default();
                Err(S3Error {
                    status,
                    code: tag(&text, "Code").unwrap_or_default(),
                    message: tag(&text, "Message").unwrap_or(text),
                })
            }
            Err(e) => Err(S3Error {
                status: 0,
                code: "ConnectionError".into(),
                message: e.to_string(),
            }),
        }
    }

    /// A request returning an XML (or text) body.
    pub fn text(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: Body,
    ) -> Result<String, S3Error> {
        let r = self.call(method, bucket, key, query, headers, body)?;
        r.into_string().map_err(|e| S3Error {
            status: 0,
            code: "ReadError".into(),
            message: e.to_string(),
        })
    }

    /// All bucket names with creation dates.
    pub fn list_buckets(&self) -> Result<Vec<(String, String)>, S3Error> {
        let xml = self.text("GET", "", "", &[], &[], Body::Empty)?;
        let doc = roxmltree::Document::parse(&xml).map_err(|e| S3Error {
            status: 0,
            code: "BadXML".into(),
            message: e.to_string(),
        })?;
        Ok(doc
            .descendants()
            .filter(|n| n.tag_name().name() == "Bucket")
            .map(|b| {
                let t = |n: &str| {
                    b.children()
                        .find(|c| c.tag_name().name() == n)
                        .and_then(|c| c.text())
                        .unwrap_or("")
                        .to_string()
                };
                (t("Name"), t("CreationDate"))
            })
            .collect())
    }

    /// Objects (and common prefixes, unless `recursive`) under `prefix`.
    pub fn list(&self, bucket: &str, prefix: &str, recursive: bool) -> Result<Vec<Entry>, S3Error> {
        let mut out = Vec::new();
        self.list_pages(bucket, prefix, recursive, |page| {
            out.extend(page);
            Ok::<(), S3Error>(())
        })?;
        Ok(out)
    }

    /// Like [`Client::list`], one page (up to 1,000 entries) at a time, so
    /// huge buckets need no memory for the whole listing.
    pub fn list_pages<E: From<S3Error>>(
        &self,
        bucket: &str,
        prefix: &str,
        recursive: bool,
        mut each: impl FnMut(Vec<Entry>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut token: Option<String> = None;
        loop {
            let mut out = Vec::new();
            let mut q: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", prefix)];
            if !recursive {
                q.push(("delimiter", "/"));
            }
            if let Some(t) = &token {
                q.push(("continuation-token", t));
            }
            let xml = self.text("GET", bucket, "", &q, &[], Body::Empty)?;
            let doc = roxmltree::Document::parse(&xml).map_err(|e| S3Error {
                status: 0,
                code: "BadXML".into(),
                message: e.to_string(),
            })?;
            for n in doc.root_element().children().filter(|n| n.is_element()) {
                let t = |name: &str| {
                    n.descendants()
                        .find(|c| c.tag_name().name() == name)
                        .and_then(|c| c.text())
                        .unwrap_or("")
                        .to_string()
                };
                match n.tag_name().name() {
                    "Contents" => out.push(Entry {
                        key: t("Key"),
                        size: t("Size").parse().unwrap_or(0),
                        etag: t("ETag").trim_matches('"').to_string(),
                        modified: t("LastModified"),
                        class: t("StorageClass"),
                        latest: true,
                        ..Entry::default()
                    }),
                    "CommonPrefixes" => out.push(Entry {
                        key: t("Prefix"),
                        prefix: true,
                        ..Entry::default()
                    }),
                    _ => {}
                }
            }
            each(out)?;
            token = tag(&xml, "NextContinuationToken")
                .filter(|_| tag(&xml, "IsTruncated").as_deref() == Some("true"));
            if token.is_none() {
                break;
            }
        }
        Ok(())
    }

    /// Every version and delete marker under `prefix`, keys ascending and
    /// each key's versions newest first.
    pub fn list_versions(&self, bucket: &str, prefix: &str) -> Result<Vec<Entry>, S3Error> {
        let mut out = Vec::new();
        self.list_versions_pages(bucket, prefix, |page| {
            out.extend(page);
            Ok::<(), S3Error>(())
        })?;
        Ok(out)
    }

    /// Like [`Client::list_versions`], one page at a time. A key's versions
    /// may straddle two pages.
    pub fn list_versions_pages<E: From<S3Error>>(
        &self,
        bucket: &str,
        prefix: &str,
        mut each: impl FnMut(Vec<Entry>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut markers: Option<(String, String)> = None;
        loop {
            let mut out = Vec::new();
            let mut q: Vec<(&str, &str)> = vec![("versions", ""), ("prefix", prefix)];
            if let Some((k, v)) = &markers {
                q.push(("key-marker", k));
                q.push(("version-id-marker", v));
            }
            let xml = self.text("GET", bucket, "", &q, &[], Body::Empty)?;
            let doc = roxmltree::Document::parse(&xml).map_err(|e| S3Error {
                status: 0,
                code: "BadXML".into(),
                message: e.to_string(),
            })?;
            for n in doc.root_element().children().filter(|n| n.is_element()) {
                let name = n.tag_name().name();
                if name != "Version" && name != "DeleteMarker" {
                    continue;
                }
                let t = |c: &str| {
                    n.children()
                        .find(|x| x.tag_name().name() == c)
                        .and_then(|x| x.text())
                        .unwrap_or("")
                        .to_string()
                };
                out.push(Entry {
                    key: t("Key"),
                    size: t("Size").parse().unwrap_or(0),
                    etag: t("ETag").trim_matches('"').to_string(),
                    modified: t("LastModified"),
                    class: t("StorageClass"),
                    version_id: Some(t("VersionId")),
                    latest: t("IsLatest") == "true",
                    delete_marker: name == "DeleteMarker",
                    prefix: false,
                });
            }
            each(out)?;
            if tag(&xml, "IsTruncated").as_deref() != Some("true") {
                break;
            }
            markers = Some((
                tag(&xml, "NextKeyMarker").unwrap_or_default(),
                tag(&xml, "NextVersionIdMarker").unwrap_or_default(),
            ));
        }
        Ok(())
    }

    /// Uploads `len` bytes from `reader`, in parts when large.
    pub fn put(
        &self,
        bucket: &str,
        key: &str,
        reader: Box<dyn Read + Send>,
        len: Option<u64>,
        headers: &[(&str, String)],
    ) -> Result<String, S3Error> {
        self.put_with(bucket, key, reader, len, headers, &[])
    }

    /// [`Client::put`] with `query` added to the PUT (or to the multipart
    /// upload's create and complete requests), as a replica's `versionId`.
    pub fn put_with(
        &self,
        bucket: &str,
        key: &str,
        mut reader: Box<dyn Read + Send>,
        len: Option<u64>,
        headers: &[(&str, String)],
        query: &[(&str, &str)],
    ) -> Result<String, S3Error> {
        let io = |e: std::io::Error| S3Error {
            status: 0,
            code: "ReadError".into(),
            message: e.to_string(),
        };
        if let Some(n) = len
            && n <= MULTIPART_THRESHOLD
        {
            let r = self.call("PUT", bucket, key, query, headers, Body::Reader(reader, n))?;
            return Ok(r.header("etag").unwrap_or("").trim_matches('"').to_string());
        }
        // Unknown or large size: multipart.
        let xml = self.text(
            "POST",
            bucket,
            key,
            &[&[("uploads", "")], query].concat(),
            headers,
            Body::Empty,
        )?;
        let id = tag(&xml, "UploadId").unwrap_or_default();
        let mut parts = Vec::new();
        let result: Result<(), S3Error> = (|| {
            for number in 1u32.. {
                let mut buf = Vec::with_capacity(PART_SIZE);
                (&mut reader)
                    .take(PART_SIZE as u64)
                    .read_to_end(&mut buf)
                    .map_err(io)?;
                if buf.is_empty() && number > 1 {
                    break;
                }
                let last = buf.len() < PART_SIZE;
                let n = number.to_string();
                let r = self.call(
                    "PUT",
                    bucket,
                    key,
                    &[("partNumber", &n), ("uploadId", &id)],
                    &[],
                    Body::Bytes(buf),
                )?;
                parts.push((number, r.header("etag").unwrap_or("").to_string()));
                if last {
                    break;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = self.call(
                "DELETE",
                bucket,
                key,
                &[("uploadId", &id)],
                &[],
                Body::Empty,
            );
            return Err(e);
        }
        let mut doc = String::from("<CompleteMultipartUpload>");
        for (n, e) in &parts {
            doc.push_str(&format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>"
            ));
        }
        doc.push_str("</CompleteMultipartUpload>");
        let xml = self.text(
            "POST",
            bucket,
            key,
            &[&[("uploadId", id.as_str())], query].concat(),
            &[],
            Body::Bytes(doc.into_bytes()),
        )?;
        if let Some(code) = tag(&xml, "Code") {
            return Err(S3Error {
                status: 200,
                code,
                message: tag(&xml, "Message").unwrap_or_default(),
            });
        }
        Ok(tag(&xml, "ETag")
            .unwrap_or_default()
            .trim_matches('"')
            .to_string())
    }

    /// Uploads a stream with every request's `Content-MD5` set, so the
    /// server verifies each byte it stores. Returns `(etag, md5 of all the
    /// bytes)`. Small objects are buffered and sent in one PUT; larger ones
    /// in parts.
    pub fn put_checked(
        &self,
        bucket: &str,
        key: &str,
        mut reader: Box<dyn Read + Send>,
        headers: &[(&str, String)],
    ) -> Result<Stored, S3Error> {
        use base64::Engine;
        use md5::{Digest, Md5};
        let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
        let io = |e: std::io::Error| S3Error {
            status: 0,
            code: "ReadError".into(),
            message: e.to_string(),
        };
        let mut whole = Md5::new();
        let mut first = Vec::new();
        (&mut reader)
            .take(MULTIPART_THRESHOLD + 1)
            .read_to_end(&mut first)
            .map_err(io)?;
        if first.len() as u64 <= MULTIPART_THRESHOLD {
            let digest = Md5::digest(&first);
            let mut h: Vec<(&str, String)> = headers.to_vec();
            h.push(("content-md5", b64(&digest)));
            let r = self.call("PUT", bucket, key, &[], &h, Body::Bytes(first))?;
            return Ok(Stored {
                etag: r.header("etag").unwrap_or("").trim_matches('"').to_string(),
                md5: hex(&digest),
                version_id: r.header("x-amz-version-id").map(str::to_string),
            });
        }
        let xml = self.text(
            "POST",
            bucket,
            key,
            &[("uploads", "")],
            headers,
            Body::Empty,
        )?;
        let id = tag(&xml, "UploadId").unwrap_or_default();
        let mut pending = first;
        let mut parts = Vec::new();
        let result: Result<(), S3Error> = (|| {
            let mut number = 1u32;
            let mut eof = false;
            loop {
                while pending.len() < PART_SIZE && !eof {
                    let mut chunk = Vec::with_capacity(PART_SIZE);
                    (&mut reader)
                        .take((PART_SIZE - pending.len()) as u64)
                        .read_to_end(&mut chunk)
                        .map_err(io)?;
                    eof = chunk.is_empty();
                    pending.extend_from_slice(&chunk);
                }
                if pending.is_empty() {
                    break;
                }
                let n = pending.len().min(PART_SIZE);
                let part: Vec<u8> = pending.drain(..n).collect();
                whole.update(&part);
                let digest = Md5::digest(&part);
                let num = number.to_string();
                let r = self.call(
                    "PUT",
                    bucket,
                    key,
                    &[("partNumber", &num), ("uploadId", &id)],
                    &[("content-md5", b64(&digest))],
                    Body::Bytes(part),
                )?;
                parts.push((number, r.header("etag").unwrap_or("").to_string()));
                number += 1;
                if eof && pending.is_empty() {
                    break;
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = self.call(
                "DELETE",
                bucket,
                key,
                &[("uploadId", &id)],
                &[],
                Body::Empty,
            );
            return Err(e);
        }
        let mut doc = String::from("<CompleteMultipartUpload>");
        for (n, e) in &parts {
            doc.push_str(&format!(
                "<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>"
            ));
        }
        doc.push_str("</CompleteMultipartUpload>");
        let r = self.call(
            "POST",
            bucket,
            key,
            &[("uploadId", &id)],
            &[],
            Body::Bytes(doc.into_bytes()),
        )?;
        let version_id = r.header("x-amz-version-id").map(str::to_string);
        let xml = r.into_string().map_err(io)?;
        if let Some(code) = tag(&xml, "Code") {
            return Err(S3Error {
                status: 200,
                code,
                message: tag(&xml, "Message").unwrap_or_default(),
            });
        }
        Ok(Stored {
            etag: tag(&xml, "ETag")
                .unwrap_or_default()
                .trim_matches('"')
                .to_string(),
            md5: hex(&whole.finalize()),
            version_id,
        })
    }

    /// A presigned GET URL.
    pub fn presign_get(&self, bucket: &str, key: &str, expires: u64) -> String {
        let path = Self::path(bucket, key);
        let q = self
            .signer
            .presign("GET", &self.host, &path, expires, now_secs());
        format!("{}{}?{q}", self.base, uri_encode(&path, false))
    }

    /// Raw GET of an unsigned path (health probes).
    pub fn probe(&self, path: &str) -> Result<u16, S3Error> {
        match self.agent.get(&format!("{}{path}", self.base)).call() {
            Ok(r) => Ok(r.status()),
            Err(ureq::Error::Status(s, _)) => Ok(s),
            Err(e) => Err(S3Error {
                status: 0,
                code: "ConnectionError".into(),
                message: e.to_string(),
            }),
        }
    }
}
