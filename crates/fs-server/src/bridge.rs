//! A file-system view of the S3 API for the SFTP and FTP front ends.
//!
//! Every operation is a real S3 request, signed with the logged-in user's
//! credentials and handled in-process by the [`S3Service`]: authorization
//! (IAM, bucket policies, OPA), encryption, quotas, object lock, events and
//! the audit log apply exactly as they do over HTTP.
//!
//! The layout: the root lists the buckets the user can see; each bucket is a
//! directory; below it, `/` in keys separates directories. A directory exists
//! when some key lies below it, or as an empty marker object `dir/`
//! (`mkdir`). Large uploads go up as multipart uploads part by part.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::BodyExt;

use fs_client::sign::{Signer, uri_encode};
use fs_s3::body::Raw;

use crate::Slots;

/// Size of the parts of a multipart upload (and the threshold for one).
pub const PART_SIZE: usize = 8 * 1024 * 1024;
const HOST: &str = "flashscribe.internal";

/// Why an operation failed, as file-system front ends report it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsError {
    /// No such file, directory or bucket.
    NotFound,
    /// Access denied.
    Denied,
    /// Already exists.
    Exists,
    /// A directory or bucket that is not empty.
    NotEmpty,
    /// Not something this view can do.
    Unsupported(String),
    /// Anything else (the S3 error code and message).
    Other(String),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("no such file or directory"),
            Self::Denied => f.write_str("access denied"),
            Self::Exists => f.write_str("already exists"),
            Self::NotEmpty => f.write_str("directory not empty"),
            Self::Unsupported(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

/// A file or directory.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The last path component.
    pub name: String,
    /// A directory (bucket or prefix)?
    pub dir: bool,
    /// Size in bytes (0 for directories).
    pub size: u64,
    /// Last modification, seconds since the epoch (0 if unknown).
    pub mtime: u64,
}

/// A resolved path: the root, a bucket, or a key in a bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loc {
    /// `/`.
    Root,
    /// `/bucket`.
    Bucket(String),
    /// `/bucket/key` (the key has no trailing slash).
    Key(String, String),
}

impl Loc {
    /// The normalized absolute path.
    pub fn path(&self) -> String {
        match self {
            Self::Root => "/".into(),
            Self::Bucket(b) => format!("/{b}"),
            Self::Key(b, k) => format!("/{b}/{k}"),
        }
    }
}

/// Resolves `path` (absolute, or relative to `cwd`), with `.` and `..`.
pub fn resolve(cwd: &str, path: &str) -> Loc {
    let full = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{cwd}/{path}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for p in full.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    match parts.as_slice() {
        [] => Loc::Root,
        [b] => Loc::Bucket((*b).to_string()),
        [b, rest @ ..] => Loc::Key((*b).to_string(), rest.join("/")),
    }
}

/// A response, read whole.
struct Reply {
    status: u16,
    headers: http::HeaderMap,
    body: Bytes,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn error(&self) -> FsError {
        let text = self.text();
        let code = fs_client::client::tag(&text, "Code").unwrap_or_default();
        match (self.status, code.as_str()) {
            (404, _) => FsError::NotFound,
            (_, "AccessDenied" | "AllAccessDisabled") | (403, "") => FsError::Denied,
            (409, "BucketNotEmpty") => FsError::NotEmpty,
            (409, "BucketAlreadyOwnedByYou" | "BucketAlreadyExists") => FsError::Exists,
            _ => FsError::Other(format!(
                "{} {}",
                if code.is_empty() {
                    self.status.to_string()
                } else {
                    code
                },
                fs_client::client::tag(&text, "Message").unwrap_or_default()
            )),
        }
    }
}

/// Reaches the S3 service of this server.
pub struct Bridge {
    slots: Arc<Slots>,
    region: String,
}

impl Bridge {
    /// A bridge to the service in `slots` (S3 requests sign for `region`).
    pub fn new(slots: Arc<Slots>, region: String) -> Arc<Self> {
        Arc::new(Self { slots, region })
    }

    async fn send(&self, parts: http::request::Parts, body: Bytes) -> Result<Reply, FsError> {
        let svc = self
            .slots
            .service
            .get()
            .ok_or_else(|| FsError::Other("the server is starting".into()))?;
        let resp = svc.handle_parts(parts, Raw::Bytes(Some(body))).await;
        let (p, b) = resp.into_parts();
        let body = b
            .collect()
            .await
            .map_err(|e| FsError::Other(e.to_string()))?
            .to_bytes();
        Ok(Reply {
            status: p.status.as_u16(),
            headers: p.headers,
            body,
        })
    }

    /// Logs `user` in: an access key and its secret key, or (when an LDAP
    /// directory is configured) an LDAP user name and password, which gets
    /// temporary credentials from STS.
    pub async fn login(
        self: &Arc<Self>,
        user: &str,
        password: &str,
        peer: SocketAddr,
    ) -> Result<Session, FsError> {
        if user.is_empty() || password.is_empty() {
            return Err(FsError::Denied);
        }
        let s = Session {
            bridge: self.clone(),
            signer: Signer {
                access_key: user.into(),
                secret_key: password.into(),
                region: self.region.clone(),
                session_token: None,
            },
            peer,
        };
        // Any answer but a credentials error means the keys are good (the
        // user may be allowed nothing, which each operation then reports).
        let r = s.call("GET", "", "", &[], &[], Bytes::new()).await?;
        let text = r.text();
        let code = fs_client::client::tag(&text, "Code").unwrap_or_default();
        if !matches!(
            code.as_str(),
            "InvalidAccessKeyId" | "SignatureDoesNotMatch" | "InvalidToken" | "InvalidTokenId"
        ) {
            return Ok(s);
        }
        self.ldap_login(user, password, peer).await
    }

    async fn ldap_login(
        self: &Arc<Self>,
        user: &str,
        password: &str,
        peer: SocketAddr,
    ) -> Result<Session, FsError> {
        let form = format!(
            "Action=AssumeRoleWithLDAPIdentity&Version=2011-06-15&LDAPUsername={}&LDAPPassword={}",
            uri_encode(user, true),
            uri_encode(password, true)
        );
        let (mut parts, ()) = http::Request::builder()
            .method("POST")
            .uri("/")
            .header("host", HOST)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("content-length", form.len().to_string())
            .body(())
            .map_err(|e| FsError::Other(e.to_string()))?
            .into_parts();
        parts.extensions.insert(peer);
        let r = self.send(parts, Bytes::from(form)).await?;
        let text = r.text();
        let get = |t| fs_client::client::tag(&text, t).unwrap_or_default();
        if r.status != 200 || get("AccessKeyId").is_empty() {
            return Err(FsError::Denied);
        }
        Ok(Session {
            bridge: self.clone(),
            signer: Signer {
                access_key: get("AccessKeyId"),
                secret_key: get("SecretAccessKey"),
                region: self.region.clone(),
                session_token: Some(get("SessionToken")),
            },
            peer,
        })
    }
}

/// A logged-in user's view.
#[derive(Clone)]
pub struct Session {
    bridge: Arc<Bridge>,
    signer: Signer,
    peer: SocketAddr,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn path_of(bucket: &str, key: &str) -> String {
    match (bucket.is_empty(), key.is_empty()) {
        (true, _) => "/".into(),
        (false, true) => format!("/{bucket}"),
        (false, false) => format!("/{bucket}/{key}"),
    }
}

/// The children of `xml`'s elements named `name`, as (child tag, text) lists.
fn records(xml: &str, name: &str) -> Vec<Vec<(String, String)>> {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    doc.descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == name)
        .map(|n| {
            n.children()
                .filter(|c| c.is_element())
                .map(|c| {
                    (
                        c.tag_name().name().to_string(),
                        c.text().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .collect()
}

fn field<'a>(r: &'a [(String, String)], name: &str) -> &'a str {
    r.iter()
        .find(|(k, _)| k == name)
        .map_or("", |(_, v)| v.as_str())
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    async fn call(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<Reply, FsError> {
        let path = path_of(bucket, key);
        let q: Vec<(String, String)> = query
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let payload = if body.is_empty() {
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string()
        } else {
            "UNSIGNED-PAYLOAD".to_string()
        };
        let signed: Vec<(String, String)> = headers
            .iter()
            .filter(|(k, _)| k.starts_with("x-amz-") || *k == "content-type")
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        let auth = self
            .signer
            .sign(method, HOST, &path, &q, &signed, &payload, now_secs());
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
        let uri = format!(
            "{}{}{qs}",
            uri_encode(&path, false),
            if qs.is_empty() { "" } else { "?" }
        );
        let mut b = http::Request::builder()
            .method(method)
            .uri(uri)
            .header("host", HOST)
            .header("user-agent", "flashscribe-files")
            .header("content-length", body.len().to_string());
        for (k, v) in headers.iter().map(|(k, v)| (*k, v.as_str())) {
            b = b.header(k, v);
        }
        for (k, v) in &auth {
            b = b.header(k.as_str(), v.as_str());
        }
        let (mut parts, ()) = b
            .body(())
            .map_err(|e| FsError::Other(e.to_string()))?
            .into_parts();
        parts.extensions.insert(self.peer);
        self.bridge.send(parts, body).await
    }

    async fn ok(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &[(&str, &str)],
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<Reply, FsError> {
        let r = self.call(method, bucket, key, query, headers, body).await?;
        if (200..300).contains(&r.status) {
            Ok(r)
        } else {
            Err(r.error())
        }
    }

    /// The buckets the user can list.
    pub async fn buckets(&self) -> Result<Vec<Entry>, FsError> {
        let r = self.ok("GET", "", "", &[], &[], Bytes::new()).await?;
        Ok(records(&r.text(), "Bucket")
            .iter()
            .map(|b| Entry {
                name: field(b, "Name").to_string(),
                dir: true,
                size: 0,
                mtime: fs_s3::time::parse_iso8601(field(b, "CreationDate")).unwrap_or(0) / 1000,
            })
            .collect())
    }

    /// One page of `prefix`'s children: (entries, continuation token).
    async fn list_page(
        &self,
        bucket: &str,
        prefix: &str,
        token: Option<&str>,
        max: usize,
    ) -> Result<(Vec<Entry>, Option<String>), FsError> {
        let max = max.to_string();
        let mut q = vec![
            ("list-type", "2"),
            ("delimiter", "/"),
            ("prefix", prefix),
            ("max-keys", max.as_str()),
        ];
        if let Some(t) = token {
            q.push(("continuation-token", t));
        }
        let r = self.ok("GET", bucket, "", &q, &[], Bytes::new()).await?;
        let text = r.text();
        let mut out = Vec::new();
        for p in records(&text, "CommonPrefixes") {
            let name = field(&p, "Prefix")
                .strip_prefix(prefix)
                .unwrap_or("")
                .trim_end_matches('/');
            if !name.is_empty() {
                out.push(Entry {
                    name: name.to_string(),
                    dir: true,
                    size: 0,
                    mtime: 0,
                });
            }
        }
        for c in records(&text, "Contents") {
            let name = field(&c, "Key").strip_prefix(prefix).unwrap_or("");
            // The directory's own marker is not a child.
            if name.is_empty() || name.contains('/') {
                continue;
            }
            out.push(Entry {
                name: name.to_string(),
                dir: false,
                size: field(&c, "Size").parse().unwrap_or(0),
                mtime: fs_s3::time::parse_iso8601(field(&c, "LastModified")).unwrap_or(0) / 1000,
            });
        }
        let next = (fs_client::client::tag(&text, "IsTruncated").as_deref() == Some("true"))
            .then(|| fs_client::client::tag(&text, "NextContinuationToken"))
            .flatten();
        Ok((out, next))
    }

    /// The contents of a directory.
    pub async fn list(&self, loc: &Loc) -> Result<Vec<Entry>, FsError> {
        let (bucket, prefix) = match loc {
            Loc::Root => return self.buckets().await,
            Loc::Bucket(b) => (b.as_str(), String::new()),
            Loc::Key(b, k) => (b.as_str(), format!("{k}/")),
        };
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let (mut page, next) = self
                .list_page(bucket, &prefix, token.as_deref(), 1000)
                .await?;
            out.append(&mut page);
            match next {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        if out.is_empty() && !prefix.is_empty() {
            // An empty directory is its marker; nothing at all is no directory.
            self.stat(loc).await?;
        }
        Ok(out)
    }

    /// The object at `bucket/key`, if any.
    async fn head(&self, bucket: &str, key: &str) -> Result<Option<Entry>, FsError> {
        let r = self
            .call("HEAD", bucket, key, &[], &[], Bytes::new())
            .await?;
        match r.status {
            200 => Ok(Some(Entry {
                name: key.rsplit('/').next().unwrap_or(key).to_string(),
                dir: false,
                size: r
                    .header("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0),
                mtime: r
                    .header("last-modified")
                    .and_then(fs_s3::time::parse_http_date)
                    .unwrap_or(0)
                    / 1000,
            })),
            404 => Ok(None),
            403 => Err(FsError::Denied),
            _ => Err(r.error()),
        }
    }

    /// What is at `loc`.
    pub async fn stat(&self, loc: &Loc) -> Result<Entry, FsError> {
        match loc {
            Loc::Root => Ok(Entry {
                name: "/".into(),
                dir: true,
                size: 0,
                mtime: 0,
            }),
            Loc::Bucket(b) => {
                let r = self.call("HEAD", b, "", &[], &[], Bytes::new()).await?;
                match r.status {
                    200 => Ok(Entry {
                        name: b.clone(),
                        dir: true,
                        size: 0,
                        mtime: 0,
                    }),
                    404 => Err(FsError::NotFound),
                    _ => Err(FsError::Denied),
                }
            }
            Loc::Key(b, k) => {
                if let Some(e) = self.head(b, k).await? {
                    return Ok(e);
                }
                let name = k.rsplit('/').next().unwrap_or(k).to_string();
                let dir = Entry {
                    name,
                    dir: true,
                    size: 0,
                    mtime: 0,
                };
                // A directory: its marker, or anything below it.
                let (page, _) = self.list_page(b, &format!("{k}/"), None, 1).await?;
                if !page.is_empty() {
                    return Ok(dir);
                }
                match self.head(b, &format!("{k}/")).await? {
                    Some(m) => Ok(Entry {
                        mtime: m.mtime,
                        ..dir
                    }),
                    None => Err(FsError::NotFound),
                }
            }
        }
    }

    /// Up to `len` bytes of an object from `offset` (fewer at its end).
    pub async fn read(
        &self,
        bucket: &str,
        key: &str,
        offset: u64,
        len: u64,
    ) -> Result<Bytes, FsError> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let range = format!("bytes={offset}-{}", offset + len - 1);
        let r = self
            .call("GET", bucket, key, &[], &[("range", range)], Bytes::new())
            .await?;
        match r.status {
            200 | 206 => Ok(r.body),
            416 => Ok(Bytes::new()),
            _ => Err(r.error()),
        }
    }

    /// Writes a whole object.
    pub async fn put(&self, bucket: &str, key: &str, data: Bytes) -> Result<(), FsError> {
        self.ok("PUT", bucket, key, &[], &[], data)
            .await
            .map(|_| ())
    }

    /// Starts a multipart upload; returns its id.
    pub async fn create_upload(&self, bucket: &str, key: &str) -> Result<String, FsError> {
        let r = self
            .ok("POST", bucket, key, &[("uploads", "")], &[], Bytes::new())
            .await?;
        fs_client::client::tag(&r.text(), "UploadId")
            .ok_or_else(|| FsError::Other("no upload id".into()))
    }

    /// Uploads part `n` (from 1); returns its ETag.
    pub async fn upload_part(
        &self,
        bucket: &str,
        key: &str,
        upload: &str,
        n: u32,
        data: Bytes,
    ) -> Result<String, FsError> {
        let n = n.to_string();
        let r = self
            .ok(
                "PUT",
                bucket,
                key,
                &[("partNumber", &n), ("uploadId", upload)],
                &[],
                data,
            )
            .await?;
        Ok(r.header("etag").unwrap_or("").to_string())
    }

    /// Completes a multipart upload from its parts' ETags.
    pub async fn complete_upload(
        &self,
        bucket: &str,
        key: &str,
        upload: &str,
        etags: &[String],
    ) -> Result<(), FsError> {
        let mut x = String::from("<CompleteMultipartUpload>");
        for (i, e) in etags.iter().enumerate() {
            x.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                i + 1,
                fs_s3::xml::escape(e)
            ));
        }
        x.push_str("</CompleteMultipartUpload>");
        let r = self
            .ok(
                "POST",
                bucket,
                key,
                &[("uploadId", upload)],
                &[],
                Bytes::from(x),
            )
            .await?;
        // A failure after the 200 status is reported in the body.
        if fs_client::client::tag(&r.text(), "Code").is_some() {
            return Err(r.error());
        }
        Ok(())
    }

    /// Abandons a multipart upload.
    pub async fn abort_upload(&self, bucket: &str, key: &str, upload: &str) {
        let _ = self
            .call(
                "DELETE",
                bucket,
                key,
                &[("uploadId", upload)],
                &[],
                Bytes::new(),
            )
            .await;
    }

    /// Removes a file.
    pub async fn remove(&self, loc: &Loc) -> Result<(), FsError> {
        let Loc::Key(b, k) = loc else {
            return Err(FsError::Unsupported("not a file".into()));
        };
        match self.head(b, k).await? {
            Some(_) => self
                .ok("DELETE", b, k, &[], &[], Bytes::new())
                .await
                .map(|_| ()),
            None => Err(FsError::NotFound),
        }
    }

    /// Creates a directory: a bucket at the top, a marker object below.
    pub async fn mkdir(&self, loc: &Loc) -> Result<(), FsError> {
        match loc {
            Loc::Root => Err(FsError::Exists),
            Loc::Bucket(b) => {
                // Re-creating one's own bucket succeeds (as on AWS in
                // us-east-1); mkdir of an existing directory must not.
                if self.ok("HEAD", b, "", &[], &[], Bytes::new()).await.is_ok() {
                    return Err(FsError::Exists);
                }
                self.ok("PUT", b, "", &[], &[], Bytes::new())
                    .await
                    .map(|_| ())
            }
            Loc::Key(b, k) => {
                if self.stat(loc).await.is_ok() {
                    return Err(FsError::Exists);
                }
                self.put(b, &format!("{k}/"), Bytes::new()).await
            }
        }
    }

    /// Removes an empty directory (or bucket).
    pub async fn rmdir(&self, loc: &Loc) -> Result<(), FsError> {
        match loc {
            Loc::Root => Err(FsError::Denied),
            Loc::Bucket(b) => self
                .ok("DELETE", b, "", &[], &[], Bytes::new())
                .await
                .map(|_| ()),
            Loc::Key(b, k) => {
                let e = self.stat(loc).await?;
                if !e.dir {
                    return Err(FsError::Other("not a directory".into()));
                }
                let (page, _) = self.list_page(b, &format!("{k}/"), None, 2).await?;
                if !page.is_empty() {
                    return Err(FsError::NotEmpty);
                }
                self.ok("DELETE", b, &format!("{k}/"), &[], &[], Bytes::new())
                    .await
                    .map(|_| ())
            }
        }
    }

    /// Renames a file (a server-side copy, then a delete).
    pub async fn rename(&self, from: &Loc, to: &Loc) -> Result<(), FsError> {
        let (Loc::Key(fb, fk), Loc::Key(tb, tk)) = (from, to) else {
            return Err(FsError::Unsupported("buckets cannot be renamed".into()));
        };
        match self.head(fb, fk).await? {
            Some(_) => {}
            None if self.stat(from).await.is_ok() => {
                return Err(FsError::Unsupported("directories cannot be renamed".into()));
            }
            None => return Err(FsError::NotFound),
        }
        let source = format!("/{fb}/{}", uri_encode(fk, false));
        let r = self
            .ok(
                "PUT",
                tb,
                tk,
                &[],
                &[("x-amz-copy-source", source)],
                Bytes::new(),
            )
            .await?;
        if fs_client::client::tag(&r.text(), "Code").is_some() {
            return Err(r.error());
        }
        self.ok("DELETE", fb, fk, &[], &[], Bytes::new())
            .await
            .map(|_| ())
    }
}

/// An upload in progress: bytes are written in order and go up as the
/// parts of a multipart upload once there is more than one part's worth.
pub struct Upload {
    bucket: String,
    key: String,
    buf: Vec<u8>,
    written: u64,
    upload: Option<String>,
    etags: Vec<String>,
}

impl Upload {
    /// A new, empty object at `bucket/key` (nothing is sent until data comes).
    pub fn new(bucket: &str, key: &str) -> Self {
        Self {
            bucket: bucket.into(),
            key: key.into(),
            buf: Vec::new(),
            written: 0,
            upload: None,
            etags: Vec::new(),
        }
    }

    /// Starts the multipart upload now, so a user who may not write is
    /// refused when the file is opened rather than when it is closed.
    pub async fn begin(&mut self, s: &Session) -> Result<(), FsError> {
        if self.upload.is_none() {
            self.upload = Some(s.create_upload(&self.bucket, &self.key).await?);
        }
        Ok(())
    }

    /// Bytes accepted so far.
    pub fn len(&self) -> u64 {
        self.written
    }

    /// Appends `data`.
    pub async fn write(&mut self, s: &Session, data: &[u8]) -> Result<(), FsError> {
        self.buf.extend_from_slice(data);
        self.written += data.len() as u64;
        while self.buf.len() >= 2 * PART_SIZE {
            self.flush_part(s).await?;
        }
        Ok(())
    }

    async fn flush_part(&mut self, s: &Session) -> Result<(), FsError> {
        if self.upload.is_none() {
            self.upload = Some(s.create_upload(&self.bucket, &self.key).await?);
        }
        let rest = self.buf.split_off(PART_SIZE.min(self.buf.len()));
        let part = Bytes::from(std::mem::replace(&mut self.buf, rest));
        let n = u32::try_from(self.etags.len() + 1).unwrap_or(u32::MAX);
        let upload = self.upload.clone().unwrap_or_default();
        let etag = s
            .upload_part(&self.bucket, &self.key, &upload, n, part)
            .await?;
        self.etags.push(etag);
        Ok(())
    }

    /// Commits the object.
    pub async fn finish(mut self, s: &Session) -> Result<(), FsError> {
        let result = async {
            // A small file goes up whole (an upload begun early is dropped).
            if self.etags.is_empty() && self.buf.len() < PART_SIZE {
                self.abort(s).await;
            }
            match self.upload.clone() {
                None => {
                    let data = Bytes::from(std::mem::take(&mut self.buf));
                    s.put(&self.bucket, &self.key, data).await
                }
                Some(id) => {
                    while !self.buf.is_empty() {
                        self.flush_part(s).await?;
                    }
                    s.complete_upload(&self.bucket, &self.key, &id, &self.etags)
                        .await
                }
            }
        }
        .await;
        if result.is_err() {
            self.abort(s).await;
        }
        result
    }

    /// Abandons the upload (an interrupted transfer leaves nothing behind).
    pub async fn abort(&mut self, s: &Session) {
        if let Some(id) = self.upload.take() {
            s.abort_upload(&self.bucket, &self.key, &id).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_resolve() {
        assert_eq!(resolve("/", "/"), Loc::Root);
        assert_eq!(resolve("/", ".."), Loc::Root);
        assert_eq!(resolve("/b", "x/y"), Loc::Key("b".into(), "x/y".into()));
        assert_eq!(resolve("/b/x", "../z"), Loc::Key("b".into(), "z".into()));
        assert_eq!(
            resolve("/b/x", "/c//d/./e/"),
            Loc::Key("c".into(), "d/e".into())
        );
        assert_eq!(resolve("/b/x", "../.."), Loc::Root);
        assert_eq!(resolve("/", "b"), Loc::Bucket("b".into()));
        assert_eq!(Loc::Key("b".into(), "k".into()).path(), "/b/k");
    }
}
