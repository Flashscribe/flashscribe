//! Browser-based uploads: `POST /bucket` with a `multipart/form-data` body
//! (S3's POST Object), authenticated by a signed policy document (SigV2 or
//! SigV4) or anonymous. The form is parsed as a stream; the file part goes
//! straight to the store without being buffered.

use std::collections::BTreeMap;
use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use fs_core_io::Disk;
use fs_store::BodySource;

use super::authz::{Caller, Op};
use super::{Resp, S3Service, empty, header, hv, quote, xml_resp};
use crate::body::{Raw, RequestBody};
use crate::error::S3Error;
use crate::xml::Xml;

const MAX_FIELD: usize = 1024 * 1024;

/// A streaming `multipart/form-data` reader.
struct Form {
    body: RequestBody,
    buf: Vec<u8>,
    /// `\r\n--boundary`.
    delim: Vec<u8>,
    eof: bool,
    done: bool,
}

/// One part's headers.
#[derive(Debug, Default)]
struct PartHead {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
}

fn malformed(msg: &str) -> S3Error {
    S3Error {
        status: 400,
        code: "MalformedPOSTRequest",
        message: format!(
            "The body of your POST request is not well-formed multipart/form-data: {msg}"
        ),
        headers: Vec::new(),
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn param(disposition: &str, name: &str) -> Option<String> {
    for p in disposition.split(';').map(str::trim) {
        if let Some(v) = p.strip_prefix(&format!("{name}=")) {
            return Some(v.trim_matches('"').to_string());
        }
    }
    None
}

impl Form {
    async fn fill(&mut self) -> Result<bool, S3Error> {
        if self.eof {
            return Ok(false);
        }
        match self.body.next_chunk().await {
            Ok(Some(c)) => {
                self.buf.extend_from_slice(&c);
                Ok(true)
            }
            Ok(None) => {
                self.eof = true;
                Ok(false)
            }
            Err(e) => Err(fs_store::StoreError::Body(e).into()),
        }
    }

    /// Positions after the first boundary line.
    async fn start(&mut self) -> Result<(), S3Error> {
        let first = &self.delim[2..].to_vec();
        loop {
            if let Some(i) = find(&self.buf, first) {
                self.buf.drain(..i + first.len());
                return self.after_boundary().await;
            }
            if !self.fill().await? || self.buf.len() > MAX_FIELD {
                return Err(malformed("no boundary"));
            }
        }
    }

    /// After a boundary: `--` ends the form, `\r\n` starts a part.
    async fn after_boundary(&mut self) -> Result<(), S3Error> {
        while self.buf.len() < 2 {
            if !self.fill().await? {
                self.done = true;
                return Ok(());
            }
        }
        if self.buf.starts_with(b"--") {
            self.done = true;
        } else if self.buf.starts_with(b"\r\n") {
            self.buf.drain(..2);
        } else {
            return Err(malformed("bad boundary"));
        }
        Ok(())
    }

    /// The next part's headers, or `None` at the end.
    async fn next_part(&mut self) -> Result<Option<PartHead>, S3Error> {
        if self.done {
            return Ok(None);
        }
        let end = loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                break i;
            }
            if !self.fill().await? || self.buf.len() > MAX_FIELD {
                return Err(malformed("bad part headers"));
            }
        };
        let raw: Vec<u8> = self.buf.drain(..end + 4).collect();
        let text = String::from_utf8_lossy(&raw[..end]).into_owned();
        let mut head = PartHead::default();
        for line in text.split("\r\n") {
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "content-disposition" => {
                    head.name = param(v, "name").unwrap_or_default();
                    head.filename = param(v, "filename");
                }
                "content-type" => head.content_type = Some(v.trim().to_string()),
                _ => {}
            }
        }
        Ok(Some(head))
    }

    /// A whole (small) field value.
    async fn value(&mut self) -> Result<String, S3Error> {
        loop {
            if let Some(i) = find(&self.buf, &self.delim) {
                let v: Vec<u8> = self.buf.drain(..i).collect();
                self.buf.drain(..self.delim.len());
                self.after_boundary().await?;
                return String::from_utf8(v).map_err(|_| malformed("field is not UTF-8"));
            }
            if self.buf.len() > MAX_FIELD {
                return Err(S3Error::invalid_argument("A form field is too large"));
            }
            if !self.fill().await? {
                return Err(malformed("unterminated field"));
            }
        }
    }
}

/// The file part as a body source, with `content-length-range` enforced.
struct FileBody<'a> {
    form: &'a mut Form,
    finished: bool,
    seen: u64,
    range: Option<(u64, u64)>,
}

impl BodySource for FileBody<'_> {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        let to_io = |e: S3Error| io::Error::other(e);
        loop {
            let f = &mut *self.form;
            if let Some(i) = find(&f.buf, &f.delim) {
                let data: Vec<u8> = f.buf.drain(..i).collect();
                f.buf.drain(..f.delim.len());
                self.finished = true;
                self.seen += data.len() as u64;
                if let Some((min, max)) = self.range
                    && (self.seen < min || self.seen > max)
                {
                    return Err(to_io(if self.seen > max {
                        too_large()
                    } else {
                        too_small()
                    }));
                }
                return Ok(if data.is_empty() { None } else { Some(data) });
            }
            let keep = f.delim.len();
            if f.buf.len() > keep + 64 * 1024 {
                let n = f.buf.len() - keep;
                let data: Vec<u8> = f.buf.drain(..n).collect();
                self.seen += data.len() as u64;
                if let Some((_, max)) = self.range
                    && self.seen > max
                {
                    return Err(to_io(too_large()));
                }
                return Ok(Some(data));
            }
            if !f.fill().await.map_err(to_io)? {
                return Err(to_io(malformed("unterminated file part")));
            }
        }
    }
}

fn too_large() -> S3Error {
    S3Error {
        status: 400,
        code: "EntityTooLarge",
        message: "Your proposed upload exceeds the maximum allowed size".into(),
        headers: Vec::new(),
    }
}

fn too_small() -> S3Error {
    S3Error {
        status: 400,
        code: "EntityTooSmall",
        message: "Your proposed upload is smaller than the minimum allowed size".into(),
        headers: Vec::new(),
    }
}

fn policy_denied(msg: impl Into<String>) -> S3Error {
    S3Error::access_denied().with_message(format!("Invalid according to Policy: {}", msg.into()))
}

/// Checks the form fields against the policy document's conditions.
/// Returns the content-length range, if one is set.
fn check_policy(
    doc: &Value,
    fields: &BTreeMap<String, String>,
    now_ms: u64,
) -> Result<Option<(u64, u64)>, S3Error> {
    let obj = doc
        .as_object()
        .ok_or_else(|| S3Error::invalid_argument("Policy is not a JSON object"))?;
    let exp = obj
        .get("expiration")
        .and_then(Value::as_str)
        .ok_or_else(|| S3Error::invalid_argument("Policy is missing expiration"))?;
    let exp = crate::time::parse_iso8601(exp)
        .filter(|_| exp.contains('T'))
        .ok_or_else(|| S3Error::invalid_argument("Policy expiration is not a valid date"))?;
    if exp <= now_ms {
        return Err(policy_denied("Policy expired."));
    }
    let conds = obj
        .get("conditions")
        .and_then(Value::as_array)
        .ok_or_else(|| S3Error::invalid_argument("Policy is missing conditions"))?;
    let mut covered: Vec<String> = Vec::new();
    let mut range = None;
    let get = |name: &str| fields.get(&name.to_ascii_lowercase()).map(String::as_str);
    let unescape = |v: &str| v.to_string();
    for c in conds {
        match c {
            Value::Object(m) => {
                if m.is_empty() {
                    return Err(S3Error::invalid_argument("Empty policy condition"));
                }
                for (k, v) in m {
                    let want = v.as_str().map(unescape).unwrap_or_else(|| v.to_string());
                    let k = k.to_ascii_lowercase();
                    if get(&k) != Some(want.as_str()) {
                        return Err(policy_denied(format!(
                            "Policy Condition failed: [\"eq\", \"${k}\", \"{want}\"]"
                        )));
                    }
                    covered.push(k);
                }
            }
            Value::Array(a) => {
                let op = a
                    .first()
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if op == "content-length-range" {
                    let n = |i: usize| a.get(i).and_then(Value::as_i64);
                    match (n(1), n(2), a.len()) {
                        (Some(lo), Some(hi), 3) if lo >= 0 && hi >= lo => {
                            range = Some((lo as u64, hi as u64));
                        }
                        _ => return Err(S3Error::invalid_argument("Invalid content-length-range")),
                    }
                    continue;
                }
                let (Some(field), Some(val)) = (
                    a.get(1).and_then(Value::as_str),
                    a.get(2).and_then(Value::as_str),
                ) else {
                    return Err(S3Error::invalid_argument("Invalid policy condition"));
                };
                let k = field.trim_start_matches('$').to_ascii_lowercase();
                let val = unescape(val);
                let have = get(&k).unwrap_or("");
                let ok = match op.as_str() {
                    "eq" => have == val,
                    "starts-with" => {
                        // Content-Type may list several values.
                        if k == "content-type" {
                            have.split(',').all(|p| p.trim().starts_with(&val))
                        } else {
                            have.starts_with(&val)
                        }
                    }
                    _ => {
                        return Err(S3Error::invalid_argument(
                            "Invalid policy condition operator",
                        ));
                    }
                };
                if !ok {
                    return Err(policy_denied(format!(
                        "Policy Condition failed: [\"{op}\", \"${k}\", \"{val}\"]"
                    )));
                }
                covered.push(k);
            }
            _ => return Err(S3Error::invalid_argument("Invalid policy condition")),
        }
    }
    // Every field (bar the exempt ones) must be covered by a condition.
    for k in fields.keys() {
        let exempt = matches!(
            k.as_str(),
            "policy"
                | "signature"
                | "awsaccesskeyid"
                | "x-amz-signature"
                | "x-amz-credential"
                | "x-amz-algorithm"
                | "x-amz-date"
                | "x-amz-security-token"
                | "file"
        ) || k.starts_with("x-ignore-")
            || k.starts_with("x-amz-checksum-");
        if !exempt && !covered.contains(k) {
            return Err(policy_denied(format!("Extra input fields: {k}")));
        }
    }
    Ok(range)
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Handles a POST Object (form upload) request.
    pub(super) async fn post_object(
        &self,
        bucket: &str,
        headers: &HeaderMap,
        body: Raw,
        peer: Option<std::net::IpAddr>,
    ) -> Result<Resp, S3Error> {
        let ct = header(headers, "content-type").unwrap_or("");
        let boundary = param(ct, "boundary").ok_or_else(|| malformed("missing boundary"))?;
        let b = self.store.head_bucket(bucket)?;
        self.check_quota(&b, bucket, Self::incoming(headers))?;
        let mut form = Form {
            body: RequestBody::new(
                body,
                headers,
                &crate::auth::Payload::Unsigned,
                &crate::auth::ChunkSigner::unused(),
            )?,
            buf: Vec::new(),
            delim: format!("\r\n--{boundary}").into_bytes(),
            eof: false,
            done: false,
        };
        form.start().await?;
        // Fields up to the file; S3 ignores anything after it.
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        let file_head = loop {
            let Some(head) = form.next_part().await? else {
                return Err(S3Error::invalid_argument(
                    "POST requires exactly one file upload per request.",
                ));
            };
            if head.name.eq_ignore_ascii_case("file") {
                break head;
            }
            let v = form.value().await?;
            fields.insert(head.name.to_ascii_lowercase(), v);
        };
        let mut key = fields
            .get("key")
            .map(String::as_str)
            .ok_or_else(|| {
                S3Error::invalid_argument("Bucket POST must contain a field named 'key'.")
            })?
            .to_string();
        if let Some(f) = &file_head.filename {
            key = key.replace("${filename}", f);
        }
        fields.insert("key".into(), key.clone());
        fields.insert("bucket".into(), bucket.to_string());
        let field = |n: &str| fields.get(n).map(String::as_str);

        // Authentication: a signed policy (V2 or V4), or none (anonymous).
        let now = self.now_ms();
        let dir = self.directory();
        let (caller, range) = if let Some(policy_b64) = field("policy") {
            let (ak, ok) = if let Some(ak) = field("awsaccesskeyid") {
                let sig = field("signature").ok_or_else(|| {
                    S3Error::invalid_argument("Bucket POST must contain a field named 'signature'.")
                })?;
                let secret = dir
                    .secret(ak, now)
                    .ok_or_else(S3Error::invalid_access_key)?;
                let expected = crate::auth::hmac_sha1_b64(secret.as_bytes(), policy_b64.as_bytes());
                (ak.to_string(), expected == sig)
            } else if let Some(cred) = field("x-amz-credential") {
                let sig = field("x-amz-signature").ok_or_else(|| {
                    S3Error::invalid_argument(
                        "Bucket POST must contain a field named 'x-amz-signature'.",
                    )
                })?;
                let parts: Vec<&str> = cred.split('/').collect();
                let [ak, date, region, service, _] = parts[..] else {
                    return Err(S3Error::invalid_argument("Invalid x-amz-credential"));
                };
                let secret = dir
                    .secret(ak, now)
                    .ok_or_else(S3Error::invalid_access_key)?;
                let k = crate::auth::signing_key(&secret, date, region, service);
                let expected = crate::encode::hex(&crate::auth::hmac(&k, policy_b64.as_bytes()));
                (ak.to_string(), expected == sig)
            } else {
                return Err(S3Error::invalid_argument(
                    "Bucket POST must contain a field named 'AWSAccessKeyId'.",
                ));
            };
            if !ok {
                return Err(S3Error::signature_mismatch());
            }
            let doc = B64
                .decode(policy_b64.trim())
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .ok_or_else(|| S3Error::invalid_argument("Invalid Policy: Invalid JSON."))?;
            let range = check_policy(&doc, &fields, now)?;
            crate::auth::check_session_token(
                dir.session_token(&ak),
                field("x-amz-security-token"),
            )?;
            let id = dir.resolve(&ak).ok_or_else(S3Error::invalid_access_key)?;
            (Caller { id: Some(id) }, range)
        } else {
            (Caller::anonymous(), None)
        };
        drop(dir);

        // Authorization: the same decision as a PUT of this key.
        let mut fake = HeaderMap::new();
        for (k, v) in &fields {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                fake.insert(n, v);
            }
        }
        let q = super::Query(Vec::new());
        let ctx = self.context(&caller, &fake, &q, peer, None);
        self.authorize(
            &caller,
            Op {
                action: "s3:PutObject",
                object: true,
            },
            bucket,
            &key,
            Some(&b),
            None,
            &ctx,
        )?;

        // The object's metadata from the form fields.
        if let Some(ct) = field("content-type")
            .map(str::to_string)
            .or(file_head.content_type.clone())
        {
            fake.insert("content-type", hv(&ct));
        }
        if let Some(acl) = field("acl") {
            fake.insert("x-amz-acl", hv(acl));
        }
        let mut opts = self.put_options(&fake)?;
        if let Some(t) = field("tagging") {
            opts.tags = crate::config::parse_tagging(t, 10)?;
        }
        if let Some(acl) = self.new_object_acl(&caller, &b, &fake)? {
            opts.sys.push(("acl".into(), acl));
        }
        opts.sys.extend(self.new_object_lock(&b, &fake)?);
        let wk = self.write_key(&b, bucket, &key, &fake)?;
        if let Some(w) = &wk {
            opts.sys.extend(w.sys.iter().cloned());
        }
        let checksum = fields
            .iter()
            .find(|(k, _)| k.starts_with("x-amz-checksum-") && *k != "x-amz-checksum-algorithm")
            .map(|(k, v)| {
                (
                    k.trim_start_matches("x-amz-checksum-").to_string(),
                    v.clone(),
                )
            });

        let mut file = FileBody {
            form: &mut form,
            finished: false,
            seen: 0,
            range,
        };
        let mut checked = super::ChecksumBody::new(&mut file, checksum)?;
        let compress = self.compress_for(&key, &opts, wk.is_some(), 0);
        let mut comp = super::compress::CompressBody::new(&mut checked, None, compress);
        let mut enc = super::encrypt::EncryptBody::new(
            &mut comp,
            wk.as_ref().map(|w| &w.key),
            1,
            None,
            self.random(),
        );
        let result = self.store.put_object(bucket, &key, &mut enc, opts).await?;
        drop(enc);
        self.metrics
            .add_written(bucket, super::compress::logical_size(&result.record));

        let etag = quote(&result.record.etag);
        if let Some(url) = field("success_action_redirect").filter(|u| !u.is_empty()) {
            let sep = if url.contains('?') { '&' } else { '?' };
            let target = format!(
                "{url}{sep}bucket={}&key={}&etag={}",
                crate::encode::uri_encode(bucket, true),
                crate::encode::uri_encode(&key, true),
                crate::encode::uri_encode(&etag, true)
            );
            let mut r = empty(303);
            r.headers_mut().insert("location", hv(&target));
            return Ok(r);
        }
        let mut r = match field("success_action_status") {
            Some("200") => empty(200),
            Some("201") => {
                let mut x = Xml::bare("PostResponse");
                x.elem("Location", format!("/{bucket}/{key}"))
                    .elem("Bucket", bucket)
                    .elem("Key", &key)
                    .elem("ETag", &etag);
                let mut r = xml_resp(x.finish("PostResponse"));
                *r.status_mut() = http::StatusCode::CREATED;
                r
            }
            _ => empty(204),
        };
        r.headers_mut().insert("etag", hv(&etag));
        r.headers_mut()
            .insert("location", hv(&format!("/{bucket}/{key}")));
        if !result.record.version_id.is_empty() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(&result.record.version_id));
        }
        for (n, v) in wk.iter().flat_map(|w| w.headers.iter()) {
            r.headers_mut().insert(*n, hv(v));
        }
        Ok(r)
    }
}
