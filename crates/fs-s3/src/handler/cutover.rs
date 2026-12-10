//! Live migration cutover: while a bucket is being migrated, a GET or HEAD
//! for an object that has not been copied yet is answered from the old
//! server (read-through), so clients can switch to Flashscribe before the
//! copy finishes. Small objects are copied in on first read
//! (`copyOnRead`); `fsc migrate` copies the rest, versions included.
//!
//! Configured per bucket through the admin API (`fsc admin cutover ...`).
//! Listings (ListObjects V1 and V2) merge the old server's listing with
//! the local one, the local copy winning for keys present on both, so
//! clients see every object while the copy runs. Version listings show only
//! what has been copied. Deleting an object that has not been copied yet
//! does not reach the old server: delete it there too, or finish the copy
//! first.

use std::io::Read;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, Response, StatusCode};
use serde::{Deserialize, Serialize};

use fs_core_io::Disk;
use fs_store::{ChunkedBody, ListEntry, ListPage, ListQuery, ObjectRecord, PutOptions};

use super::{Resp, S3Body, S3Service, header, hv};
use crate::error::S3Error;

/// Objects up to this size are copied in when first read.
const COPY_ON_READ_MAX: u64 = 64 * 1024 * 1024;

/// Where a bucket's not-yet-migrated objects live.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Remote {
    /// The old server's URL.
    pub endpoint: String,
    /// Access key there.
    pub access_key: String,
    /// Secret key there.
    pub secret_key: String,
    /// The bucket there (defaults to the same name).
    #[serde(default)]
    pub source_bucket: Option<String>,
    /// A CA file to trust for the old server.
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Copy objects in on first read.
    #[serde(default = "yes")]
    pub copy_on_read: bool,
}

fn yes() -> bool {
    true
}

/// Response headers passed through from the old server.
const PASSED: &[&str] = &[
    "content-type",
    "content-length",
    "content-range",
    "etag",
    "last-modified",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "expires",
    "accept-ranges",
    "x-amz-version-id",
];

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// The cutover configuration of a bucket, if it is being migrated.
    pub(crate) fn cutover(&self, bucket: &str) -> Option<Remote> {
        let b = self.store.head_bucket(bucket).ok()?;
        serde_json::from_str(b.config("cutover")?).ok()
    }

    /// One listing page: local, merged with the old server's while the
    /// bucket is being migrated.
    pub(crate) async fn list_page(&self, bucket: &str, q: ListQuery) -> Result<ListPage, S3Error> {
        let local = self.store.list_objects(bucket, &q)?;
        let Some(remote) = self.cutover(bucket) else {
            return Ok(local);
        };
        let src = remote
            .source_bucket
            .clone()
            .unwrap_or_else(|| bucket.to_string());
        let q2 = q.clone();
        let theirs = tokio::task::spawn_blocking(move || remote_page(&remote, &src, &q2))
            .await
            .map_err(|e| S3Error::internal().with_message(e.to_string()))?
            .map_err(|e| S3Error {
                status: 502,
                code: "ServiceUnavailable",
                message: format!(
                    "the bucket is being migrated and the source could not be listed: {e}"
                ),
                headers: Vec::new(),
            })?;
        Ok(merge(local, theirs, q.max_keys))
    }

    /// Answers a GET/HEAD from the old server (`Ok(None)`: it has no such object either).
    pub(crate) async fn read_through(
        &self,
        remote: Remote,
        bucket: &str,
        key: &str,
        headers: &HeaderMap,
        head: bool,
    ) -> Result<Option<Resp>, S3Error> {
        let src_bucket = remote
            .source_bucket
            .clone()
            .unwrap_or_else(|| bucket.to_string());
        let mut fwd: Vec<(&'static str, String)> = Vec::new();
        for h in [
            "range",
            "if-match",
            "if-none-match",
            "if-modified-since",
            "if-unmodified-since",
        ] {
            if let Some(v) = header(headers, h) {
                fwd.push((h, v.to_string()));
            }
        }
        let (r2, key2, b2) = (remote.clone(), key.to_string(), src_bucket.clone());
        let fetched = tokio::task::spawn_blocking(move || {
            fetch(&r2, &b2, &key2, if head { "HEAD" } else { "GET" }, &fwd)
        })
        .await
        .map_err(|e| S3Error::internal().with_message(e.to_string()))?;
        let (status, hdrs, body) = match fetched {
            Ok(Some(x)) => x,
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(S3Error {
                    status: 502,
                    code: "ServiceUnavailable",
                    message: format!(
                        "the bucket is being migrated and the source could not be read: {e}"
                    ),
                    headers: Vec::new(),
                });
            }
        };
        let full_read = status == 200 && !head;
        let size: Option<u64> = hdrs
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse().ok());
        let mut resp = Response::new(S3Body::Full(None));
        *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
        for (k, v) in &hdrs {
            if (PASSED.contains(&k.as_str()) || k.starts_with("x-amz-meta-"))
                && let Ok(n) = HeaderName::from_bytes(k.as_bytes())
            {
                resp.headers_mut().insert(n, hv(v));
            }
        }
        resp.headers_mut()
            .insert("x-flashscribe-cutover", hv("read-through"));
        if let Some(mut reader) = body {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx
                                .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.blocking_send(Err(e));
                            break;
                        }
                    }
                }
            });
            *resp.body_mut() = S3Body::Stream(rx);
        }
        // Copy small objects in, in the background, if still missing here.
        if remote.copy_on_read && full_read && size.is_some_and(|s| s <= COPY_ON_READ_MAX) {
            let store = self.store.clone();
            let (bucket, key) = (bucket.to_string(), key.to_string());
            tokio::spawn(async move {
                let (r2, b2, k2) = (remote.clone(), src_bucket.clone(), key.clone());
                let got = tokio::task::spawn_blocking(move || -> Result<Option<Copied>, String> {
                    match fetch(&r2, &b2, &k2, "GET", &[])? {
                        Some((200, h, Some(mut body))) => {
                            let mut data = Vec::new();
                            body.read_to_end(&mut data).map_err(|e| e.to_string())?;
                            Ok(Some((h, data)))
                        }
                        _ => Ok(None),
                    }
                })
                .await;
                let Ok(Ok(Some((h, data)))) = got else { return };
                if store.head_object(&bucket, &key).is_ok() {
                    return;
                }
                let get = |n: &str| h.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
                let opts = PutOptions {
                    content_type: get("content-type"),
                    headers: [
                        "cache-control",
                        "content-disposition",
                        "content-encoding",
                        "content-language",
                        "expires",
                    ]
                    .iter()
                    .filter_map(|n| get(n).map(|v| ((*n).to_string(), v)))
                    .collect(),
                    user_meta: h
                        .iter()
                        .filter_map(|(k, v)| {
                            k.strip_prefix("x-amz-meta-")
                                .map(|m| (m.to_string(), v.clone()))
                        })
                        .collect(),
                    // Only if nothing was written meanwhile.
                    condition: fs_store::PutCondition::IfAbsent,
                    ..PutOptions::default()
                };
                let mut body = ChunkedBody::whole(data);
                let _ = store.put_object(&bucket, &key, &mut body, opts).await;
            });
        }
        Ok(Some(resp))
    }
}

/// Merges two sorted pages, the local entry winning on equal names.
fn merge(local: ListPage, remote: ListPage, max: usize) -> ListPage {
    let mut out: Vec<ListEntry> =
        Vec::with_capacity(max.min(local.entries.len() + remote.entries.len()));
    let mut a = local.entries.into_iter().peekable();
    let mut b = remote.entries.into_iter().peekable();
    let mut more = false;
    loop {
        let next = match (a.peek(), b.peek()) {
            (None, None) => break,
            (Some(_), None) => a.next(),
            (None, Some(_)) => b.next(),
            (Some(x), Some(y)) => match x.name().cmp(y.name()) {
                std::cmp::Ordering::Less => a.next(),
                std::cmp::Ordering::Greater => b.next(),
                std::cmp::Ordering::Equal => {
                    b.next();
                    a.next()
                }
            },
        };
        let Some(e) = next else { break };
        if out.len() == max {
            more = true;
            break;
        }
        out.push(e);
    }
    ListPage {
        entries: out,
        is_truncated: more || local.is_truncated || remote.is_truncated,
    }
}

/// The old server's listing page for `q` (ListObjectsV2).
fn remote_page(r: &Remote, bucket: &str, q: &ListQuery) -> Result<ListPage, String> {
    let agent = fs_client::agent(r.ca_file.as_deref())?;
    let client = fs_client::Client::new(agent, &r.endpoint, &r.access_key, &r.secret_key);
    let max = q.max_keys.clamp(1, 1000).to_string();
    let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("max-keys", &max)];
    if !q.prefix.is_empty() {
        query.push(("prefix", &q.prefix));
    }
    if let Some(d) = &q.delimiter {
        query.push(("delimiter", d));
    }
    if let Some(s) = &q.start_after {
        query.push(("start-after", s));
    }
    let resp = client
        .call("GET", bucket, "", &query, &[], fs_client::Body::Empty)
        .map_err(|e| e.to_string())?;
    let mut xml = String::new();
    resp.into_reader()
        .take(64 << 20)
        .read_to_string(&mut xml)
        .map_err(|e| e.to_string())?;
    parse_page(&xml)
}

/// Parses a ListObjectsV2 result.
fn parse_page(xml: &str) -> Result<ListPage, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;
    let root = doc.root_element();
    let text = |n: roxmltree::Node<'_, '_>, tag: &str| {
        n.children()
            .find(|c| c.has_tag_name(tag))
            .and_then(|c| c.text())
            .unwrap_or("")
            .to_string()
    };
    let mut entries = Vec::new();
    for n in root.children().filter(roxmltree::Node::is_element) {
        match n.tag_name().name() {
            "Contents" => {
                let class = text(n, "StorageClass");
                let rec = ObjectRecord {
                    size: text(n, "Size").parse().unwrap_or(0),
                    etag: text(n, "ETag").trim_matches('"').to_string(),
                    last_modified_ms: crate::time::parse_iso8601(&text(n, "LastModified"))
                        .unwrap_or(0),
                    headers: if class.is_empty() || class == "STANDARD" {
                        Vec::new()
                    } else {
                        vec![("x-amz-storage-class".into(), class)]
                    },
                    ..ObjectRecord::default()
                };
                entries.push(ListEntry::Object(text(n, "Key"), rec));
            }
            "CommonPrefixes" => entries.push(ListEntry::Prefix(text(n, "Prefix"))),
            _ => {}
        }
    }
    // Interleave objects and prefixes in name order, as a store page is.
    entries.sort_by(|a, b| a.name().cmp(b.name()));
    Ok(ListPage {
        entries,
        is_truncated: text(root, "IsTruncated") == "true",
    })
}

/// Headers and content of an object copied in on read.
type Copied = (Vec<(String, String)>, Vec<u8>);

type Fetched = (u16, Vec<(String, String)>, Option<Box<dyn Read + Send>>);

/// One request to the old server (blocking).
fn fetch(
    r: &Remote,
    bucket: &str,
    key: &str,
    method: &str,
    headers: &[(&str, String)],
) -> Result<Option<Fetched>, String> {
    let agent = fs_client::agent(r.ca_file.as_deref())?;
    let client = fs_client::Client::new(agent, &r.endpoint, &r.access_key, &r.secret_key);
    match client.call(method, bucket, key, &[], headers, fs_client::Body::Empty) {
        Ok(resp) => {
            let status = resp.status();
            let hdrs: Vec<(String, String)> = resp
                .headers_names()
                .into_iter()
                .map(|n| {
                    let v = resp.header(&n).unwrap_or("").to_string();
                    (n, v)
                })
                .collect();
            let body: Option<Box<dyn Read + Send>> = if method == "HEAD" {
                None
            } else {
                Some(Box::new(resp.into_reader()))
            };
            Ok(Some((status, hdrs, body)))
        }
        Err(e) if e.status == 404 => Ok(None),
        Err(e) if e.status == 304 || e.status == 412 || e.status == 416 => {
            Ok(Some((e.status, Vec::new(), None)))
        }
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(k: &str, size: u64) -> ListEntry {
        ListEntry::Object(
            k.into(),
            ObjectRecord {
                size,
                ..ObjectRecord::default()
            },
        )
    }

    fn names(p: &ListPage) -> Vec<&str> {
        p.entries.iter().map(ListEntry::name).collect()
    }

    #[test]
    fn merge_prefers_local_and_pages() {
        let local = ListPage {
            entries: vec![obj("a", 1), obj("c", 1), ListEntry::Prefix("d/".into())],
            is_truncated: false,
        };
        let remote = ListPage {
            entries: vec![
                obj("b", 2),
                obj("c", 2),
                ListEntry::Prefix("d/".into()),
                obj("e", 2),
            ],
            is_truncated: false,
        };
        let m = merge(local.clone(), remote.clone(), 10);
        assert_eq!(names(&m), ["a", "b", "c", "d/", "e"]);
        assert!(!m.is_truncated);
        let ListEntry::Object(_, c) = &m.entries[2] else {
            panic!("object")
        };
        assert_eq!(c.size, 1, "the local copy wins");
        let m = merge(local, remote, 3);
        assert_eq!(names(&m), ["a", "b", "c"]);
        assert!(m.is_truncated);
    }

    #[test]
    fn parses_v2_listings() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><IsTruncated>true</IsTruncated>
<Contents><Key>x/1</Key><LastModified>2026-01-02T03:04:05.000Z</LastModified><ETag>"abc"</ETag><Size>7</Size><StorageClass>STANDARD</StorageClass></Contents>
<CommonPrefixes><Prefix>a/</Prefix></CommonPrefixes></ListBucketResult>"#;
        let p = parse_page(xml).expect("parse");
        assert_eq!(names(&p), ["a/", "x/1"]);
        assert!(p.is_truncated);
        let ListEntry::Object(_, r) = &p.entries[1] else {
            panic!("object")
        };
        assert_eq!((r.size, r.etag.as_str()), (7, "abc"));
        assert_eq!(r.last_modified_ms, 1_767_323_045_000);
    }
}
