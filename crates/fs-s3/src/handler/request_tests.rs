//! Request-level tests: signed requests through the whole service over
//! simulated drives (authorization, ACLs, policies, versioning, object lock,
//! encryption). Ceph's s3-tests cover the API broadly; these pin down the
//! security-relevant decisions in CI.

#[test]
fn select_object_content_streams_events() {
    let e = env();
    assert_eq!(e.send(ROOT, Method::PUT, "/sel", &[], &[], b"").0, 200);
    let csv = b"name,age\nAnn,41\nBob,17\nCy,29\n";
    let key = [3u8; 32];
    let b64 = |x: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, x);
    let kmd5 = {
        use md5::Digest;
        b64(&md5::Md5::digest(key))
    };
    let k64 = b64(&key);
    let sse = [
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", k64.as_str()),
        (
            "x-amz-server-side-encryption-customer-key-md5",
            kmd5.as_str(),
        ),
    ];
    assert_eq!(
        e.send(ROOT, Method::PUT, "/sel/p.csv", &[], &sse, csv).0,
        200
    );
    let req = "<SelectObjectContentRequest><Expression>SELECT name FROM S3Object WHERE CAST(age AS INT) &gt; 20</Expression>\
<ExpressionType>SQL</ExpressionType><InputSerialization><CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV></InputSerialization>\
<OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>";
    let q = [("select", ""), ("select-type", "2")];
    let (s, h, body) = e.send(ROOT, Method::POST, "/sel/p.csv", &q, &sse, req.as_bytes());
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    assert_eq!(h["content-type"], "application/octet-stream");
    let msgs = crate::select::event::decode(&body).expect("event stream");
    let records: Vec<u8> = msgs
        .iter()
        .filter(|m| m.header(":event-type") == Some("Records"))
        .flat_map(|m| m.payload.clone())
        .collect();
    assert_eq!(records, b"Ann\nCy\n");
    assert_eq!(
        msgs.last().and_then(|m| m.header(":event-type")),
        Some("End")
    );
    // Without the customer key the object cannot be read.
    assert_eq!(
        e.send(ROOT, Method::POST, "/sel/p.csv", &q, &[], req.as_bytes())
            .0,
        400
    );
    // Reading needs s3:GetObject.
    assert_eq!(
        e.send(ALICE, Method::POST, "/sel/p.csv", &q, &sse, req.as_bytes())
            .0,
        403
    );
    // A bad query is an error response before any streaming.
    let bad = req.replace("SELECT name", "SELEC name");
    let (s, _, body) = e.send(ROOT, Method::POST, "/sel/p.csv", &q, &sse, bad.as_bytes());
    assert_eq!(s, 400);
    assert!(String::from_utf8_lossy(&body).contains("ParseSelectFailure"));
}

use std::sync::Arc;

use bytes::Bytes;
use http::{Method, Request};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};

use fs_core_io::{Clock, block_on};
use fs_sim::{FaultConfig, SimClock, SimDisk, SimRng};
use fs_store::{ObjectStore, StoreConfig};

use super::{S3Config, S3Service};
use crate::auth::{hmac, signing_key};
use crate::body::Raw;
use crate::encode::{hex, uri_encode};

type Svc = S3Service<SimDisk>;

struct Env {
    svc: Svc,
    clock: Arc<SimClock>,
    rt: tokio::runtime::Runtime,
}

fn env() -> Env {
    env_with(S3Config {
        sse_master_key: Some([7u8; 32]),
        sse_c_over_http: true,
        ..S3Config::default()
    })
}

fn env_with(cfg: S3Config) -> Env {
    let disks: Vec<SimDisk> = (0..4)
        .map(|i| SimDisk::new(SimRng::new(i), FaultConfig::CRASH_ONLY))
        .collect();
    let clock = Arc::new(SimClock::new());
    let store = block_on(ObjectStore::open(
        disks,
        clock.clone(),
        Arc::new(SimRng::new(5)),
        StoreConfig::default(),
    ))
    .expect("open")
    .0;
    let svc = S3Service::new(
        Arc::new(store),
        ("root".into(), "rootsecret1".into()),
        clock.clone(),
        Arc::new(SimRng::new(6)),
        cfg,
    )
    .expect("service");
    for (ak, id) in [("alice", "alice-id"), ("bob", "bob-id")] {
        let user = fs_iam::User {
            access_key: ak.into(),
            secret_key: format!("{ak}-secret"),
            status: fs_iam::Status::Enabled,
            policies: vec![],
            canonical_id: id.into(),
            display_name: ak.into(),
            email: format!("{ak}@example.com"),
        };
        svc.iam_change(|d| Ok(vec![d.add_user(user)?]))
            .expect("user");
    }
    let account = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:CreateBucket","s3:ListAllMyBuckets"],"Resource":["arn:aws:s3:::*"]}]}"#;
    svc.iam_change(|d| Ok(vec![d.set_policy("account", account)?]))
        .expect("policy");
    for u in ["alice", "bob"] {
        svc.iam_change(|d| Ok(vec![d.attach(&["account".into()], Some(u), None, true)?]))
            .expect("attach");
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    Env { svc, clock, rt }
}

/// `(status, headers, body)`.
type Out = (u16, http::HeaderMap, Vec<u8>);

impl Env {
    /// Sends a request signed as `who` (`None`: anonymous).
    fn send(
        &self,
        who: Option<(&str, &str)>,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Out {
        let (parts, raw) = self.build(who, method, path, query, headers, body);
        self.rt.block_on(async {
            let resp = self.svc.handle_parts(parts, raw).await;
            let status = resp.status().as_u16();
            let headers = resp.headers().clone();
            let body = resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes().to_vec())
                .unwrap_or_default();
            (status, headers, body)
        })
    }

    /// Sends a request and returns the response without reading its body
    /// (for streams).
    fn open(
        &self,
        who: Option<(&str, &str)>,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
    ) -> super::Resp {
        let (parts, raw) = self.build(who, method, path, query, &[], b"");
        self.rt.block_on(self.svc.handle_parts(parts, raw))
    }

    /// A signed request.
    fn build(
        &self,
        who: Option<(&str, &str)>,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (http::request::Parts, Raw) {
        let qs = query
            .iter()
            .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");
        let uri = if qs.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{qs}")
        };
        let mut req = Request::builder().method(method.clone()).uri(&uri);
        let host = "localhost:9000";
        req = req.header("host", host);
        req = req.header("content-length", body.len().to_string());
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if let Some((ak, sk)) = who {
            let secs = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0);
            let date_time = crate::time::amz_basic(secs);
            let date = &date_time[..8];
            let payload = hex(&Sha256::digest(body));
            let mut q: Vec<(String, String)> = query
                .iter()
                .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
                .collect();
            q.sort();
            let canon_q = q
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            let canonical = format!(
                "{method}\n{}\n{canon_q}\nhost:{host}\nx-amz-content-sha256:{payload}\nx-amz-date:{date_time}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload}",
                uri_encode(path, false)
            );
            let scope = format!("{date}/us-east-1/s3/aws4_request");
            let sts = format!(
                "AWS4-HMAC-SHA256\n{date_time}\n{scope}\n{}",
                hex(&Sha256::digest(canonical.as_bytes()))
            );
            let sig = hex(&hmac(
                &signing_key(sk, date, "us-east-1", "s3"),
                sts.as_bytes(),
            ));
            req = req
                .header("x-amz-date", &date_time)
                .header("x-amz-content-sha256", &payload)
                .header(
                    "authorization",
                    format!("AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"),
                );
        }
        let (parts, ()) = req.body(()).expect("request").into_parts();
        (parts, Raw::Bytes(Some(Bytes::copy_from_slice(body))))
    }
}

const ROOT: Option<(&str, &str)> = Some(("root", "rootsecret1"));
const ALICE: Option<(&str, &str)> = Some(("alice", "alice-secret"));
const BOB: Option<(&str, &str)> = Some(("bob", "bob-secret"));

#[test]
fn ownership_acls_and_policies() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/abk", &[], &[], b"").0, 200);
    assert_eq!(
        e.send(ALICE, Method::PUT, "/abk/k", &[], &[], b"hello").0,
        200
    );
    // The owner reads; another user and anonymous callers are refused.
    assert_eq!(
        e.send(ALICE, Method::GET, "/abk/k", &[], &[], b"").2,
        b"hello"
    );
    assert_eq!(e.send(BOB, Method::GET, "/abk/k", &[], &[], b"").0, 403);
    assert_eq!(e.send(None, Method::GET, "/abk/k", &[], &[], b"").0, 403);
    assert_eq!(e.send(BOB, Method::PUT, "/abk/x", &[], &[], b"no").0, 403);
    // Users without CreateBucket cannot create buckets; root can do anything.
    assert_eq!(e.send(ROOT, Method::GET, "/abk/k", &[], &[], b"").0, 200);
    // public-read on the object opens it to everyone (reads only).
    assert_eq!(
        e.send(
            ALICE,
            Method::PUT,
            "/abk/k",
            &[("acl", "")],
            &[("x-amz-acl", "public-read")],
            b""
        )
        .0,
        200
    );
    assert_eq!(
        e.send(None, Method::GET, "/abk/k", &[], &[], b"").2,
        b"hello"
    );
    assert_eq!(e.send(None, Method::DELETE, "/abk/k", &[], &[], b"").0, 403);
    // A bucket policy grants bob writes, with an explicit deny on a prefix.
    let policy = r#"{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Principal":{"AWS":["bob"]},"Action":"s3:PutObject","Resource":"arn:aws:s3:::abk/*"},
        {"Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::abk/locked/*"}]}"#;
    assert_eq!(
        e.send(
            ALICE,
            Method::PUT,
            "/abk",
            &[("policy", "")],
            &[],
            policy.as_bytes()
        )
        .0,
        204
    );
    assert_eq!(
        e.send(BOB, Method::PUT, "/abk/from-bob", &[], &[], b"x").0,
        200
    );
    assert_eq!(
        e.send(BOB, Method::PUT, "/abk/locked/x", &[], &[], b"x").0,
        403
    );
    // The deny applies to the owner too.
    assert_eq!(
        e.send(ALICE, Method::PUT, "/abk/locked/x", &[], &[], b"x")
            .0,
        403
    );
    // bob owns what he wrote; the bucket owner cannot read it unless granted.
    assert_eq!(
        e.send(BOB, Method::GET, "/abk/from-bob", &[], &[], b"").0,
        200
    );
    assert_eq!(
        e.send(ALICE, Method::GET, "/abk/from-bob", &[], &[], b"").0,
        403
    );
    // ListBuckets shows only the caller's buckets.
    let (_, _, body) = e.send(BOB, Method::GET, "/", &[], &[], b"");
    assert!(!String::from_utf8_lossy(&body).contains("<Name>abk</Name>"));
}

#[test]
fn versioning_and_object_lock() {
    let e = env();
    let lock = [("x-amz-bucket-object-lock-enabled", "true")];
    assert_eq!(e.send(ALICE, Method::PUT, "/lkb", &[], &lock, b"").0, 200);
    let (s, h, _) = e.send(
        ALICE,
        Method::PUT,
        "/lkb/doc",
        &[],
        &[
            ("x-amz-object-lock-mode", "COMPLIANCE"),
            (
                "x-amz-object-lock-retain-until-date",
                "2099-01-01T00:00:00Z",
            ),
        ],
        b"v1",
    );
    assert_eq!(s, 200);
    let v1 = h["x-amz-version-id"].to_str().expect("vid").to_string();
    assert_eq!(
        e.send(ALICE, Method::PUT, "/lkb/doc", &[], &[], b"v2").0,
        200
    );
    // A plain delete adds a marker; the locked version survives it.
    let (s, h, _) = e.send(ALICE, Method::DELETE, "/lkb/doc", &[], &[], b"");
    assert_eq!(
        (s, h["x-amz-delete-marker"].to_str().ok()),
        (204, Some("true"))
    );
    assert_eq!(e.send(ALICE, Method::GET, "/lkb/doc", &[], &[], b"").0, 404);
    assert_eq!(
        e.send(
            ALICE,
            Method::GET,
            "/lkb/doc",
            &[("versionId", &v1)],
            &[],
            b""
        )
        .2,
        b"v1"
    );
    // Compliance retention cannot be bypassed, even by root.
    let bypass = [("x-amz-bypass-governance-retention", "true")];
    assert_eq!(
        e.send(
            ROOT,
            Method::DELETE,
            "/lkb/doc",
            &[("versionId", &v1)],
            &bypass,
            b""
        )
        .0,
        403
    );
    let (_, _, list) = e.send(ALICE, Method::GET, "/lkb", &[("versions", "")], &[], b"");
    let list = String::from_utf8_lossy(&list);
    assert_eq!(list.matches("<Version>").count(), 2);
    assert_eq!(list.matches("<DeleteMarker>").count(), 1);
}

#[test]
fn sse_c_requires_the_right_key() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/enc", &[], &[], b"").0, 200);
    let key = "pO3upElrwuEXSoFwCfnZPdSsmt/xWeFa0N9KgDijwVs=";
    let md5 = "DWygnHRtgiJ77HCm+1rvHw==";
    let sse = [
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", key),
        ("x-amz-server-side-encryption-customer-key-md5", md5),
    ];
    let data = vec![42u8; 300_000];
    assert_eq!(
        e.send(ALICE, Method::PUT, "/enc/o", &[], &sse, &data).0,
        200
    );
    let (s, _, body) = e.send(ALICE, Method::GET, "/enc/o", &[], &sse, b"");
    assert_eq!((s, body == data), (200, true));
    // Ranges decrypt from their offset.
    let mut ranged = sse.to_vec();
    ranged.push(("range", "bytes=1000-1999"));
    assert_eq!(
        e.send(ALICE, Method::GET, "/enc/o", &[], &ranged, b"").2,
        data[1000..2000]
    );
    // Without the key, or with another, the content is refused.
    // A server answering over plain HTTP refuses customer keys by default.
    let plain = env_with(S3Config {
        sse_master_key: Some([7u8; 32]),
        ..S3Config::default()
    });
    assert_eq!(plain.send(ALICE, Method::PUT, "/enc", &[], &[], b"").0, 200);
    let (s, _, body) = plain.send(ALICE, Method::PUT, "/enc/o", &[], &sse, b"x");
    assert_eq!(s, 400);
    assert!(String::from_utf8_lossy(&body).contains("secure connection"));
    assert_eq!(
        plain.send(ALICE, Method::GET, "/enc/o", &[], &sse, b"").0,
        400
    );
    assert_eq!(e.send(ALICE, Method::GET, "/enc/o", &[], &[], b"").0, 400);
    let other = [
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        (
            "x-amz-server-side-encryption-customer-key",
            "6b+WOZ1T3cqZMxgThRcXAQBrS5mXKdDUphvpxptl9/4=",
        ),
        (
            "x-amz-server-side-encryption-customer-key-md5",
            "arxBvwY2V4SiOne6yppVPQ==",
        ),
    ];
    assert_eq!(
        e.send(ALICE, Method::GET, "/enc/o", &[], &other, b"").0,
        400
    );
    // SSE-S3: transparent to the reader.
    let s3 = [("x-amz-server-side-encryption", "AES256")];
    assert_eq!(
        e.send(ALICE, Method::PUT, "/enc/s", &[], &s3, b"secret").0,
        200
    );
    let (s, h, body) = e.send(ALICE, Method::GET, "/enc/s", &[], &[], b"");
    assert_eq!((s, body.as_slice()), (200, b"secret".as_slice()));
    assert_eq!(h["x-amz-server-side-encryption"], "AES256");
}

#[test]
fn sse_kms_keys_contexts_and_older_records() {
    use base64::Engine;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/kmsb", &[], &[], b"").0, 200);
    let ctx = b64(r#"{"dept":"finance"}"#);
    let kms = [
        ("x-amz-server-side-encryption", "aws:kms"),
        ("x-amz-server-side-encryption-aws-kms-key-id", "k1"),
        ("x-amz-server-side-encryption-context", ctx.as_str()),
    ];
    let (s, h, _) = e.send(ALICE, Method::PUT, "/kmsb/o", &[], &kms, b"secret");
    assert_eq!(s, 200);
    assert_eq!(h["x-amz-server-side-encryption-aws-kms-key-id"], "k1");
    let (s, h, body) = e.send(ALICE, Method::GET, "/kmsb/o", &[], &[], b"");
    assert_eq!((s, body.as_slice()), (200, b"secret".as_slice()));
    assert_eq!(h["x-amz-server-side-encryption"], "aws:kms");
    assert_eq!(h["x-amz-server-side-encryption-context"], ctx.as_str());
    // The context is bound: changing it in the record breaks the unwrap.
    let store = e.svc.store.clone();
    let rec = store.head_version("kmsb", "o", None).expect("head");
    assert_eq!(rec.sys("sse-kms"), Some("builtin"));
    store
        .update_version("kmsb", "o", None, |r| {
            for (n, v) in &mut r.sys {
                if n == "sse-context" {
                    *v = b64(r#"{"dept":"other"}"#);
                }
            }
            Ok(())
        })
        .expect("update");
    assert_eq!(e.send(ALICE, Method::GET, "/kmsb/o", &[], &[], b"").0, 500);
    // A context needs aws:kms, and must be base64 JSON of strings.
    let bad = [
        ("x-amz-server-side-encryption", "AES256"),
        ("x-amz-server-side-encryption-context", ctx.as_str()),
    ];
    assert_eq!(
        e.send(ALICE, Method::PUT, "/kmsb/p", &[], &bad, b"x").0,
        400
    );
    let bad_ctx = b64(r#"{"n":1}"#);
    let bad = [
        ("x-amz-server-side-encryption", "aws:kms"),
        ("x-amz-server-side-encryption-context", bad_ctx.as_str()),
    ];
    assert_eq!(
        e.send(ALICE, Method::PUT, "/kmsb/p", &[], &bad, b"x").0,
        400
    );
    // aws:kms without a key id uses the default key.
    let (s, h, _) = e.send(
        ALICE,
        Method::PUT,
        "/kmsb/d",
        &[],
        &[("x-amz-server-side-encryption", "aws:kms")],
        b"d",
    );
    assert_eq!(s, 200);
    assert_eq!(
        h["x-amz-server-side-encryption-aws-kms-key-id"],
        crate::kms::BUILTIN_DEFAULT
    );
    // A record from before the KMS (the object key sealed under the master
    // key) still reads.
    let (key, _) = e
        .svc
        .read_key(
            &store.head_version("kmsb", "d", None).expect("head").sys,
            "kmsb",
            "d",
            &http::HeaderMap::new(),
            "",
        )
        .expect("read key")
        .expect("encrypted");
    let legacy_sys = [
        ("sse".to_string(), "SSE-S3".to_string()),
        (
            "sse-key".to_string(),
            key.seal(&crate::sse::s3_kek(&[7u8; 32], "kmsb", "d"), &[2u8; 12]),
        ),
        ("sse-alg".to_string(), "AES256".to_string()),
    ];
    store
        .update_version("kmsb", "d", None, |r| {
            r.sys
                .retain(|(n, _)| !n.starts_with("sse") || n == "sse-format");
            r.sys.extend(legacy_sys.iter().cloned());
            Ok(())
        })
        .expect("update");
    let (s, _, body) = e.send(ALICE, Method::GET, "/kmsb/d", &[], &[], b"");
    assert_eq!((s, body.as_slice()), (200, b"d".as_slice()));
}

/// Rewrites the inline content of `bucket/key` (keeping its CRC valid, as
/// someone with write access to the drives could).
fn tamper(e: &Env, bucket: &str, key: &str, f: impl Fn(&mut Vec<u8>) + Sync) {
    e.svc
        .store
        .update_version(bucket, key, None, |r| {
            let fs_store::Storage::Inline(d) = &mut r.storage else {
                panic!("expected inline content");
            };
            f(d);
            r.crc32c = crc32c::crc32c(d);
            r.size = d.len() as u64;
            Ok(())
        })
        .expect("tamper");
}

#[test]
fn encrypted_content_is_authenticated() {
    use crate::sse::{OVERHEAD, PACKAGE, SEALED};
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/auth", &[], &[], b"").0, 200);
    let sse = [("x-amz-server-side-encryption", "AES256")];
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        e.send(ALICE, Method::PUT, "/auth/a", &[], &sse, &data).0,
        200
    );
    let rec = e.svc.store.head_object("auth", "a").expect("head");
    assert_eq!(rec.size, data.len() as u64 + 2 * OVERHEAD, "two packages");
    let (s, h, body) = e.send(ALICE, Method::HEAD, "/auth/a", &[], &[], b"");
    assert_eq!(
        (s, h["content-length"].to_str().ok()),
        (200, Some(data.len().to_string().as_str()))
    );
    assert!(body.is_empty());
    assert_eq!(e.send(ALICE, Method::GET, "/auth/a", &[], &[], b"").2, data);
    // Ranges inside one package and across the boundary.
    let p = PACKAGE as usize;
    for (a, b) in [(0, 99), (p - 10, p + 10), (p, p), (99_990, 99_999)] {
        let r = format!("bytes={a}-{b}");
        let (s, _, body) = e.send(ALICE, Method::GET, "/auth/a", &[], &[("range", &r)], b"");
        assert_eq!((s, body.as_slice()), (206, &data[a..=b]), "{r}");
    }

    // A flipped bit in the second package: the first still reads, the
    // second is refused.
    tamper(&e, "auth", "a", |d| d[SEALED as usize + 100] ^= 1);
    let (_, _, body) = e.send(ALICE, Method::GET, "/auth/a", &[], &[], b"");
    assert_ne!(body, data);
    let (s, _, body) = e.send(
        ALICE,
        Method::GET,
        "/auth/a",
        &[],
        &[("range", "bytes=0-99")],
        b"",
    );
    assert_eq!((s, body.as_slice()), (206, &data[..100]));
    let (_, _, body) = e.send(
        ALICE,
        Method::GET,
        "/auth/a",
        &[],
        &[("range", "bytes=70000-70099")],
        b"",
    );
    assert_ne!(body.as_slice(), &data[70_000..70_100]);

    // Truncated to its first package (the last package is gone).
    assert_eq!(
        e.send(ALICE, Method::PUT, "/auth/b", &[], &sse, &data).0,
        200
    );
    tamper(&e, "auth", "b", |d| d.truncate(SEALED as usize));
    let (_, _, body) = e.send(ALICE, Method::GET, "/auth/b", &[], &[], b"");
    assert_ne!(body.as_slice(), &data[..p]);

    // The packages of another object (same bucket, same name pattern) do
    // not decrypt under this one's key.
    assert_eq!(
        e.send(ALICE, Method::PUT, "/auth/c", &[], &sse, &data).0,
        200
    );
    assert_eq!(
        e.send(ALICE, Method::PUT, "/auth/d", &[], &sse, &data).0,
        200
    );
    let fs_store::Storage::Inline(other) =
        e.svc.store.head_object("auth", "d").expect("head").storage
    else {
        panic!("inline");
    };
    tamper(&e, "auth", "c", |d| d.clone_from(&other));
    let (_, _, body) = e.send(ALICE, Method::GET, "/auth/c", &[], &[], b"");
    assert_ne!(body, data);

    // Removing the format record does not downgrade the object to the
    // unauthenticated format: the format is sealed with the key.
    e.svc
        .store
        .update_version("auth", "d", None, |r| {
            r.sys.retain(|(n, _)| n != "sse-format");
            Ok(())
        })
        .expect("update");
    let (s, _, body) = e.send(ALICE, Method::GET, "/auth/d", &[], &[], b"");
    assert!(s != 200 || body != data, "status {s}");
}

#[test]
fn encrypted_multipart_sizes_ranges_and_parts() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/mpe", &[], &[], b"").0, 200);
    let sse = [("x-amz-server-side-encryption", "AES256")];
    let (s, _, body) = e.send(ALICE, Method::POST, "/mpe/o", &[("uploads", "")], &sse, b"");
    assert_eq!(s, 200);
    let text = String::from_utf8(body).expect("utf8");
    let id = text
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split("</UploadId>").next())
        .expect("upload id")
        .to_string();
    let p1: Vec<u8> = (0..5 * 1024 * 1024 + 3u32)
        .map(|i| (i % 249) as u8)
        .collect();
    let p2: Vec<u8> = (0..1000u32).map(|i| (i % 7) as u8).collect();
    let mut etags = Vec::new();
    for (n, data) in [("1", &p1), ("2", &p2)] {
        let (s, h, _) = e.send(
            ALICE,
            Method::PUT,
            "/mpe/o",
            &[("partNumber", n), ("uploadId", &id)],
            &[],
            data,
        );
        assert_eq!(s, 200);
        etags.push(h["etag"].to_str().expect("etag").to_string());
    }
    // ListParts reports the sizes sent.
    let (_, _, body) = e.send(ALICE, Method::GET, "/mpe/o", &[("uploadId", &id)], &[], b"");
    let text = String::from_utf8(body).expect("utf8");
    assert!(
        text.contains(&format!("<Size>{}</Size>", p1.len())),
        "{text}"
    );
    assert!(text.contains("<Size>1000</Size>"), "{text}");
    let complete = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        etags[0], etags[1]
    );
    let (s, _, body) = e.send(
        ALICE,
        Method::POST,
        "/mpe/o",
        &[("uploadId", &id)],
        &[],
        complete.as_bytes(),
    );
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    let all = [p1.clone(), p2.clone()].concat();
    let (s, h, body) = e.send(ALICE, Method::GET, "/mpe/o", &[], &[], b"");
    assert_eq!(
        (s, h["content-length"].to_str().ok()),
        (200, Some(all.len().to_string().as_str()))
    );
    assert!(body == all);
    // A range across the two parts, and part 2 alone.
    let a = p1.len() - 5;
    let r = format!("bytes={a}-{}", a + 9);
    let (s, _, body) = e.send(ALICE, Method::GET, "/mpe/o", &[], &[("range", &r)], b"");
    assert_eq!((s, body.as_slice()), (206, &all[a..a + 10]));
    let (s, h, body) = e.send(
        ALICE,
        Method::GET,
        "/mpe/o",
        &[("partNumber", "2")],
        &[],
        b"",
    );
    assert_eq!((s, body.as_slice()), (206, p2.as_slice()));
    assert_eq!(h["content-length"], "1000");

    // A part below the minimum size is refused, though it is stored larger.
    let (_, _, body) = e.send(ALICE, Method::POST, "/mpe/s", &[("uploads", "")], &sse, b"");
    let text = String::from_utf8(body).expect("utf8");
    let id = text
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split("</UploadId>").next())
        .expect("upload id")
        .to_string();
    let small = vec![1u8; 5 * 1024 * 1024 - 10];
    let mut etags = Vec::new();
    for (n, data) in [("1", &small), ("2", &p2)] {
        let (_, h, _) = e.send(
            ALICE,
            Method::PUT,
            "/mpe/s",
            &[("partNumber", n), ("uploadId", &id)],
            &[],
            data,
        );
        etags.push(h["etag"].to_str().expect("etag").to_string());
    }
    let complete = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        etags[0], etags[1]
    );
    let (s, _, body) = e.send(
        ALICE,
        Method::POST,
        "/mpe/s",
        &[("uploadId", &id)],
        &[],
        complete.as_bytes(),
    );
    assert_eq!(s, 400);
    assert!(String::from_utf8_lossy(&body).contains("EntityTooSmall"));
}

#[test]
fn format_1_encrypted_objects_still_read() {
    use crate::handler::encrypt::EncryptBody;
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/old", &[], &[], b"").0, 200);
    // Write as before format 2: AES-CTR content, a format 1 key.
    let ok = crate::sse::ObjectKey::legacy(&[4u8; 48]);
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    let opts = fs_store::PutOptions {
        sys: vec![
            ("sse".into(), "SSE-S3".into()),
            (
                "sse-key".into(),
                ok.seal(&crate::sse::s3_kek(&[7u8; 32], "old", "o"), &[1u8; 12]),
            ),
            ("sse-alg".into(), "AES256".into()),
        ],
        ..Default::default()
    };
    let mut src = fs_store::ChunkedBody(data.chunks(30_000).map(<[u8]>::to_vec).collect());
    let mut enc = EncryptBody::new(&mut src, Some(&ok), 1, None, [0u8; 8]);
    e.rt.block_on(e.svc.store.put_object("old", "o", &mut enc, opts))
        .expect("put");
    let rec = e.svc.store.head_object("old", "o").expect("head");
    assert_eq!(rec.size, data.len() as u64);
    assert_eq!(e.send(ALICE, Method::GET, "/old/o", &[], &[], b"").2, data);
    let (s, _, body) = e.send(
        ALICE,
        Method::GET,
        "/old/o",
        &[],
        &[("range", "bytes=70000-70099")],
        b"",
    );
    assert_eq!((s, body.as_slice()), (206, &data[70_000..70_100]));
    // Copying it onto itself rewrites it in format 2.
    let (s, _, _) = e.send(
        ALICE,
        Method::PUT,
        "/old/o",
        &[],
        &[
            ("x-amz-copy-source", "/old/o"),
            ("x-amz-metadata-directive", "REPLACE"),
            ("x-amz-server-side-encryption", "AES256"),
        ],
        b"",
    );
    assert_eq!(s, 200);
    let rec = e.svc.store.head_object("old", "o").expect("head");
    assert_eq!(rec.sys("sse-format"), Some("2"));
    assert_eq!(e.send(ALICE, Method::GET, "/old/o", &[], &[], b"").2, data);
}

/// System metadata of a format 1 SSE-S3 version sealed under the test
/// master key.
fn legacy_sys(ok: &crate::sse::ObjectKey, bucket: &str, key: &str) -> Vec<(String, String)> {
    vec![
        ("sse".into(), "SSE-S3".into()),
        (
            "sse-key".into(),
            ok.seal(&crate::sse::s3_kek(&[7u8; 32], bucket, key), &[1u8; 12]),
        ),
        ("sse-alg".into(), "AES256".into()),
    ]
}

/// Writes `data` as a format 1 encrypted object (as before format 2):
/// in one piece, or as multipart parts of `part` bytes.
fn put_legacy(e: &Env, bucket: &str, key: &str, data: &[u8], part: Option<usize>) {
    use crate::handler::encrypt::EncryptBody;
    let ok = crate::sse::ObjectKey::legacy(&[key.len() as u8; 48]);
    let opts = fs_store::PutOptions {
        sys: legacy_sys(&ok, bucket, key),
        ..Default::default()
    };
    let store = &e.svc.store;
    let Some(part) = part else {
        let mut src = fs_store::ChunkedBody(data.chunks(30_000).map(<[u8]>::to_vec).collect());
        let mut enc = EncryptBody::new(&mut src, Some(&ok), 1, None, [0u8; 8]);
        e.rt.block_on(store.put_object(bucket, key, &mut enc, opts))
            .expect("put");
        return;
    };
    let id = store.create_multipart(bucket, key, opts).expect("create");
    let mut done = Vec::new();
    for (i, c) in data.chunks(part).enumerate() {
        let n = i as u32 + 1;
        let mut src = fs_store::ChunkedBody::whole(c.to_vec());
        let mut enc = EncryptBody::new(&mut src, Some(&ok), n, None, [0u8; 8]);
        let p =
            e.rt.block_on(store.upload_part(bucket, key, &id, n, &mut enc, None))
                .expect("part");
        done.push((n, p.etag));
    }
    e.rt.block_on(store.complete_multipart(
        bucket,
        key,
        &id,
        &done,
        fs_store::PutCondition::default(),
        Vec::new(),
    ))
    .expect("complete");
}

#[test]
fn reencrypt_job_rewrites_format_1_versions_in_place() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/reenc", &[], &[], b"").0, 200);
    let make = |n: usize, m: u32| -> Vec<u8> { (0..n as u32).map(|i| (i % m) as u8).collect() };
    let small = make(100_000, 251);
    let big = make(300_000, 241);
    let multi = make(5 * 1024 * 1024 + 2000, 239);
    put_legacy(&e, "reenc", "small", &small, None);
    put_legacy(&e, "reenc", "big", &big, None);
    put_legacy(&e, "reenc", "multi", &multi, Some(5 * 1024 * 1024));
    let sse = [("x-amz-server-side-encryption", "AES256")];
    assert_eq!(
        e.send(ALICE, Method::PUT, "/reenc/new", &[], &sse, &small)
            .0,
        200
    );
    let before: Vec<_> = ["small", "big", "multi", "new"]
        .iter()
        .map(|k| e.svc.store.head_object("reenc", k).expect("head"))
        .collect();
    assert!(before[2].etag.contains('-'), "multipart");
    assert_eq!(before[0].sys("sse-format"), None);

    let id = e
        .svc
        .batch_start(
            &serde_json::json!({"reencrypt": {"bucket": "reenc"}}),
            "root",
        )
        .expect("start");
    assert!(id.starts_with("reencrypt-"));
    for _ in 0..10 {
        if !e.rt.block_on(e.svc.batch_pass()) {
            break;
        }
    }
    for (k, (old, data)) in ["small", "big", "multi", "new"]
        .iter()
        .zip(before.iter().zip([&small, &big, &multi, &small]))
    {
        let rec = e.svc.store.head_object("reenc", k).expect("head");
        assert_eq!(rec.sys("sse-format"), Some("2"), "{k}");
        assert_eq!(
            (&rec.etag, &rec.version_id),
            (&old.etag, &old.version_id),
            "{k}"
        );
        assert_ne!(rec.sys("sse-key"), None);
        if *k == "new" {
            // Already format 2: untouched.
            assert_eq!(rec.sys("sse-key"), old.sys("sse-key"));
        } else {
            assert_ne!(rec.sys("sse-key"), old.sys("sse-key"), "{k}");
            assert!(rec.size > old.size, "{k} stored with package overhead");
        }
        let (s, h, body) = e.send(ALICE, Method::GET, &format!("/reenc/{k}"), &[], &[], b"");
        assert_eq!(s, 200, "{k}");
        assert!(body == **data, "{k} content");
        assert_eq!(
            h["content-length"].to_str().ok(),
            Some(data.len().to_string().as_str())
        );
    }
    // The multipart object kept its parts.
    let (s, _, body) = e.send(
        ALICE,
        Method::GET,
        "/reenc/multi",
        &[("partNumber", "2")],
        &[],
        b"",
    );
    assert_eq!((s, body.as_slice()), (206, &multi[5 * 1024 * 1024..]));
    let a = 5 * 1024 * 1024 - 7;
    let r = format!("bytes={a}-{}", a + 20);
    let (s, _, body) = e.send(
        ALICE,
        Method::GET,
        "/reenc/multi",
        &[],
        &[("range", &r)],
        b"",
    );
    assert_eq!((s, body.as_slice()), (206, &multi[a..=a + 20]));
    // Now authenticated: a flipped bit is refused.
    tamper(&e, "reenc", "small", |d| d[10] ^= 1);
    let (_, _, body) = e.send(ALICE, Method::GET, "/reenc/small", &[], &[], b"");
    assert_ne!(body, small);
}

#[test]
fn admin_api_needs_admin_rights() {
    let e = env();
    let body = br#"{"accessKey":"carol","secretKey":"carol-secret"}"#;
    assert_eq!(
        e.send(
            ALICE,
            Method::POST,
            "/flashscribe/admin/v1/user/add",
            &[],
            &[],
            body
        )
        .0,
        403
    );
    assert_eq!(
        e.send(
            ROOT,
            Method::POST,
            "/flashscribe/admin/v1/user/add",
            &[],
            &[],
            body
        )
        .0,
        200
    );
    let (s, _, list) = e.send(
        ROOT,
        Method::GET,
        "/flashscribe/admin/v1/user/list",
        &[],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    assert!(String::from_utf8_lossy(&list).contains("carol"));
    // A user may create service accounts for themselves only.
    let mine = br#"{"accessKey":"alice-ci","secretKey":"alice-ci-secret"}"#;
    assert_eq!(
        e.send(
            ALICE,
            Method::POST,
            "/flashscribe/admin/v1/svcacct/add",
            &[],
            &[],
            mine
        )
        .0,
        200
    );
    let theirs = br#"{"parent":"bob","accessKey":"bob-ci","secretKey":"bob-ci-secret"}"#;
    assert_eq!(
        e.send(
            ALICE,
            Method::POST,
            "/flashscribe/admin/v1/svcacct/add",
            &[],
            &[],
            theirs
        )
        .0,
        403
    );
}

#[test]
fn bucket_quota_refuses_writes_past_the_limit() {
    let e = env();
    assert_eq!(e.send(ROOT, Method::PUT, "/quo", &[], &[], b"").0, 200);
    let set = br#"{"bucket":"quo","size":100}"#;
    assert_eq!(
        e.send(
            ALICE,
            Method::POST,
            "/flashscribe/admin/v1/quota/set",
            &[],
            &[],
            set
        )
        .0,
        403
    );
    assert_eq!(
        e.send(
            ROOT,
            Method::POST,
            "/flashscribe/admin/v1/quota/set",
            &[],
            &[],
            set
        )
        .0,
        200
    );
    assert_eq!(
        e.send(ROOT, Method::PUT, "/quo/a", &[], &[], &[1u8; 60]).0,
        200
    );
    let (s, _, body) = e.send(ROOT, Method::PUT, "/quo/b", &[], &[], &[1u8; 60]);
    assert_eq!(s, 400);
    assert!(
        String::from_utf8_lossy(&body).contains("XMinioAdminBucketQuotaExceeded"),
        "{}",
        String::from_utf8_lossy(&body)
    );
    // A copy counts the source's size too.
    assert_eq!(
        e.send(
            ROOT,
            Method::PUT,
            "/quo/c",
            &[],
            &[("x-amz-copy-source", "/quo/a")],
            b""
        )
        .0,
        400
    );
    // Small writes still fit.
    assert_eq!(
        e.send(ROOT, Method::PUT, "/quo/d", &[], &[], &[1u8; 30]).0,
        200
    );
    let (s, _, info) = e.send(
        ROOT,
        Method::GET,
        "/flashscribe/admin/v1/quota/get",
        &[("bucket", "quo")],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let v: serde_json::Value = serde_json::from_slice(&info).expect("json");
    assert_eq!(
        (v["quota"].as_u64(), v["usage"].as_u64()),
        (Some(100), Some(90))
    );
    let clear = br#"{"bucket":"quo"}"#;
    assert_eq!(
        e.send(
            ROOT,
            Method::POST,
            "/flashscribe/admin/v1/quota/clear",
            &[],
            &[],
            clear
        )
        .0,
        200
    );
    assert_eq!(
        e.send(ROOT, Method::PUT, "/quo/b", &[], &[], &[1u8; 60]).0,
        200
    );
}

#[test]
fn compressed_objects_read_back_whole_and_by_range() {
    let e = env_with(S3Config {
        sse_master_key: Some([7u8; 32]),
        sse_c_over_http: true,
        compression: Some(super::compress::CompressionConfig {
            allow_encryption: true,
            ..Default::default()
        }),
        ..S3Config::default()
    });
    assert_eq!(e.send(ROOT, Method::PUT, "/zip", &[], &[], b"").0, 200);
    let data: Vec<u8> = (0..3_000_000u32)
        .map(|i| b"flashscribe log line "[(i % 21) as usize])
        .collect();
    let md5 = {
        use md5::Digest;
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            md5::Md5::digest(&data),
        )
    };
    let (s, h, _) = e.send(
        ROOT,
        Method::PUT,
        "/zip/a.log",
        &[],
        &[("content-md5", &md5)],
        &data,
    );
    assert_eq!(s, 200);
    let etag = h["etag"].to_str().expect("etag").to_string();
    // Stored smaller, reported at full size.
    let rec = e.svc.store.head_object("zip", "a.log").expect("head");
    assert!(rec.size < data.len() as u64 / 4, "stored {}", rec.size);
    let (s, h, _) = e.send(ROOT, Method::HEAD, "/zip/a.log", &[], &[], b"");
    assert_eq!(s, 200);
    assert_eq!(h["content-length"], data.len().to_string().as_str());
    assert_eq!(h["etag"].to_str().expect("etag"), etag);
    let (s, _, got) = e.send(ROOT, Method::GET, "/zip/a.log", &[], &[], b"");
    assert_eq!(s, 200);
    assert!(got == data);
    for (a, b) in [
        (0usize, 0usize),
        (1_048_570, 1_048_590),
        (2_999_990, 2_999_999),
    ] {
        let (s, _, got) = e.send(
            ROOT,
            Method::GET,
            "/zip/a.log",
            &[],
            &[("range", &format!("bytes={a}-{b}"))],
            b"",
        );
        assert_eq!(s, 206);
        assert!(got == data[a..=b], "range {a}-{b}");
    }
    let (_, _, list) = e.send(ROOT, Method::GET, "/zip", &[("list-type", "2")], &[], b"");
    assert!(String::from_utf8_lossy(&list).contains("<Size>3000000</Size>"));
    // A bad Content-MD5 is still refused.
    let (s, _, _) = e.send(
        ROOT,
        Method::PUT,
        "/zip/b.log",
        &[],
        &[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")],
        &data,
    );
    assert_eq!(s, 400);
    // Copies decompress the source (and recompress).
    assert_eq!(
        e.send(
            ROOT,
            Method::PUT,
            "/zip/c.log",
            &[],
            &[("x-amz-copy-source", "/zip/a.log")],
            b""
        )
        .0,
        200
    );
    let (_, _, got) = e.send(ROOT, Method::GET, "/zip/c.log", &[], &[], b"");
    assert!(got == data);
    // Compressed and encrypted.
    let key = [9u8; 32];
    let b64 = |x: &[u8]| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, x);
    let kmd5 = {
        use md5::Digest;
        b64(&md5::Md5::digest(key))
    };
    let sse = [
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ("x-amz-server-side-encryption-customer-key", &b64(&key)),
        ("x-amz-server-side-encryption-customer-key-md5", &kmd5),
    ];
    assert_eq!(
        e.send(ROOT, Method::PUT, "/zip/d.log", &[], &sse, &data).0,
        200
    );
    assert!(e.svc.store.head_object("zip", "d.log").expect("head").size < data.len() as u64 / 4);
    let mut ranged = sse.to_vec();
    ranged.push(("range", "bytes=2000000-2000100"));
    let (s, _, got) = e.send(ROOT, Method::GET, "/zip/d.log", &[], &ranged, b"");
    assert_eq!(s, 206);
    assert!(got == data[2_000_000..=2_000_100]);
    // Not compressed: an image.
    assert_eq!(
        e.send(
            ROOT,
            Method::PUT,
            "/zip/e.png",
            &[],
            &[("content-type", "image/png")],
            &data
        )
        .0,
        200
    );
    assert_eq!(
        e.svc.store.head_object("zip", "e.png").expect("head").size,
        data.len() as u64
    );
}

#[test]
fn admin_trace_streams_finished_requests() {
    let e = env();
    let path = "/flashscribe/admin/v1/trace";
    // Needs admin rights.
    assert_eq!(e.send(ALICE, Method::GET, path, &[], &[], b"").0, 403);
    assert_eq!(
        e.send(ROOT, Method::GET, path, &[("min-ms", "x")], &[], b"")
            .0,
        400
    );
    let resp = e.open(ROOT, Method::GET, path, &[("bucket", "trc")]);
    assert_eq!(resp.status().as_u16(), 200);
    let super::S3Body::Stream(mut rx) = resp.into_body() else {
        panic!("a stream")
    };
    assert_eq!(e.send(ROOT, Method::PUT, "/trc", &[], &[], b"").0, 200);
    assert_eq!(e.send(ROOT, Method::PUT, "/other", &[], &[], b"").0, 200);
    assert_eq!(
        e.send(ROOT, Method::PUT, "/trc/a/b", &[], &[], b"hello").0,
        200
    );
    assert_eq!(e.send(ALICE, Method::GET, "/trc/a/b", &[], &[], b"").0, 403);
    let mut lines = Vec::new();
    while lines.len() < 3 {
        let chunk =
            e.rt.block_on(rx.recv())
                .expect("stream open")
                .expect("chunk");
        for l in String::from_utf8_lossy(&chunk).lines() {
            if !l.trim().is_empty() {
                lines.push(serde_json::from_str::<serde_json::Value>(l).expect("json"));
            }
        }
    }
    // Only bucket trc, in order: create, put, the denied get.
    assert_eq!(lines[0]["api"], "createbucket");
    assert_eq!(lines[1]["api"], "putobject");
    assert_eq!(lines[1]["object"], "a/b");
    assert_eq!(lines[1]["rx"], 5);
    assert_eq!(lines[1]["accessKey"], "root");
    assert_eq!(lines[2]["status"], 403);
    assert_eq!(lines[2]["error"], "AccessDenied");
    assert_eq!(lines[2]["method"], "GET");
    assert!(
        lines[2]["requestId"]
            .as_str()
            .is_some_and(|i| i.len() == 16)
    );
    assert!(lines.iter().all(|l| l["bucket"] == "trc"));
    // Closing the stream unsubscribes.
    drop(rx);
    for _ in 0..100 {
        if e.svc.traces.receiver_count() == 0 {
            break;
        }
        e.send(ROOT, Method::GET, "/trc/a/b", &[], &[], b"");
    }
    assert_eq!(e.svc.traces.receiver_count(), 0);
}

#[test]
fn admin_object_speedtest_writes_reads_and_cleans_up() {
    let e = env();
    let path = "/flashscribe/admin/v1/speedtest/object";
    assert_eq!(e.send(ALICE, Method::POST, path, &[], &[], b"").0, 403);
    for bad in [
        r#"{"size":"0"}"#,
        r#"{"concurrency":"1000"}"#,
        r#"{"duration":"-1"}"#,
        r#"{"size":"big"}"#,
    ] {
        assert_eq!(
            e.send(ROOT, Method::POST, path, &[], &[], bad.as_bytes()).0,
            400,
            "{bad}"
        );
    }
    // Three workers, one object each (a zero-length phase still does one
    // operation per worker), spanning several store chunks.
    let size = (3 << 20) + 17;
    let req = format!(r#"{{"size":"{size}","concurrency":"3","duration":"0"}}"#);
    let (s, _, body) = e.send(ROOT, Method::POST, path, &[], &[], req.as_bytes());
    assert_eq!(s, 200, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["put"]["objects"], 3);
    assert_eq!(v["put"]["bytes"], 3 * size);
    assert_eq!(v["get"]["objects"], 3);
    assert_eq!(v["get"]["bytes"], 3 * size);
    assert_eq!(v["put"]["errorCount"], 0);
    assert_eq!(v["concurrency"], 3);
    assert!(v.get("cleanup").is_none(), "{v}");
    // Its bucket is gone.
    let (_, _, list) = e.send(ROOT, Method::GET, "/", &[], &[], b"");
    assert!(
        !String::from_utf8_lossy(&list).contains("flashscribe-speedtest"),
        "{}",
        String::from_utf8_lossy(&list)
    );
}

#[derive(Default)]
struct Spans(std::sync::Mutex<Vec<crate::otel::SpanData>>);

impl crate::otel::SpanSink for Spans {
    fn record(&self, span: crate::otel::SpanData) {
        self.0.lock().expect("spans").push(span);
    }
}

#[test]
fn opentelemetry_spans_join_the_callers_trace() {
    use crate::otel::{Attr, Sampler};
    let spans = Arc::new(Spans::default());
    let mut e = env();
    e.svc = e.svc.with_tracing(
        spans.clone(),
        Sampler::ParentBased(Box::new(Sampler::AlwaysOn)),
    );
    let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    assert_eq!(
        e.send(ROOT, Method::PUT, "/otel", &[], &[("traceparent", tp)], b"")
            .0,
        200
    );
    assert_eq!(
        e.send(ROOT, Method::PUT, "/otel/k", &[], &[], b"hey").0,
        200
    );
    // The caller decided not to sample: no span.
    let unsampled = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00";
    e.send(
        ROOT,
        Method::GET,
        "/otel/k",
        &[],
        &[("traceparent", unsampled)],
        b"",
    );
    assert_eq!(e.send(ALICE, Method::GET, "/otel/k", &[], &[], b"").0, 403);
    // Probes get none.
    assert_eq!(
        e.send(None, Method::GET, "/health/live", &[], &[], b"").0,
        200
    );
    let got = spans.0.lock().expect("spans").clone();
    assert_eq!(got.len(), 3, "{got:?}");
    // Joined to the caller's trace, under its span.
    assert_eq!(
        crate::otel::hex(&got[0].trace_id),
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    assert_eq!(
        got[0].parent_span_id,
        Some([0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7])
    );
    assert_eq!(got[0].name, "s3.createbucket");
    // A request without one starts its own trace.
    assert_ne!(got[1].trace_id, got[0].trace_id);
    assert_eq!(got[1].parent_span_id, None);
    assert_ne!(got[1].span_id, [0; 8]);
    let attr = |s: &crate::otel::SpanData, k: &str| {
        s.attributes
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(attr(&got[1], "aws.s3.key"), Some(Attr::Str("k".into())));
    assert_eq!(attr(&got[1], "http.request.body.size"), Some(Attr::Int(3)));
    assert!(got[1].end_unix_nanos >= got[1].start_unix_nanos);
    // A client error is recorded but is not a span error.
    assert_eq!(
        attr(&got[2], "http.response.status_code"),
        Some(Attr::Int(403))
    );
    assert_eq!(
        attr(&got[2], "error.type"),
        Some(Attr::Str("AccessDenied".into()))
    );
    assert_eq!(got[2].error, None);
}

#[test]
fn delete_objects_runs_keys_together_and_answers_in_order() {
    let e = env();
    assert_eq!(e.send(ROOT, Method::PUT, "/mdel", &[], &[], b"").0, 200);
    let on = b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
    assert_eq!(
        e.send(ROOT, Method::PUT, "/mdel", &[("versioning", "")], &[], on)
            .0,
        200
    );
    for k in 0..40 {
        let path = format!("/mdel/k{k:02}");
        assert_eq!(e.send(ROOT, Method::PUT, &path, &[], &[], b"x").0, 200);
    }
    // 40 keys, one of them twice (two delete markers, in order), and a
    // malformed version id in the middle.
    let mut doc = String::from("<Delete>");
    for k in 0..40 {
        doc.push_str(&format!("<Object><Key>k{k:02}</Key></Object>"));
        if k == 20 {
            doc.push_str("<Object><Key>k05</Key></Object>");
            doc.push_str("<Object><Key>k07</Key><VersionId>bad</VersionId></Object>");
        }
    }
    doc.push_str("</Delete>");
    let md5 = {
        use md5::Digest;
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            md5::Md5::digest(doc.as_bytes()),
        )
    };
    let (s, _, body) = e.send(
        ROOT,
        Method::POST,
        "/mdel",
        &[("delete", "")],
        &[("content-md5", &md5)],
        doc.as_bytes(),
    );
    assert_eq!(s, 200);
    let body = String::from_utf8(body).expect("utf8");
    let keys: Vec<&str> = body
        .split("<Key>")
        .skip(1)
        .map(|p| p.split('<').next().unwrap_or(""))
        .collect();
    let mut want: Vec<String> = (0..21).map(|k| format!("k{k:02}")).collect();
    want.push("k05".into());
    want.push("k07".into());
    want.extend((21..40).map(|k| format!("k{k:02}")));
    assert_eq!(keys, want);
    assert_eq!(body.matches("<Error>").count(), 1, "{body}");
    assert_eq!(body.matches("<DeleteMarker>true").count(), 41);
    // k05 now has its object and two delete markers.
    let (s, _, versions) = e.send(
        ROOT,
        Method::GET,
        "/mdel",
        &[("versions", ""), ("prefix", "k05")],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let versions = String::from_utf8(versions).expect("utf8");
    assert_eq!(versions.matches("<DeleteMarker>").count(), 2, "{versions}");
    // Every key reads as deleted.
    for k in 0..40 {
        let path = format!("/mdel/k{k:02}");
        assert_eq!(e.send(ROOT, Method::GET, &path, &[], &[], b"").0, 404);
    }
}

// --- MCP server ---------------------------------------------------------------

impl Env {
    /// One MCP JSON-RPC call (`params` for `method`), signed as `who`.
    fn mcp(
        &self,
        who: Option<(&str, &str)>,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let msg =
            serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params});
        let body = msg.to_string();
        let (s, _, out) = self.send(
            who,
            Method::POST,
            super::mcp::PATH,
            &[],
            &[("content-type", "application/json")],
            body.as_bytes(),
        );
        assert_eq!(s, 200, "{}", String::from_utf8_lossy(&out));
        serde_json::from_slice(&out).expect("json")
    }

    /// `tools/call`: the result object.
    fn tool(
        &self,
        who: Option<(&str, &str)>,
        name: &str,
        args: serde_json::Value,
    ) -> serde_json::Value {
        let r = self.mcp(
            who,
            "tools/call",
            serde_json::json!({"name": name, "arguments": args}),
        );
        r["result"].clone()
    }

    /// An unsigned request to the MCP endpoint with these headers.
    fn mcp_raw(&self, method: Method, headers: &[(&str, &str)], body: &[u8]) -> Out {
        self.send(None, method, super::mcp::PATH, &[], headers, body)
    }
}

fn tool_value(r: &serde_json::Value) -> &serde_json::Value {
    assert_eq!(r["isError"], false, "{r}");
    &r["structuredContent"]
}

fn tool_error(r: &serde_json::Value) -> String {
    assert_eq!(r["isError"], true, "{r}");
    r["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn mcp_protocol() {
    let e = env();
    let init = e.mcp(
        ALICE,
        "initialize",
        serde_json::json!({"protocolVersion": "2025-03-26", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "1"}}),
    );
    assert_eq!(init["id"], 7);
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "flashscribe");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    // An unknown version gets the newest.
    let init = e.mcp(
        ALICE,
        "initialize",
        serde_json::json!({"protocolVersion": "1999-01-01"}),
    );
    assert_eq!(init["result"]["protocolVersion"], super::mcp::VERSIONS[0]);
    assert_eq!(
        e.mcp(ALICE, "ping", serde_json::json!({}))["result"],
        serde_json::json!({})
    );
    let names: Vec<String> = e.mcp(ALICE, "tools/list", serde_json::json!({}))["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default().to_string())
        .collect();
    assert_eq!(
        names,
        [
            "list",
            "get_object",
            "search",
            "graph_neighbors",
            "prompt_object",
            "recall",
            "sql",
            "explain_access"
        ]
    );
    // Unknown methods and tools are protocol errors.
    assert_eq!(
        e.mcp(ALICE, "nope", serde_json::json!({}))["error"]["code"],
        -32601
    );
    assert_eq!(
        e.mcp(ALICE, "tools/call", serde_json::json!({"name": "nope"}))["error"]["code"],
        -32602
    );
    // A notification is accepted with 202 and no body.
    let note = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let (s, _, body) = e.send(ALICE, Method::POST, super::mcp::PATH, &[], &[], note);
    assert_eq!((s, body.len()), (202, 0));
    // A batch answers each request.
    let batch = br#"[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#;
    let (s, _, body) = e.send(ALICE, Method::POST, super::mcp::PATH, &[], &[], batch);
    assert_eq!(s, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v.as_array().map(Vec::len), Some(2));
    // Malformed JSON, GET and DELETE, an unsupported protocol header.
    let (s, _, body) = e.send(ALICE, Method::POST, super::mcp::PATH, &[], &[], b"{");
    assert_eq!(s, 400);
    assert!(String::from_utf8_lossy(&body).contains("-32700"));
    assert_eq!(
        e.send(ALICE, Method::GET, super::mcp::PATH, &[], &[], b"")
            .0,
        405
    );
    assert_eq!(
        e.send(ALICE, Method::DELETE, super::mcp::PATH, &[], &[], b"")
            .0,
        405
    );
    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let bad_version = [("mcp-protocol-version", "1999-01-01")];
    assert_eq!(
        e.send(
            ALICE,
            Method::POST,
            super::mcp::PATH,
            &[],
            &bad_version,
            ping
        )
        .0,
        400
    );
}

#[test]
fn mcp_authentication() {
    let e = env();
    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    // Anonymous callers are refused with a bearer challenge.
    let (s, h, _) = e.mcp_raw(Method::POST, &[], ping);
    assert_eq!(s, 401);
    assert!(h.contains_key("www-authenticate"));
    // Bearer ACCESS:SECRET works; anything else does not.
    let bearer = |v: &str| e.mcp_raw(Method::POST, &[("authorization", v)], ping).0;
    assert_eq!(bearer("Bearer alice:alice-secret"), 200);
    assert_eq!(bearer("Bearer alice:wrong"), 401);
    assert_eq!(bearer("Bearer alice"), 401);
    assert_eq!(bearer("Bearer nobody:x"), 401);
    assert_eq!(bearer("Bearer alice:alice-secret:token"), 401);
    // A bad SigV4 signature is refused as for S3.
    assert_eq!(
        e.send(
            Some(("alice", "wrong")),
            Method::POST,
            super::mcp::PATH,
            &[],
            &[],
            ping
        )
        .0,
        403
    );
    // The bearer identity is the user's: it sees its own buckets only.
    assert_eq!(e.send(ALICE, Method::PUT, "/mine", &[], &[], b"").0, 200);
    assert_eq!(e.send(BOB, Method::PUT, "/bobs", &[], &[], b"").0, 200);
    let call = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list","arguments":{}}}"#;
    let (s, _, body) = e.mcp_raw(
        Method::POST,
        &[("authorization", "Bearer alice:alice-secret")],
        call,
    );
    assert_eq!(s, 200);
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    let names: Vec<&str> = v["result"]["structuredContent"]["buckets"]
        .as_array()
        .expect("buckets")
        .iter()
        .filter_map(|b| b["name"].as_str())
        .collect();
    assert_eq!(names, ["mine"]);
}

#[test]
fn mcp_list_and_get() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/docs", &[], &[], b"").0, 200);
    for (k, body, ct) in [
        ("a/one.txt", &b"hello world"[..], "text/plain"),
        ("a/two.md", b"# Two\n", "text/markdown"),
        (
            "b/three.bin",
            &[0u8, 1, 2, 255][..],
            "application/octet-stream",
        ),
        ("top&co.txt", b"x", "text/plain"),
    ] {
        let path = format!("/docs/{k}");
        assert_eq!(
            e.send(
                ALICE,
                Method::PUT,
                &path,
                &[],
                &[("content-type", ct)],
                body
            )
            .0,
            200
        );
    }
    let l = e.tool(ALICE, "list", serde_json::json!({"bucket": "docs"}));
    let l = tool_value(&l);
    assert_eq!(l["prefixes"], serde_json::json!(["a/", "b/"]));
    assert_eq!(l["objects"][0]["key"], "top&co.txt");
    let l = e.tool(
        ALICE,
        "list",
        serde_json::json!({"bucket": "docs", "prefix": "a/", "maxKeys": 1}),
    );
    let l = tool_value(&l).clone();
    assert_eq!(l["objects"][0]["key"], "a/one.txt");
    assert_eq!(l["objects"][0]["size"], 11);
    assert_eq!(l["isTruncated"], true);
    let next = e.tool(
        ALICE,
        "list",
        serde_json::json!({"bucket": "docs", "prefix": "a/",
                           "continuationToken": l["nextContinuationToken"]}),
    );
    assert_eq!(tool_value(&next)["objects"][0]["key"], "a/two.md");
    let flat = e.tool(
        ALICE,
        "list",
        serde_json::json!({"bucket": "docs", "delimiter": ""}),
    );
    assert_eq!(
        tool_value(&flat)["objects"].as_array().map(Vec::len),
        Some(4)
    );
    // Text, a range, a byte cap, binary as base64.
    let get = |args: serde_json::Value| e.tool(ALICE, "get_object", args);
    let g = get(serde_json::json!({"bucket": "docs", "key": "a/one.txt"}));
    assert_eq!(tool_value(&g)["text"], "hello world");
    assert_eq!(tool_value(&g)["size"], 11);
    let g =
        get(serde_json::json!({"bucket": "docs", "key": "a/one.txt", "offset": 6, "length": 3}));
    assert_eq!(tool_value(&g)["text"], "wor");
    assert_eq!(tool_value(&g)["size"], 11);
    let g = get(serde_json::json!({"bucket": "docs", "key": "a/one.txt", "maxBytes": 5}));
    assert_eq!(tool_value(&g)["text"], "hello");
    assert_eq!(tool_value(&g)["truncated"], true);
    let g = get(serde_json::json!({"bucket": "docs", "key": "b/three.bin"}));
    assert_eq!(tool_value(&g)["base64"], "AAEC/w==");
    let g = get(serde_json::json!({"bucket": "docs", "key": "top&co.txt"}));
    assert_eq!(tool_value(&g)["text"], "x");
    // Extraction: HTML to text.
    let html = b"<html><script>x()</script><body><p>Readable words</p></body></html>";
    assert_eq!(
        e.send(
            ALICE,
            Method::PUT,
            "/docs/p.html",
            &[],
            &[("content-type", "text/html")],
            html
        )
        .0,
        200
    );
    let g = get(serde_json::json!({"bucket": "docs", "key": "p.html", "extract": true}));
    let t = tool_value(&g)["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(t.contains("Readable words") && !t.contains("x()"), "{t}");
    // Missing objects, other users' objects and bad arguments are tool errors.
    let g = get(serde_json::json!({"bucket": "docs", "key": "nope"}));
    assert!(tool_error(&g).contains("NoSuchKey"));
    let g = e.tool(
        BOB,
        "get_object",
        serde_json::json!({"bucket": "docs", "key": "a/one.txt"}),
    );
    assert!(tool_error(&g).contains("AccessDenied"));
    let l = e.tool(BOB, "list", serde_json::json!({"bucket": "docs"}));
    assert!(tool_error(&l).contains("AccessDenied"));
    let g = get(serde_json::json!({"bucket": "docs"}));
    assert!(tool_error(&g).contains("`key` is required"));
}

#[test]
fn mcp_put_needs_the_setting_and_iam() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/wbk", &[], &[], b"").0, 200);
    let args = serde_json::json!({"bucket": "wbk", "key": "n.txt", "text": "note"});
    let r = e.tool(ALICE, "put_object", args.clone());
    assert!(tool_error(&r).contains("FLASHSCRIBE_MCP_WRITES"));
    assert_eq!(
        e.send(ALICE, Method::GET, "/wbk/n.txt", &[], &[], b"").0,
        404
    );

    let e = env_with(S3Config {
        mcp_writes: true,
        ..S3Config::default()
    });
    assert_eq!(e.send(ALICE, Method::PUT, "/wbk", &[], &[], b"").0, 200);
    let tools = e.mcp(ALICE, "tools/list", serde_json::json!({}));
    assert!(
        tools["result"]["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .any(|t| t["name"] == "put_object")
    );
    let r = e.tool(ALICE, "put_object", args.clone());
    assert!(tool_value(&r)["etag"].is_string());
    let (s, h, body) = e.send(ALICE, Method::GET, "/wbk/n.txt", &[], &[], b"");
    assert_eq!((s, body.as_slice()), (200, &b"note"[..]));
    assert!(
        h["content-type"]
            .to_str()
            .unwrap_or_default()
            .starts_with("text/plain")
    );
    let r = e.tool(
        ALICE,
        "put_object",
        serde_json::json!({"bucket": "wbk", "key": "b.bin", "base64": "AAEC",
                           "contentType": "application/x-thing"}),
    );
    tool_value(&r);
    assert_eq!(
        e.send(ALICE, Method::GET, "/wbk/b.bin", &[], &[], b"").2,
        [0u8, 1, 2]
    );
    // Still IAM: bob may not write to alice's bucket.
    let r = e.tool(BOB, "put_object", args);
    assert!(tool_error(&r).contains("AccessDenied"));
    let r = e.tool(
        ALICE,
        "put_object",
        serde_json::json!({"bucket": "wbk", "key": "x", "text": "a", "base64": "AA=="}),
    );
    tool_error(&r);
}

#[test]
fn mcp_sql() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/data", &[], &[], b"").0, 200);
    let csv = b"name,age\nAnn,41\nBob,17\nCy,29\n";
    let ct = [("content-type", "text/csv")];
    assert_eq!(
        e.send(ALICE, Method::PUT, "/data/people.csv", &[], &ct, csv)
            .0,
        200
    );
    let jsonl = b"{\"k\":1,\"v\":\"a\"}\n{\"k\":2,\"v\":\"b\"}\n";
    assert_eq!(
        e.send(ALICE, Method::PUT, "/data/ev.jsonl", &[], &[], jsonl)
            .0,
        200
    );
    let r = e.tool(
        ALICE,
        "sql",
        serde_json::json!({"bucket": "data", "key": "people.csv",
            "expression": "SELECT s.name FROM S3Object s WHERE CAST(s.age AS INT) > 20"}),
    );
    assert_eq!(
        tool_value(&r)["rows"],
        serde_json::json!([{"name": "Ann"}, {"name": "Cy"}])
    );
    assert_eq!(tool_value(&r)["format"], "csv");
    let r = e.tool(
        ALICE,
        "sql",
        serde_json::json!({"bucket": "data", "key": "ev.jsonl",
            "expression": "SELECT s.v FROM S3Object s WHERE s.k = 2"}),
    );
    assert_eq!(tool_value(&r)["rows"], serde_json::json!([{"v": "b"}]));
    assert_eq!(tool_value(&r)["format"], "jsonl");
    let r = e.tool(
        ALICE,
        "sql",
        serde_json::json!({"bucket": "data", "key": "people.csv", "expression": "SELEC name"}),
    );
    tool_error(&r);
    let r = e.tool(
        BOB,
        "sql",
        serde_json::json!({"bucket": "data", "key": "people.csv",
                           "expression": "SELECT * FROM S3Object"}),
    );
    assert!(tool_error(&r).contains("AccessDenied"));
}

#[test]
fn mcp_search_rechecks_permissions() {
    let e = env();
    assert_eq!(e.send(ROOT, Method::PUT, "/kbk", &[], &[], b"").0, 200);
    for (k, t) in [
        ("pub/a.txt", "the zebra crossing manual"),
        ("priv/b.txt", "zebra secrets"),
    ] {
        assert_eq!(
            e.send(
                ROOT,
                Method::PUT,
                &format!("/kbk/{k}"),
                &[],
                &[],
                t.as_bytes()
            )
            .0,
            200
        );
    }
    e.rt.block_on(
        e.svc
            .search_enable("kbk", super::search::Embedder::Hash { dims: 64 }, None),
    )
    .expect("enable");
    e.clock.advance(std::time::Duration::from_secs(11));
    assert!(e.rt.block_on(e.svc.search_pass()));
    e.rt.block_on(e.svc.search_pass());
    let q = serde_json::json!({"bucket": "kbk", "query": "zebra"});
    let r = e.tool(ROOT, "search", q.clone());
    assert_eq!(
        tool_value(&r)["hits"].as_array().map(Vec::len),
        Some(2),
        "{r}"
    );
    // Alice may read pub/ only: she sees that hit and nothing else.
    let p = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::kbk/pub/*"]}]}"#;
    e.svc
        .iam_change(|d| Ok(vec![d.set_policy("kbpub", p)?]))
        .expect("policy");
    e.svc
        .iam_change(|d| {
            Ok(vec![d.attach(
                &["kbpub".into()],
                Some("alice"),
                None,
                true,
            )?])
        })
        .expect("attach");
    let r = e.tool(ALICE, "search", q.clone());
    let hits = tool_value(&r)["hits"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(hits.len(), 1, "{r}");
    assert_eq!(hits[0]["key"], "pub/a.txt");
    let r = e.tool(BOB, "search", q);
    assert_eq!(tool_value(&r)["hits"].as_array().map(Vec::len), Some(0));
    let r = e.tool(ALICE, "search", serde_json::json!({"bucket": "kbk"}));
    tool_error(&r);
}

#[test]
fn mcp_explain_access() {
    let e = env();
    assert_eq!(e.send(ALICE, Method::PUT, "/exb", &[], &[], b"").0, 200);
    assert_eq!(e.send(ALICE, Method::PUT, "/exb/k", &[], &[], b"v").0, 200);
    let get_k = serde_json::json!({"action": "s3:GetObject", "bucket": "exb", "key": "k"});
    // Alice owns it.
    let r = e.tool(ALICE, "explain_access", get_k.clone());
    assert_eq!(tool_value(&r)["allowed"], true);
    assert_eq!(tool_value(&r)["reason"], "the caller owns the resource");
    // Bob: implicit deny.
    let r = e.tool(BOB, "explain_access", get_k.clone());
    assert_eq!(tool_value(&r)["allowed"], false);
    assert_eq!(
        tool_value(&r)["reason"],
        "nothing allows it (implicit deny)"
    );
    assert_eq!(tool_value(&r)["principal"]["accessKey"], "bob");
    // A bucket policy statement allows bob; it is named in the answer.
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Sid":"BobReads","Effect":"Allow","Principal":{"AWS":["bob"]},"Action":"s3:GetObject","Resource":"arn:aws:s3:::exb/*"}]}"#;
    assert_eq!(
        e.send(
            ALICE,
            Method::PUT,
            "/exb",
            &[("policy", "")],
            &[],
            policy.as_bytes()
        )
        .0,
        204
    );
    let r = e.tool(BOB, "explain_access", get_k.clone());
    assert_eq!(tool_value(&r)["allowed"], true, "{r}");
    assert_eq!(tool_value(&r)["reason"], "the bucket policy allows it");
    assert_eq!(
        tool_value(&r)["bucketPolicy"]["matched"][0]["sid"],
        "BobReads"
    );
    // And the decision matches what S3 does.
    assert_eq!(e.send(BOB, Method::GET, "/exb/k", &[], &[], b"").0, 200);
    // An identity policy's explicit deny wins, and is named.
    let deny = r#"{"Version":"2012-10-17","Statement":[{"Sid":"NoEx","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::exb/*"}]}"#;
    e.svc
        .iam_change(|d| Ok(vec![d.set_policy("noex", deny)?]))
        .expect("policy");
    e.svc
        .iam_change(|d| Ok(vec![d.attach(&["noex".into()], Some("bob"), None, true)?]))
        .expect("attach");
    let r = e.tool(BOB, "explain_access", get_k.clone());
    assert_eq!(tool_value(&r)["allowed"], false);
    assert_eq!(
        tool_value(&r)["reason"],
        "an identity policy denies it explicitly"
    );
    let m = &tool_value(&r)["identityPolicies"]["matched"][0];
    assert_eq!(
        (m["policy"].as_str(), m["sid"].as_str()),
        (Some("noex"), Some("NoEx"))
    );
    assert_eq!(e.send(BOB, Method::GET, "/exb/k", &[], &[], b"").0, 403);
    // Explaining someone else needs admin rights.
    let mut other = get_k.clone();
    other["user"] = serde_json::json!("bob");
    let r = e.tool(ALICE, "explain_access", other.clone());
    assert!(tool_error(&r).contains("admin:GetUser"));
    let r = e.tool(ROOT, "explain_access", other);
    assert_eq!(tool_value(&r)["allowed"], false);
    assert_eq!(tool_value(&r)["principal"]["accessKey"], "bob");
    let r = e.tool(
        ROOT,
        "explain_access",
        serde_json::json!({"action": "s3:DeleteBucket", "bucket": "exb"}),
    );
    assert_eq!(tool_value(&r)["reason"], "the root user may do anything");
}

/// A model that names the capitalised words of the document as entities
/// and chains them as relations.
struct NamesLlm {
    calls: std::sync::atomic::AtomicU64,
}

impl super::ai::Llm for NamesLlm {
    fn model(&self) -> String {
        "names".into()
    }
    fn complete(&self, req: super::ai::ChatRequest) -> super::ai::LlmFuture {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let text = req
            .messages
            .last()
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let doc = text
            .split_once("<document>")
            .map_or("", |(_, d)| d.split("</document>").next().unwrap_or(""));
        let mut names: Vec<String> = Vec::new();
        for w in doc.split(|c: char| !c.is_alphanumeric()) {
            if w.chars().next().is_some_and(char::is_uppercase) && !names.iter().any(|n| n == w) {
                names.push(w.to_string());
            }
        }
        let rel: Vec<serde_json::Value> = names
            .windows(2)
            .map(|p| serde_json::json!({"source": p[0], "target": p[1], "type": "near"}))
            .collect();
        let answer = serde_json::json!({"entities": names, "relations": rel}).to_string();
        Box::pin(async move {
            Ok(super::ai::ChatResponse {
                text: answer,
                prompt_tokens: 100,
                completion_tokens: 20,
            })
        })
    }
}

#[test]
fn llm_graph_extracts_entities_within_budget_and_permissions() {
    let base = env();
    let llm = Arc::new(NamesLlm {
        calls: std::sync::atomic::AtomicU64::new(0),
    });
    let e = Env {
        svc: base.svc.with_llm(llm.clone()),
        clock: base.clock,
        rt: base.rt,
    };
    assert_eq!(e.send(ROOT, Method::PUT, "/kgx", &[], &[], b"").0, 200);
    for (k, t) in [
        ("notes/a.txt", "Ada met Babbage in London."),
        ("notes/b.txt", "Babbage designed the Engine."),
        ("secret/c.txt", "Ada kept the Cipher."),
        ("other/d.txt", "Nobody Here."),
    ] {
        assert_eq!(
            e.send(
                ROOT,
                Method::PUT,
                &format!("/kgx/{k}"),
                &[],
                &[],
                t.as_bytes()
            )
            .0,
            200
        );
    }
    let admin = |op: &str, body: serde_json::Value| -> (u16, serde_json::Value) {
        let (s, _, b) = e.send(
            ROOT,
            if op.ends_with("status") {
                Method::GET
            } else {
                Method::POST
            },
            &format!("/flashscribe/admin/v1/{op}"),
            &[],
            &[],
            body.to_string().as_bytes(),
        );
        (
            s,
            serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null),
        )
    };
    // Search first.
    let (s, v) = admin(
        "aigraph/enable",
        serde_json::json!({"bucket": "kgx", "prefixes": ["notes/", "secret/"]}),
    );
    assert_eq!(s, 400, "{v}");
    e.rt.block_on(
        e.svc
            .search_enable("kgx", super::search::Embedder::Hash { dims: 64 }, None),
    )
    .expect("enable");
    let (s, v) = admin(
        "aigraph/enable",
        serde_json::json!({"bucket": "kgx", "prefixes": ["notes/", "secret/"]}),
    );
    assert_eq!(s, 200, "{v}");
    e.clock.advance(std::time::Duration::from_secs(11));
    let pass = || {
        for _ in 0..3 {
            e.rt.block_on(e.svc.search_pass());
        }
    };
    // No budget: nothing is called, and the status says why.
    pass();
    assert_eq!(llm.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    let (_, st) = admin("aigraph/status", serde_json::json!({}));
    let b = &st["buckets"][0];
    assert_eq!(b["pending"], 3, "{st}");
    assert!(
        b["config"]["lastError"]
            .as_str()
            .unwrap_or("")
            .contains("AIBudgetExceeded"),
        "{st}"
    );
    // A budget for two calls: two objects are extracted.
    let (s, v) = admin(
        "ai/budget",
        serde_json::json!({"bucket": "kgx", "tokensPerDay": 2 * (3000 + 800), "maxTokensPerCall": 4000}),
    );
    assert_eq!(s, 200, "{v}");
    pass();
    let (_, st) = admin("aigraph/status", serde_json::json!({}));
    let b = &st["buckets"][0];
    assert!(b["extracted"].as_u64().unwrap_or(0) >= 2, "{st}");
    // Enough for the rest.
    admin(
        "ai/budget",
        serde_json::json!({"bucket": "kgx", "tokensPerDay": 1_000_000}),
    );
    pass();
    let (_, st) = admin("aigraph/status", serde_json::json!({}));
    let b = &st["buckets"][0];
    assert_eq!(
        (b["extracted"].clone(), b["pending"].clone()),
        (3.into(), 0.into()),
        "{st}"
    );
    assert!(b["config"]["lastError"].is_null(), "{st}");
    let calls = llm.calls.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(calls, 3, "other/ is not configured; each object once");
    pass();
    assert_eq!(
        llm.calls.load(std::sync::atomic::Ordering::SeqCst),
        calls,
        "no re-extraction"
    );

    let nb = |who: &str, node: &str| -> Vec<String> {
        let v =
            e.rt.block_on(e.svc.graph_as(
                who,
                "neighbors",
                &serde_json::json!({"bucket": "kgx", "node": node}),
            ))
            .expect("neighbors");
        v["neighbors"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| {
                format!(
                    "{} {}",
                    h["kind"].as_str().unwrap_or(""),
                    h["node"]["id"].as_str().unwrap_or("")
                )
            })
            .collect()
    };
    let n = nb("root", "e:babbage");
    assert!(n.contains(&"mentions o:notes/a.txt".to_string()), "{n:?}");
    assert!(n.contains(&"mentions o:notes/b.txt".to_string()), "{n:?}");
    assert!(n.iter().any(|h| h == "relates e:ada"), "{n:?}");
    assert!(nb("root", "e:ada").contains(&"mentions o:secret/c.txt".to_string()));
    // Alice may read notes/ only: the secret's mention and its relation
    // (ada -> cipher) are not followed for her.
    let p = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::kgx/notes/*"]}]}"#;
    e.svc
        .iam_change(|d| Ok(vec![d.set_policy("kgnotes", p)?]))
        .expect("policy");
    e.svc
        .iam_change(|d| {
            Ok(vec![d.attach(
                &["kgnotes".into()],
                Some("alice"),
                None,
                true,
            )?])
        })
        .expect("attach");
    let n = nb("alice", "e:ada");
    assert!(n.contains(&"mentions o:notes/a.txt".to_string()), "{n:?}");
    assert!(
        n.iter()
            .all(|h| !h.contains("secret") && !h.contains("cipher")),
        "{n:?}"
    );

    // Overwrite: the old extraction stops counting at once, the next pass
    // extracts the new version.
    assert_eq!(
        e.send(
            ROOT,
            Method::PUT,
            "/kgx/notes/b.txt",
            &[],
            &[],
            b"Turing wrote it."
        )
        .0,
        200
    );
    pass();
    let n = nb("root", "e:babbage");
    assert!(!n.contains(&"mentions o:notes/b.txt".to_string()), "{n:?}");
    assert!(nb("root", "e:turing").contains(&"mentions o:notes/b.txt".to_string()));

    // Disable: the layer and its records go.
    let (s, _) = admin("aigraph/disable", serde_json::json!({"bucket": "kgx"}));
    assert_eq!(s, 200);
    assert!(nb("root", "e:turing").is_empty());
    let (_, st) = admin("aigraph/status", serde_json::json!({}));
    assert_eq!(st["buckets"].as_array().map(Vec::len), Some(0), "{st}");
}

// --- AI: governor, promptObject, agent memory ---------------------------------

/// A model that records every prompt, answers with fixed usage counts, and
/// fails on demand.
#[derive(Default)]
struct FakeLlm {
    prompts: std::sync::Mutex<Vec<String>>,
    fail: std::sync::atomic::AtomicBool,
}

impl FakeLlm {
    fn prompts(&self) -> Vec<String> {
        self.prompts.lock().expect("prompts").clone()
    }
}

impl super::ai::Llm for FakeLlm {
    fn model(&self) -> String {
        "fake-model".into()
    }

    fn complete(&self, req: super::ai::ChatRequest) -> super::ai::LlmFuture {
        let text = req
            .messages
            .iter()
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        self.prompts.lock().expect("prompts").push(text);
        let fail = self.fail.load(std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                Err("the model is down".to_string())
            } else {
                Ok(super::ai::ChatResponse {
                    text: "merged: otters hold hands [1]".into(),
                    prompt_tokens: 100,
                    completion_tokens: 20,
                })
            }
        })
    }
}

fn ai_env() -> (Env, Arc<FakeLlm>) {
    let Env { svc, clock, rt } = env();
    let llm = Arc::new(FakeLlm::default());
    let svc = svc.with_llm(llm.clone());
    (Env { svc, clock, rt }, llm)
}

impl Env {
    /// `POST /flashscribe/ai/v1/<op>` as `who`: status and body (JSON, or
    /// the error document as a string).
    fn ai(
        &self,
        who: Option<(&str, &str)>,
        op: &str,
        body: serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let (s, _, out) = self.send(
            who,
            Method::POST,
            &format!("/flashscribe/ai/v1/{op}"),
            &[],
            &[("content-type", "application/json")],
            body.to_string().as_bytes(),
        );
        let v = serde_json::from_slice(&out)
            .unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&out).into()));
        (s, v)
    }

    fn budget(&self, bucket: &str, per_day: u64, per_call: u64) {
        let (pd, pc) = (per_day.to_string(), per_call.to_string());
        let (s, _, out) = self.send(
            ROOT,
            Method::POST,
            "/flashscribe/admin/v1/ai/budget",
            &[
                ("bucket", bucket),
                ("tokensPerDay", &pd),
                ("maxTokensPerCall", &pc),
            ],
            &[],
            b"",
        );
        assert_eq!(s, 200, "{}", String::from_utf8_lossy(&out));
    }

    fn put(&self, path: &str, body: &str) {
        let (s, _, out) = self.send(ROOT, Method::PUT, path, &[], &[], body.as_bytes());
        assert_eq!(s, 200, "{path}: {}", String::from_utf8_lossy(&out));
    }

    fn allow(&self, user: &str, name: &str, actions: &[&str], resources: &[&str]) {
        let p = serde_json::json!({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": actions, "Resource": resources}
        ]})
        .to_string();
        self.svc
            .iam_change(|d| Ok(vec![d.set_policy(name, &p)?]))
            .expect("policy");
        self.svc
            .iam_change(|d| Ok(vec![d.attach(&[name.into()], Some(user), None, true)?]))
            .expect("attach");
    }
}

fn assert_code(r: &(u16, serde_json::Value), status: u16, code: &str) {
    assert_eq!(r.0, status, "{}", r.1);
    assert!(r.1.to_string().contains(code), "{}", r.1);
}

#[test]
fn ai_governor_reserves_settles_and_refuses() {
    let (e, llm) = ai_env();
    e.put("/aig", "");
    e.put("/aig/a.txt", "Sea otters hold hands while they sleep.");
    let ask = |max: u64| {
        e.ai(
            ROOT,
            "prompt-object",
            serde_json::json!({"bucket": "aig", "key": "a.txt", "prompt": "What do otters do?", "maxTokens": max}),
        )
    };
    // No budget: refused before the model is called.
    assert_code(&ask(100), 429, "AIBudgetExceeded");
    assert!(llm.prompts().is_empty());
    e.budget("aig", 1000, 1000);
    // Over the per-call cap.
    assert_code(&ask(2000), 429, "AIBudgetExceeded");
    assert!(llm.prompts().is_empty());
    // A call is charged what the model reports (100 + 20).
    let r = ask(100);
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(r.1["answer"], "merged: otters hold hands [1]");
    assert_eq!(r.1["model"], "fake-model");
    assert_eq!(r.1["usage"]["promptTokens"], 100);
    assert!(llm.prompts()[0].contains("hold hands while they sleep"));
    let u = e.svc.ai_usage("aig", None).expect("usage");
    assert_eq!((u.tokens, u.calls), (120, 1));
    // A failed call releases its reservation.
    llm.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_code(&ask(100), 503, "AIUnavailable");
    llm.fail.store(false, std::sync::atomic::Ordering::SeqCst);
    let u = e.svc.ai_usage("aig", None).expect("usage");
    assert_eq!((u.tokens, u.calls), (120, 2));
    // Calls go through until the day's budget is spent, then 429.
    let mut ok = 1;
    loop {
        let r = ask(100);
        if r.0 != 200 {
            assert_code(&r, 429, "AIBudgetExceeded");
            break;
        }
        ok += 1;
        assert!(ok < 20, "the budget never ran out");
    }
    let u = e.svc.ai_usage("aig", None).expect("usage");
    assert_eq!(u.tokens, 120 * ok);
    assert!(u.tokens <= 1000);
    assert_eq!(u.refused, 1);
    // ai/status sums the usage.
    let (s, _, out) = e.send(
        ROOT,
        Method::GET,
        "/flashscribe/admin/v1/ai/status",
        &[],
        &[],
        b"",
    );
    assert_eq!(s, 200);
    let v: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(v["model"], "fake-model");
    let b = &v["buckets"][0];
    assert_eq!(b["bucket"], "aig");
    assert_eq!(b["today"]["tokens"], 120 * ok);
    assert_eq!(b["today"]["refused"], 1);
    assert_eq!(b["budget"]["tokensPerDay"], 1000);
    // The next day starts afresh.
    e.clock
        .advance(std::time::Duration::from_secs(24 * 60 * 60));
    assert_eq!(ask(100).0, 200);
}

#[test]
fn ai_prompt_object_only_sends_what_the_caller_may_read() {
    let (e, llm) = ai_env();
    e.put("/aip", "");
    e.put("/aip/pub/a.txt", "Public: otters use rocks as tools.");
    e.put("/aip/priv/b.txt", "SECRET-PLAN-42 is the launch code.");
    e.budget("aip", 100_000, 10_000);
    e.allow(
        "alice",
        "aipub",
        &["s3:GetObject"],
        &["arn:aws:s3:::aip/pub/*"],
    );
    let ask = |who, key: &str| {
        e.ai(
            who,
            "prompt-object",
            serde_json::json!({"bucket": "aip", "key": key, "prompt": "Summarize."}),
        )
    };
    assert_code(&ask(ALICE, "priv/b.txt"), 403, "AccessDenied");
    assert_code(&ask(BOB, "pub/a.txt"), 403, "AccessDenied");
    assert_code(&ask(None, "pub/a.txt"), 403, "AccessDenied");
    assert!(llm.prompts().is_empty(), "nothing reaches the model");
    let r = ask(ALICE, "pub/a.txt");
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(r.1["key"], "pub/a.txt");
    assert_eq!(r.1["passages"].as_array().map(Vec::len), Some(1));
    let r = ask(ROOT, "priv/b.txt");
    assert_eq!(r.0, 200, "{}", r.1);
    let prompts = llm.prompts();
    assert_eq!(prompts.len(), 2);
    assert!(prompts[0].contains("otters use rocks"));
    assert!(!prompts[0].contains("SECRET-PLAN-42"));
    // Refused calls are not charged.
    assert_eq!(e.svc.ai_usage("aip", None).expect("usage").calls, 2);
    // Missing objects are S3 errors.
    assert_code(&ask(ROOT, "nope.txt"), 404, "NoSuchKey");
}

#[test]
fn ai_memory_with_a_limited_user() {
    let (e, _llm) = ai_env();
    e.put("/aim", "");
    e.rt.block_on(
        e.svc
            .search_enable("aim", super::search::Embedder::Hash { dims: 64 }, None),
    )
    .expect("enable");
    e.allow(
        "alice",
        "aimown",
        &["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
        &["arn:aws:s3:::aim/agents/alice/*"],
    );
    let remember = |who, ns: &str, text: &str| {
        e.ai(
            who,
            "memory/remember",
            serde_json::json!({"bucket": "aim", "namespace": ns, "text": text, "tags": ["fact"], "importance": 0.9}),
        )
    };
    let r = remember(ROOT, "agents/root", "otters keep a favourite rock");
    assert_eq!(r.0, 200, "{}", r.1);
    let r = remember(ALICE, "agents/alice", "otters eat clams with tools");
    assert_eq!(r.0, 200, "{}", r.1);
    let mine = r.1["key"].as_str().expect("key").to_string();
    assert!(mine.starts_with("agents/alice/mem-") && mine.ends_with(".json"));
    assert_code(&remember(ALICE, "agents/root", "x"), 403, "AccessDenied");
    assert_code(&remember(BOB, "agents/alice", "x"), 403, "AccessDenied");
    let r = e.ai(
        ALICE,
        "memory/remember",
        serde_json::json!({"bucket": "aim", "namespace": "agents/alice", "text": "z", "importance": 3}),
    );
    assert_eq!(r.0, 400, "{}", r.1);
    e.clock.advance(std::time::Duration::from_secs(11));
    e.rt.block_on(e.svc.search_pass());
    e.rt.block_on(e.svc.search_pass());
    let recall = |who, ns: &str| {
        e.ai(
            who,
            "memory/recall",
            serde_json::json!({"bucket": "aim", "namespace": ns, "query": "otters clams"}),
        )
    };
    let r = recall(ALICE, "agents/alice");
    assert_eq!(r.0, 200, "{}", r.1);
    let mems = r.1["memories"].as_array().cloned().unwrap_or_default();
    assert_eq!(mems.len(), 1, "{}", r.1);
    assert_eq!(mems[0]["key"], mine.as_str());
    assert_eq!(mems[0]["text"], "otters eat clams with tools");
    assert_eq!(mems[0]["tags"][0], "fact");
    // Root's memories are not recalled for Alice, nor Alice's for Bob.
    let r = recall(ALICE, "agents/root");
    assert_eq!(r.1["memories"].as_array().map(Vec::len), Some(0), "{}", r.1);
    let r = recall(BOB, "agents/alice");
    assert_eq!(r.1["memories"].as_array().map(Vec::len), Some(0), "{}", r.1);
    let r = recall(ROOT, "agents/root");
    assert_eq!(r.1["memories"].as_array().map(Vec::len), Some(1), "{}", r.1);
    // Forgetting is a delete, with the caller's rights.
    let root_key = r.1["memories"][0]["key"].as_str().expect("key").to_string();
    let forget = |who, key: &str| {
        e.ai(
            who,
            "memory/forget",
            serde_json::json!({"bucket": "aim", "key": key}),
        )
    };
    assert_code(&forget(ALICE, &root_key), 403, "AccessDenied");
    let r = forget(ALICE, &mine);
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(r.1["forgotten"], true);
    assert_eq!(
        e.send(ROOT, Method::GET, &format!("/aim/{mine}"), &[], &[], b"")
            .0,
        404
    );
    // Recall needs search on the bucket.
    e.put("/aim2", "");
    let r = e.ai(
        ROOT,
        "memory/recall",
        serde_json::json!({"bucket": "aim2", "namespace": "n", "query": "q"}),
    );
    assert_eq!(r.0, 400, "{}", r.1);
}

#[test]
fn ai_consolidate_writes_derived_from() {
    let (e, llm) = ai_env();
    e.put("/aic", "");
    e.budget("aic", 100_000, 10_000);
    let texts = [
        "otters hold hands",
        "otters sleep on water",
        "otters use rocks",
    ];
    let mut keys = Vec::new();
    for t in texts {
        let tag = t.split(' ').nth(1).unwrap_or("t");
        let r = e.ai(
            ROOT,
            "memory/remember",
            serde_json::json!({"bucket": "aic", "namespace": "agents/x", "text": t, "tags": [tag]}),
        );
        assert_eq!(r.0, 200, "{}", r.1);
        keys.push(r.1["key"].as_str().expect("key").to_string());
        e.clock.advance(std::time::Duration::from_millis(5));
    }
    let consolidate = |who| {
        e.ai(
            who,
            "memory/consolidate",
            serde_json::json!({"bucket": "aic", "namespace": "agents/x", "deleteOriginals": true}),
        )
    };
    // A user without rights on the namespace cannot list it.
    assert_code(&consolidate(ALICE), 403, "AccessDenied");
    assert!(llm.prompts().is_empty());
    let r = consolidate(ROOT);
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(r.1["consolidated"], true);
    let mut sources: Vec<String> = r.1["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|k| k.as_str().map(str::to_string))
        .collect();
    sources.sort();
    keys.sort();
    assert_eq!(sources, keys);
    assert_eq!(r.1["deleted"].as_array().map(Vec::len), Some(3));
    let prompt = &llm.prompts()[0];
    for t in texts {
        assert!(prompt.contains(t), "{prompt}");
    }
    let new = r.1["key"].as_str().expect("key").to_string();
    let (s, h, body) = e.send(ROOT, Method::GET, &format!("/aic/{new}"), &[], &[], b"");
    assert_eq!(s, 200);
    let derived = h
        .get("x-amz-meta-derived-from")
        .and_then(|v| v.to_str().ok())
        .expect("derived-from")
        .to_string();
    for k in &keys {
        assert!(derived.contains(k.as_str()), "{derived}");
        assert_eq!(
            e.send(ROOT, Method::GET, &format!("/aic/{k}"), &[], &[], b"")
                .0,
            404
        );
    }
    let m: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(m["text"], "merged: otters hold hands [1]");
    assert_eq!(m["tags"].as_array().map(Vec::len), Some(3));
    assert_eq!(m["consolidatedFrom"].as_array().map(Vec::len), Some(3));
    // One memory left: nothing to merge.
    let r = consolidate(ROOT);
    assert_eq!(r.0, 200, "{}", r.1);
    assert_eq!(r.1["consolidated"], false);
    assert_eq!(llm.prompts().len(), 1);
}
