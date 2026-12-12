//! `fsc migrate SOURCE TARGET`: an online copy over the S3 API from MinIO
//! (or any S3 server, Flashscribe included) to Flashscribe.
//!
//! Per bucket: creates it (with object lock if the source has it), copies
//! the versioning state and the bucket configurations (tagging, CORS,
//! lifecycle, encryption, policy, object-lock defaults), then every version
//! of every object, oldest first, with its metadata, tags, retention and
//! legal hold, and replays delete markers in order. Every write carries
//! `Content-MD5`, so the target verifies the bytes it stores; where the
//! source ETag is a plain MD5, the copy is also checked end to end against
//! it. Progress is kept in a state file, so an interrupted run resumes.
//!
//! Version ids cannot be preserved over the S3 API (the target assigns
//! them); the state file records the mapping.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use fs_client::{Body, Client, Entry, tag};

use crate::cmds::client;

/// Stored headers copied with each version.
const COPIED_HEADERS: &[&str] = &[
    "content-type",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "expires",
    "x-amz-storage-class",
    "x-amz-website-redirect-location",
];

/// Bucket subresources copied before the objects.
const CONFIGS: &[&str] = &["tagging", "cors", "lifecycle", "encryption", "policy"];

#[derive(Debug, Default)]
struct Stats {
    buckets: u64,
    versions: u64,
    markers: u64,
    bytes: u64,
    md5_verified: u64,
    multipart_verified: u64,
    target_only: u64,
    skipped: u64,
    failed: u64,
}

fn status_of(c: &Client, bucket: &str, sub: &str) -> Result<Option<String>, String> {
    match c.text("GET", bucket, "", &[(sub, "")], &[], Body::Empty) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.status == 404 || e.status == 501 => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Hashes what passes through it: the whole content, and each
/// `part_size` slice (to rebuild a multipart ETag).
struct Hashing<R> {
    inner: R,
    part_size: u64,
    seen: u64,
    part: md5::Md5,
    sums: Arc<Mutex<Vec<u8>>>,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use md5::Digest;
        let n = self.inner.read(buf)?;
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let room = (self.part_size - self.seen % self.part_size) as usize;
            let take = room.min(rest.len());
            self.part.update(&rest[..take]);
            self.seen += take as u64;
            rest = &rest[take..];
            if self.seen.is_multiple_of(self.part_size) {
                let d = std::mem::take(&mut self.part).finalize();
                self.sums.lock().expect("hash lock").extend_from_slice(&d);
            }
        }
        if n == 0 && !self.seen.is_multiple_of(self.part_size) {
            let d = std::mem::take(&mut self.part).finalize();
            self.sums.lock().expect("hash lock").extend_from_slice(&d);
            self.seen = self.seen.div_ceil(self.part_size) * self.part_size;
        }
        Ok(n)
    }
}

/// The source's part size for a multipart object, from `HEAD ?partNumber=1`.
fn part_size(src: &Client, bucket: &str, key: &str, vq: &[(&str, &str)]) -> Option<u64> {
    let mut q = vec![("partNumber", "1")];
    q.extend(vq.iter().copied());
    let h = src.call("HEAD", bucket, key, &q, &[], Body::Empty).ok()?;
    h.header("x-amz-mp-parts-count")?;
    h.header("content-length")?.parse().ok().filter(|n| *n > 0)
}

/// How a copied version was checked end to end against the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Check {
    /// The content MD5 equals the source's plain-MD5 ETag.
    Md5,
    /// The MD5 of the part MD5s equals the source's multipart ETag.
    Multipart,
    /// Only the target's per-request Content-MD5 checks (e.g. an encrypted
    /// source, whose ETag is not a content hash).
    TargetOnly,
}

/// Copies one version; returns `(new version id, bytes, check)`.
fn copy_version(
    src: &Client,
    dst: &Client,
    bucket: &str,
    e: &Entry,
) -> Result<(String, u64, Check), String> {
    let vq: Vec<(&str, &str)> = match &e.version_id {
        Some(v) if v != "null" => vec![("versionId", v.as_str())],
        _ => Vec::new(),
    };
    let r = src.call("GET", bucket, &e.key, &vq, &[], Body::Empty)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut encrypted = false;
    for name in r.headers_names() {
        let v = r.header(&name).unwrap_or("").to_string();
        if COPIED_HEADERS.contains(&name.as_str())
            || name.starts_with("x-amz-meta-")
            || name.starts_with("x-amz-object-lock-")
        {
            headers.push((name, v));
        } else if name.starts_with("x-amz-server-side-encryption") {
            encrypted = true;
            if name == "x-amz-server-side-encryption" && v == "AES256" {
                headers.push((name, v));
            }
        }
    }
    if r.header("x-amz-tagging-count").is_some_and(|n| n != "0") {
        let mut tq = vec![("tagging", "")];
        tq.extend(vq.iter().copied());
        let xml = src.text("GET", bucket, &e.key, &tq, &[], Body::Empty)?;
        let doc = roxmltree::Document::parse(&xml).map_err(|e| e.to_string())?;
        let enc = |s: &str| fs_client::sign::uri_encode(s, true);
        let tags: Vec<String> = doc
            .descendants()
            .filter(|n| n.tag_name().name() == "Tag")
            .map(|t| {
                let get = |n: &str| {
                    t.children()
                        .find(|c| c.tag_name().name() == n)
                        .and_then(|c| c.text())
                        .unwrap_or("")
                        .to_string()
                };
                format!("{}={}", enc(&get("Key")), enc(&get("Value")))
            })
            .collect();
        headers.push(("x-amz-tagging".into(), tags.join("&")));
    }
    let source_etag = r.header("etag").unwrap_or("").trim_matches('"').to_string();
    // A multipart ETag is the MD5 of the part MD5s, "-N": rebuild it from
    // the source's part size while the bytes stream through.
    let parts: Option<(u64, u64)> = match source_etag.split_once('-') {
        Some((_, n)) if !encrypted => n
            .parse::<u64>()
            .ok()
            .zip(part_size(src, bucket, &e.key, &vq)),
        _ => None,
    };
    let sums = Arc::new(Mutex::new(Vec::new()));
    let reader: Box<dyn Read + Send> = match parts {
        Some((_, p)) => Box::new(Hashing {
            inner: r.into_reader(),
            part_size: p,
            seen: 0,
            part: Default::default(),
            sums: sums.clone(),
        }),
        None => Box::new(r.into_reader()),
    };
    let h: Vec<(&str, String)> = headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    let stored = dst.put_checked(bucket, &e.key, reader, &h)?;
    let check = if encrypted || source_etag.is_empty() {
        Check::TargetOnly
    } else if let Some((n, _)) = parts {
        use md5::Digest;
        let sums = sums.lock().expect("hash lock");
        let got = format!(
            "{}-{}",
            fs_client::sign::hex(&md5::Md5::digest(&sums[..])),
            sums.len() / 16
        );
        if got != source_etag {
            return Err(format!(
                "{}: multipart MD5 {got} differs from the source ETag {source_etag} ({n} parts)",
                e.key
            ));
        }
        Check::Multipart
    } else if source_etag.contains('-') {
        Check::TargetOnly // multipart, but the source did not report its part size
    } else if stored.md5 != source_etag {
        return Err(format!(
            "{}: content MD5 {} differs from the source ETag {source_etag}",
            e.key, stored.md5
        ));
    } else {
        Check::Md5
    };
    Ok((
        stored.version_id.unwrap_or_else(|| "null".into()),
        e.size,
        check,
    ))
}

type Shared<'a> = Mutex<(&'a mut Stats, &'a mut Option<std::fs::File>)>;

/// Copies (or, in a dry run, reports) one version or delete marker.
#[allow(clippy::too_many_arguments)]
fn copy_one(
    src: &Client,
    dst: &Client,
    bucket: &str,
    e: Entry,
    dry: bool,
    done: &BTreeSet<String>,
    shared: &Shared<'_>,
    say: &(dyn Fn(Value, String) + Sync),
) {
    let id = format!(
        "{bucket}\t{}\t{}",
        e.key,
        e.version_id.as_deref().unwrap_or("-")
    );
    if done.contains(&id) {
        shared.lock().expect("stats lock").0.skipped += 1;
        return;
    }
    if dry {
        say(
            json!({"bucket": bucket, "key": e.key, "versionId": e.version_id, "deleteMarker": e.delete_marker, "size": e.size, "dryRun": true}),
            format!(
                "  would copy {bucket}/{}{}",
                e.key,
                if e.delete_marker {
                    " (delete marker)"
                } else {
                    ""
                }
            ),
        );
        return;
    }
    let result = if e.delete_marker {
        dst.call("DELETE", bucket, &e.key, &[], &[], Body::Empty)
            .map(|r| {
                (
                    r.header("x-amz-version-id").unwrap_or("null").to_string(),
                    0,
                    Check::TargetOnly,
                )
            })
            .map_err(String::from)
    } else {
        copy_version(src, dst, bucket, &e)
    };
    let mut g = shared.lock().expect("stats lock");
    let (st, state) = &mut *g;
    match result {
        Ok((new_id, bytes, check)) => {
            if e.delete_marker {
                st.markers += 1;
            } else {
                st.versions += 1;
                st.bytes += bytes;
                match check {
                    Check::Md5 => st.md5_verified += 1,
                    Check::Multipart => st.multipart_verified += 1,
                    Check::TargetOnly => st.target_only += 1,
                }
            }
            if let Some(f) = state.as_mut() {
                let _ = writeln!(f, "{}", json!({"id": id, "target": new_id}));
            }
        }
        Err(err) => {
            st.failed += 1;
            drop(g);
            say(
                json!({"bucket": bucket, "key": e.key, "versionId": e.version_id, "error": err}),
                format!("  FAILED {bucket}/{}: {err}", e.key),
            );
        }
    }
}

/// Runs a migration.
pub fn run(args: &[&str], json_out: bool) -> Result<(), String> {
    let mut pos = Vec::new();
    let mut only: Vec<String> = Vec::new();
    let mut state_file: Option<String> = None;
    let (mut dry, mut no_configs, mut iam) = (false, false, false);
    let mut parallel = 32usize;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "--bucket" => {
                i += 1;
                only.push(args.get(i).ok_or("--bucket needs a value")?.to_string());
            }
            "--state" => {
                i += 1;
                state_file = Some(args.get(i).ok_or("--state needs a value")?.to_string());
            }
            "--parallel" => {
                i += 1;
                parallel = args
                    .get(i)
                    .and_then(|n| n.parse().ok())
                    .filter(|n| (1..=256).contains(n))
                    .ok_or("--parallel needs a number from 1 to 256")?;
            }
            "--dry-run" => dry = true,
            "--no-configs" => no_configs = true,
            "--iam" => iam = true,
            a if a.starts_with("--") => return Err(format!("unknown option {a}")),
            a => pos.push(a),
        }
        i += 1;
    }
    let [src_alias, dst_alias] = pos.as_slice() else {
        return Err("usage: fsc migrate [--bucket B]... [--parallel N] [--iam] [--no-configs] [--dry-run] [--state FILE] SOURCE TARGET (aliases, or http://ACCESS:SECRET@host:port)".into());
    };
    let (src, dst) = (client(src_alias)?, client(dst_alias)?);
    // Names for messages and the state file: a URL given as SOURCE or TARGET
    // is shown by host only, so its secret key is never printed or stored.
    let (src_name, dst_name) = (crate::alias_label(src_alias), crate::alias_label(dst_alias));
    let say = |v: Value, text: String| {
        if json_out {
            println!("{v}");
        } else {
            eprintln!("{text}");
        }
    };

    // IAM, from a Flashscribe source (root on both sides).
    if iam && !dry {
        let s = crate::alias(src_alias)?;
        let d = crate::alias(dst_alias)?;
        let export = crate::admin(&s, "GET", "iam/export", &[], None).map_err(|e| {
            format!(
                "IAM export from {src_name} (needs a Flashscribe source and its root user; for MinIO, run `mc admin cluster iam export` and `fsc admin iam import {dst_name} FILE.zip`): {e}"
            )
        })?;
        let n = export["records"].as_array().map_or(0, Vec::len);
        crate::admin(&d, "POST", "iam/import", &[], Some(&export))?;
        say(
            json!({"iam": n}),
            format!("IAM: {n} record(s) (users, groups, policies, service accounts) imported"),
        );
    }

    // Resumable progress: one JSON line per copied version.
    let state_path = state_file.unwrap_or_else(|| {
        let dir = crate::config_path()
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default();
        dir.join(format!(
            "migrate-{}-{}.jsonl",
            src_name.replace([':', '/'], "_"),
            dst_name.replace([':', '/'], "_")
        ))
        .display()
        .to_string()
    });
    let done: BTreeSet<String> = std::fs::read_to_string(&state_path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| v["id"].as_str().map(str::to_string))
        .collect();
    let mut state = if dry {
        None
    } else {
        if let Some(d) = std::path::Path::new(&state_path).parent() {
            let _ = std::fs::create_dir_all(d);
        }
        Some(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&state_path)
                .map_err(|e| format!("{state_path}: {e}"))?,
        )
    };

    let mut st = Stats::default();
    let buckets: Vec<String> = src
        .list_buckets()?
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| only.is_empty() || only.contains(n))
        .collect();
    for bucket in &buckets {
        st.buckets += 1;
        let versioning = status_of(&src, bucket, "versioning")?
            .and_then(|x| tag(&x, "Status"))
            .unwrap_or_default();
        let lock = status_of(&src, bucket, "object-lock")?;
        say(
            json!({"bucket": bucket, "versioning": versioning, "objectLock": lock.is_some()}),
            format!(
                "bucket {bucket}: versioning {}, object lock {}",
                if versioning.is_empty() {
                    "off"
                } else {
                    &versioning
                },
                if lock.is_some() { "on" } else { "off" }
            ),
        );
        if !dry {
            let mut h = Vec::new();
            if lock.is_some() {
                h.push(("x-amz-bucket-object-lock-enabled", "true".to_string()));
            }
            match dst.call("PUT", bucket, "", &[], &h, Body::Empty) {
                Ok(_) => {}
                Err(e)
                    if e.code == "BucketAlreadyOwnedByYou" || e.code == "BucketAlreadyExists" => {}
                Err(e) => return Err(format!("create {bucket}: {e}")),
            }
            if !versioning.is_empty() {
                // Suspended needs versioning enabled first.
                for status in if versioning == "Suspended" {
                    vec!["Enabled", "Suspended"]
                } else {
                    vec!["Enabled"]
                } {
                    let doc = format!(
                        "<VersioningConfiguration><Status>{status}</Status></VersioningConfiguration>"
                    );
                    dst.call(
                        "PUT",
                        bucket,
                        "",
                        &[("versioning", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                }
            }
            if !no_configs {
                for sub in CONFIGS {
                    if let Some(doc) = status_of(&src, bucket, sub)? {
                        if doc.trim().is_empty() {
                            continue;
                        }
                        match dst.call(
                            "PUT",
                            bucket,
                            "",
                            &[(*sub, "")],
                            &[],
                            Body::Bytes(doc.into_bytes()),
                        ) {
                            Ok(_) => {}
                            Err(e) => say(
                                json!({"bucket": bucket, "config": sub, "error": e.to_string()}),
                                format!("  {sub}: not copied ({e})"),
                            ),
                        }
                    }
                }
            }
        }
        // Versions, oldest first per key (listings are newest first). Keys
        // are independent, so whole keys go to `parallel` workers; a key's
        // versions stay in order on one worker. Listing is paged, so memory
        // does not grow with the bucket.
        let (tx, rx) = sync_channel::<Vec<Entry>>(parallel * 4);
        let rx = Mutex::new(rx);
        let shared = Mutex::new((&mut st, &mut state));
        let listed: Result<(), String> = std::thread::scope(|scope| {
            for _ in 0..parallel {
                scope.spawn(|| {
                    loop {
                        let Ok(group) = rx.lock().expect("queue lock").recv() else {
                            return;
                        };
                        for e in group.into_iter().rev() {
                            copy_one(&src, &dst, bucket, e, dry, &done, &shared, &say);
                        }
                    }
                });
            }
            let mut pending: Vec<Entry> = Vec::new();
            let mut feed = |page: Vec<Entry>| -> Result<(), String> {
                for e in page.into_iter().filter(|e| !e.prefix) {
                    if pending.first().is_some_and(|p| p.key != e.key) {
                        tx.send(std::mem::take(&mut pending))
                            .map_err(|_| "workers stopped")?;
                    }
                    pending.push(e);
                }
                Ok(())
            };
            let r = if versioning.is_empty() {
                src.list_pages(bucket, "", true, &mut feed)
            } else {
                src.list_versions_pages(bucket, "", &mut feed)
            };
            if r.is_ok() && !pending.is_empty() {
                let _ = tx.send(pending);
            }
            drop(tx);
            r
        });
        listed.map_err(|e| format!("list {bucket}: {e}"))?;
        // Default retention last, so copied versions keep their own retention.
        if !dry
            && !no_configs
            && let Some(doc) = lock.filter(|d| d.contains("<Rule>"))
            && let Err(e) = dst.call(
                "PUT",
                bucket,
                "",
                &[("object-lock", "")],
                &[],
                Body::Bytes(doc.into_bytes()),
            )
        {
            say(
                json!({"bucket": bucket, "config": "object-lock", "error": e.to_string()}),
                format!("  object-lock: not copied ({e})"),
            );
        }
    }
    let summary = json!({
        "status": if st.failed == 0 { "success" } else { "partial" },
        "buckets": st.buckets, "versions": st.versions, "deleteMarkers": st.markers,
        "bytes": st.bytes, "md5Verified": st.md5_verified,
        "multipartVerified": st.multipart_verified, "targetChecked": st.target_only,
        "skipped": st.skipped,
        "failed": st.failed, "state": state_path,
    });
    say(
        summary.clone(),
        format!(
            "migrated {} bucket(s): {} version(s), {} delete marker(s), {}\n  checked end to end against the source ETag: {} by MD5, {} by multipart MD5; {} by the target's Content-MD5 only (encrypted, or no part size)\n  {} already done, {} failed\nstate: {state_path}",
            st.buckets,
            st.versions,
            st.markers,
            crate::cmds::size(st.bytes),
            st.md5_verified,
            st.multipart_verified,
            st.target_only,
            st.skipped,
            st.failed
        ),
    );
    if json_out {
        println!("{summary}");
    }
    if !dry && st.failed == 0 {
        // Counted for the target's opt-in telemetry (a count only); best
        // effort, since the target may not be Flashscribe or the user may
        // not be an admin.
        let _ = crate::alias(dst_alias)
            .and_then(|d| crate::admin(&d, "POST", "telemetry/migrated", &[], None));
    }
    if st.failed > 0 {
        return Err(format!(
            "{} version(s) failed; re-run to retry them",
            st.failed
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::Digest;

    /// The multipart ETag rebuilt while streaming matches one computed from
    /// the parts directly, whatever the read sizes.
    #[test]
    fn hashing_rebuilds_multipart_etags() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
        for (part, chunk) in [(100u64, 33usize), (300, 1000), (1000, 7), (999, 64), (7, 3)] {
            let sums = Arc::new(Mutex::new(Vec::new()));
            let mut r = Hashing {
                inner: &data[..],
                part_size: part,
                seen: 0,
                part: Default::default(),
                sums: sums.clone(),
            };
            let mut buf = vec![0u8; chunk];
            while r.read(&mut buf).expect("in-memory read") > 0 {}
            assert_eq!(r.read(&mut buf).expect("in-memory read"), 0); // a second EOF adds nothing
            let mut want = Vec::new();
            for p in data.chunks(part as usize) {
                want.extend_from_slice(&md5::Md5::digest(p));
            }
            assert_eq!(
                *sums.lock().expect("hash lock"),
                want,
                "part {part}, reads of {chunk}"
            );
        }
    }
}
