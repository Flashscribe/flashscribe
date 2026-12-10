//! The S3 commands of `fsc`, with mc's names and output shapes.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use fs_client::{Body, Client, Entry};

/// A command target: an alias path or a local path.
#[derive(Debug, Clone)]
pub enum Target {
    /// `ALIAS[/BUCKET[/KEY]]`.
    Remote {
        alias: String,
        bucket: String,
        key: String,
    },
    /// A local file or directory.
    Local(PathBuf),
}

fn is_alias(name: &str) -> bool {
    crate::is_alias(name)
}

/// Parses a target: the first path segment names an alias, if one exists.
pub fn target(s: &str) -> Target {
    let mut it = s.splitn(3, '/');
    let first = it.next().unwrap_or("");
    if !first.is_empty() && is_alias(first) {
        return Target::Remote {
            alias: first.to_string(),
            bucket: it.next().unwrap_or("").to_string(),
            key: it.next().unwrap_or("").to_string(),
        };
    }
    Target::Local(PathBuf::from(s))
}

/// A client for an alias.
pub fn client(alias: &str) -> Result<Client, String> {
    let a = crate::alias(alias)?;
    Ok(
        Client::new(crate::agent(&a)?, &a.url, &a.access_key, &a.secret_key)
            .with_session_token(a.session_token.clone()),
    )
}

fn remote(s: &str) -> Result<(Client, String, String), String> {
    match target(s) {
        Target::Remote { alias, bucket, key } => Ok((client(&alias)?, bucket, key)),
        Target::Local(_) => Err(format!(
            "{s}: not an alias path (ALIAS/BUCKET[/KEY]); add one with `fsc alias set`"
        )),
    }
}

/// `1.2KiB` style sizes.
pub fn size(n: u64) -> String {
    if n < 1024 {
        return format!("{n}B");
    }
    let units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < units.len() {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1}{}", units[i])
}

/// `[2026-01-01 00:00:00 UTC]` from an ISO 8601 timestamp.
fn when(iso: &str) -> String {
    if iso.len() < 19 {
        return "[                       ]".into();
    }
    format!("[{} {} UTC]", &iso[..10], &iso[11..19])
}

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("txt" | "log") => "text/plain",
        Some("html" | "htm") => "text/html",
        Some("css") => "text/css",
        Some("js" | "mjs") => "text/javascript",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("csv") => "text/csv",
        Some("md") => "text/markdown",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("webp") => "image/webp",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("gz" | "tgz") => "application/gzip",
        Some("tar") => "application/x-tar",
        Some("mp4") => "video/mp4",
        Some("mp3") => "audio/mpeg",
        Some("wasm") => "application/wasm",
        Some("parquet") => "application/vnd.apache.parquet",
        _ => "application/octet-stream",
    }
}

/// Every file under `dir`, as paths relative to it (`/`-separated).
fn walk(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in rd {
            let e = e.map_err(|e| e.to_string())?;
            let p = e.path();
            let ft = e.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                let rel = p
                    .strip_prefix(dir)
                    .map_err(|e| e.to_string())?
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel, p));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn upload(
    c: &Client,
    bucket: &str,
    key: &str,
    file: &Path,
    extra: &[(&str, String)],
) -> Result<(), String> {
    let f = File::open(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut headers = vec![("content-type", content_type(file).to_string())];
    headers.extend(extra.iter().cloned());
    c.put(bucket, key, Box::new(f), Some(len), &headers)?;
    Ok(())
}

fn download(
    c: &Client,
    bucket: &str,
    key: &str,
    file: &Path,
    version: Option<&str>,
) -> Result<u64, String> {
    if let Some(d) = file.parent()
        && !d.as_os_str().is_empty()
    {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let q: Vec<(&str, &str)> = version.map(|v| vec![("versionId", v)]).unwrap_or_default();
    let r = c.call("GET", bucket, key, &q, &[], Body::Empty)?;
    let tmp = file.with_extension("fsc-part");
    let mut out = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let n = std::io::copy(&mut r.into_reader(), &mut out).map_err(|e| e.to_string())?;
    out.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, file).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(n)
}

/// Server-side copy within one server, else stream through this client.
fn copy_remote(
    src: (&Client, &str, &str, &str),
    dst: (&Client, &str, &str, &str),
    size: u64,
) -> Result<(), String> {
    let (sc, salias, sb, sk) = src;
    let (dc, dalias, db, dk) = dst;
    if salias == dalias && size <= 5 * 1024 * 1024 * 1024 {
        let source = format!("/{sb}/{}", fs_client::sign::uri_encode(sk, false));
        let xml = dc.text(
            "PUT",
            db,
            dk,
            &[],
            &[("x-amz-copy-source", source)],
            Body::Empty,
        )?;
        if let Some(code) = fs_client::tag(&xml, "Code") {
            return Err(format!("copy {sb}/{sk}: {code}"));
        }
        return Ok(());
    }
    let r = sc.call("GET", sb, sk, &[], &[], Body::Empty)?;
    let ct = r
        .header("content-type")
        .unwrap_or("application/octet-stream")
        .to_string();
    dc.put(
        db,
        dk,
        Box::new(r.into_reader()),
        Some(size),
        &[("content-type", ct)],
    )?;
    Ok(())
}

fn join_key(prefix: &str, rel: &str) -> String {
    if prefix.is_empty() {
        rel.to_string()
    } else if prefix.ends_with('/') {
        format!("{prefix}{rel}")
    } else {
        format!("{prefix}/{rel}")
    }
}

fn base_name(key: &str) -> &str {
    key.rsplit('/').next().unwrap_or(key)
}

/// Positional arguments and `(flag, value)` options.
type Flags<'a> = (Vec<&'a str>, Vec<(&'a str, &'a str)>);

/// Splits `--flag value` and `--switch` options.
fn flags<'a>(args: &'a [&'a str], with_value: &[&str]) -> Result<Flags<'a>, String> {
    let mut pos = Vec::new();
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(name) = args[i].strip_prefix("--") {
            // `--name=value`, as mc also takes.
            if let Some((name, v)) = name.split_once('=') {
                opts.push((name, v));
            } else if with_value.contains(&name) {
                i += 1;
                opts.push((
                    name,
                    *args
                        .get(i)
                        .ok_or_else(|| format!("--{name} needs a value"))?,
                ));
            } else {
                opts.push((name, "true"));
            }
        } else if let Some(short) = args[i].strip_prefix('-')
            && short.len() == 1
            && short != "-"
        {
            // mc's one-letter switches: `-r` (recursive), `-p` (mb's
            // --ignore-existing), `-l` (with lock).
            opts.push((short, "true"));
        } else {
            pos.push(args[i]);
        }
        i += 1;
    }
    Ok((pos, opts))
}

/// [`flags`], for the commands in `main`.
pub(crate) fn flags_pub<'a>(args: &'a [&'a str], with_value: &[&str]) -> Result<Flags<'a>, String> {
    flags(args, with_value)
}

fn has(opts: &[(&str, &str)], n: &str) -> bool {
    opts.iter().any(|(k, _)| *k == n)
}

fn val<'a>(opts: &[(&'a str, &'a str)], n: &str) -> Option<&'a str> {
    opts.iter().find(|(k, _)| *k == n).map(|(_, v)| *v)
}

/// Parses `7d`, `12h`, `30m`, `90s` (or plain seconds).
/// Parses a size such as `1GiB`, `500MB`, `10k` or a plain byte count.
pub(crate) fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num.parse().map_err(|_| format!("bad size {s}"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1 << 10,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1 << 20,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1 << 30,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1 << 40,
        _ => return Err(format!("bad size unit in {s}")),
    };
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    Ok((n * mult as f64) as u64)
}

pub(crate) fn duration_secs(s: &str) -> Result<u64, String> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().map_err(|_| format!("bad duration {s}"))?;
    Ok(n * match unit {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "y" => 365 * 86_400,
        _ => return Err(format!("bad duration {s}")),
    })
}

/// Runs an S3 command; `Ok(None)` if `cmd` is not one.
pub fn run(cmd: &str, args: &[&str], json_out: bool) -> Result<Option<()>, String> {
    let out = |v: Value, text: String| {
        use std::io::Write;
        // A reader that stops early (`| head`, `| grep -q`) is not an error.
        let mut o = std::io::stdout().lock();
        let _ = if json_out {
            writeln!(o, "{v}")
        } else if text.is_empty() {
            Ok(())
        } else {
            writeln!(o, "{text}")
        };
    };
    match cmd {
        "ls" => {
            let (pos, opts) = flags(args, &[])?;
            let t = pos
                .first()
                .ok_or("usage: fsc ls [--recursive] [--versions] ALIAS[/BUCKET[/PREFIX]]")?;
            let (c, bucket, prefix) = remote(t)?;
            if bucket.is_empty() {
                for (name, created) in c.list_buckets()? {
                    out(
                        json!({"key": format!("{name}/"), "lastModified": created, "type": "folder"}),
                        format!("{}      0B {name}/", when(&created)),
                    );
                }
                return Ok(Some(()));
            }
            let recursive = has(&opts, "recursive") || has(&opts, "r");
            let entries: Vec<Entry> = if has(&opts, "versions") {
                c.list_versions(&bucket, &prefix)?
            } else {
                c.list(&bucket, &prefix, recursive)?
            };
            for e in entries {
                let name = if recursive {
                    e.key.as_str()
                } else {
                    e.key.strip_prefix(&prefix).unwrap_or(&e.key)
                };
                let name = if name.is_empty() {
                    base_name(&e.key)
                } else {
                    name
                };
                if e.prefix {
                    out(
                        json!({"key": e.key, "type": "folder"}),
                        format!("{}      0B {name}", when("")),
                    );
                } else {
                    let vid = e.version_id.as_ref().map_or(String::new(), |v| {
                        format!(" {v} v{}", if e.latest { "*" } else { "" })
                    });
                    let kind = if e.delete_marker {
                        "DEL"
                    } else if e.class.is_empty() {
                        "STANDARD"
                    } else {
                        e.class.as_str()
                    };
                    out(
                        json!({"key": e.key, "size": e.size, "etag": e.etag, "lastModified": e.modified, "versionId": e.version_id, "isLatest": e.latest, "isDeleteMarker": e.delete_marker, "storageClass": kind}),
                        format!(
                            "{} {:>7} {kind}{vid} {name}",
                            when(&e.modified),
                            size(e.size)
                        ),
                    );
                }
            }
        }
        "mb" => {
            let (pos, opts) = flags(args, &["region"])?;
            for t in &pos {
                let (c, bucket, _) = remote(t)?;
                let mut headers = Vec::new();
                if has(&opts, "with-lock") || has(&opts, "l") {
                    headers.push(("x-amz-bucket-object-lock-enabled", "true".to_string()));
                }
                let body = match val(&opts, "region") {
                    Some(r) => Body::Bytes(format!("<CreateBucketConfiguration><LocationConstraint>{r}</LocationConstraint></CreateBucketConfiguration>").into_bytes()),
                    None => Body::Empty,
                };
                // Some servers (AWS in us-east-1, Flashscribe) answer 200 to
                // re-creating a bucket the caller owns, so look first: `mc mb`
                // reports an existing bucket either way.
                let existed = c.call("HEAD", &bucket, "", &[], &[], Body::Empty).is_ok();
                let created = if existed {
                    Err(fs_client::S3Error {
                        status: 409,
                        code: "BucketAlreadyOwnedByYou".into(),
                        message: "Your previous request to create the named bucket succeeded and you already own it.".into(),
                    })
                } else {
                    c.call("PUT", &bucket, "", &[], &headers, body).map(|_| ())
                };
                match created {
                    // As `mc mb --ignore-existing`: a bucket this caller
                    // already owns is fine.
                    Err(e)
                        if e.code == "BucketAlreadyOwnedByYou"
                            && (has(&opts, "ignore-existing") || has(&opts, "p")) =>
                    {
                        out(
                            json!({"status": "success", "bucket": bucket, "existed": true}),
                            format!("Bucket `{t}` already exists."),
                        );
                        continue;
                    }
                    r => {
                        r?;
                    }
                }
                if has(&opts, "with-versioning") {
                    let doc = "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
                    c.call(
                        "PUT",
                        &bucket,
                        "",
                        &[("versioning", "")],
                        &[],
                        Body::Bytes(doc.into()),
                    )?;
                }
                out(
                    json!({"status": "success", "bucket": bucket}),
                    format!("Bucket created successfully `{t}`."),
                );
            }
        }
        "rb" => {
            let (pos, opts) = flags(args, &[])?;
            for t in &pos {
                let (c, bucket, _) = remote(t)?;
                if has(&opts, "force") {
                    remove_all(&c, &bucket, "", true)?;
                }
                c.call("DELETE", &bucket, "", &[], &[], Body::Empty)?;
                out(
                    json!({"status": "success", "bucket": bucket}),
                    format!("Removed `{t}` successfully."),
                );
            }
        }
        "cp" | "mv" => {
            let (pos, opts) = flags(args, &["attr"])?;
            let [srcs @ .., dst] = pos.as_slice() else {
                return Err(format!("usage: fsc {cmd} [--recursive] SOURCE... TARGET"));
            };
            if srcs.is_empty() {
                return Err(format!("usage: fsc {cmd} [--recursive] SOURCE... TARGET"));
            }
            let recursive = has(&opts, "recursive") || has(&opts, "r");
            let mut extra: Vec<(&str, String)> = Vec::new();
            if let Some(attr) = val(&opts, "attr") {
                for kv in attr.split(';') {
                    if let Some((k, v)) = kv.split_once('=') {
                        let name = if [
                            "Cache-Control",
                            "Content-Type",
                            "Content-Encoding",
                            "Content-Disposition",
                            "Content-Language",
                            "Expires",
                        ]
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(k))
                        {
                            k.to_ascii_lowercase()
                        } else {
                            let k = k.to_ascii_lowercase();
                            match k.strip_prefix("x-amz-meta-") {
                                Some(_) => k,
                                None => format!("x-amz-meta-{k}"),
                            }
                        };
                        extra.push((Box::leak(name.into_boxed_str()), v.to_string()));
                    }
                }
            }
            let dst_t = target(dst);
            let dst_is_dir = srcs.len() > 1 || recursive || dst.ends_with('/');
            for s in srcs {
                copy_one(
                    &target(s),
                    s,
                    &dst_t,
                    dst_is_dir,
                    recursive,
                    &extra,
                    cmd == "mv",
                    &out,
                )?;
            }
        }
        "cat" => {
            for t in args {
                let (c, bucket, key) = remote(t)?;
                let r = c.call("GET", &bucket, &key, &[], &[], Body::Empty)?;
                std::io::copy(&mut r.into_reader(), &mut std::io::stdout())
                    .map_err(|e| e.to_string())?;
            }
        }
        "pipe" => {
            let t = args
                .first()
                .ok_or("usage: fsc pipe ALIAS/BUCKET/KEY  (reads stdin)")?;
            let (c, bucket, key) = remote(t)?;
            let etag = c.put(&bucket, &key, Box::new(std::io::stdin()), None, &[])?;
            out(json!({"status": "success", "etag": etag}), String::new());
        }
        "rm" => {
            let (pos, opts) = flags(args, &["version-id"])?;
            for t in &pos {
                let (c, bucket, key) = remote(t)?;
                if has(&opts, "recursive") || has(&opts, "r") {
                    if !has(&opts, "force") {
                        return Err("removing recursively needs --force".into());
                    }
                    let n = remove_all(&c, &bucket, &key, has(&opts, "versions"))?;
                    out(
                        json!({"status": "success", "removed": n}),
                        format!("Removed {n} object(s) under `{t}`."),
                    );
                } else {
                    let q: Vec<(&str, &str)> = val(&opts, "version-id")
                        .map(|v| vec![("versionId", v)])
                        .unwrap_or_default();
                    c.call("DELETE", &bucket, &key, &q, &[], Body::Empty)?;
                    out(
                        json!({"status": "success", "key": key}),
                        format!("Removed `{t}`."),
                    );
                }
            }
        }
        "stat" => {
            let (pos, opts) = flags(args, &["version-id"])?;
            let t = pos.first().ok_or("usage: fsc stat ALIAS/BUCKET[/KEY]")?;
            let (c, bucket, key) = remote(t)?;
            if key.is_empty() {
                let ver = c.text("GET", &bucket, "", &[("versioning", "")], &[], Body::Empty)?;
                let lock = c
                    .text("GET", &bucket, "", &[("object-lock", "")], &[], Body::Empty)
                    .is_ok();
                let status =
                    fs_client::tag(&ver, "Status").unwrap_or_else(|| "Un-versioned".into());
                out(
                    json!({"bucket": bucket, "versioning": status, "objectLock": lock}),
                    format!(
                        "Name      : {bucket}\nVersioning: {status}\nObject lock: {}",
                        if lock { "enabled" } else { "disabled" }
                    ),
                );
            } else {
                let q: Vec<(&str, &str)> = val(&opts, "version-id")
                    .map(|v| vec![("versionId", v)])
                    .unwrap_or_default();
                let r = c.call("HEAD", &bucket, &key, &q, &[], Body::Empty)?;
                let mut meta = serde_json::Map::new();
                let mut lines = vec![format!("Name      : {key}")];
                for name in r.headers_names() {
                    let v = r.header(&name).unwrap_or("").to_string();
                    let label = match name.as_str() {
                        "content-length" => "Size      ",
                        "etag" => "ETag      ",
                        "last-modified" => "Date      ",
                        "content-type" => "Type      ",
                        "x-amz-version-id" => "VersionID ",
                        "x-amz-replication-status" => "Replication",
                        "x-amz-storage-class" => "Class     ",
                        "x-amz-restore" => "Restore   ",
                        _ if name.starts_with("x-amz-meta-")
                            || name.starts_with("x-amz-object-lock")
                            || name.starts_with("x-amz-server-side") =>
                        {
                            ""
                        }
                        _ => continue,
                    };
                    if label.is_empty() {
                        lines.push(format!("  {name}: {v}"));
                    } else if name == "content-length" {
                        lines.push(format!(
                            "{label}: {} ({v} bytes)",
                            size(v.parse().unwrap_or(0))
                        ));
                    } else {
                        lines.push(format!("{label}: {v}"));
                    }
                    meta.insert(name, json!(v));
                }
                out(Value::Object(meta), lines.join("\n"));
            }
        }
        "du" => {
            let (pos, opts) = flags(args, &[])?;
            let t = pos.first().ok_or("usage: fsc du ALIAS/BUCKET[/PREFIX]")?;
            let (c, bucket, prefix) = remote(t)?;
            let entries = if has(&opts, "versions") {
                c.list_versions(&bucket, &prefix)?
            } else {
                c.list(&bucket, &prefix, true)?
            };
            let (n, bytes) = entries
                .iter()
                .filter(|e| !e.prefix)
                .fold((0u64, 0u64), |(n, b), e| (n + 1, b + e.size));
            out(
                json!({"prefix": t, "size": bytes, "objects": n}),
                format!(
                    "{}\t{n} object{}\t{t}",
                    size(bytes),
                    if n == 1 { "" } else { "s" }
                ),
            );
        }
        "mirror" => {
            let (pos, opts) = flags(args, &[])?;
            let [src, dst] = pos.as_slice() else {
                return Err(
                    "usage: fsc mirror [--overwrite] [--remove] [--dry-run] SOURCE TARGET".into(),
                );
            };
            mirror(
                src,
                dst,
                has(&opts, "overwrite"),
                has(&opts, "remove"),
                has(&opts, "dry-run"),
                &out,
            )?;
        }
        "share" => {
            let (pos, opts) = flags(args, &["expire", "E"])?;
            if pos.first() != Some(&"download") {
                return Err("usage: fsc share download [--expire 7d] ALIAS/BUCKET/KEY".into());
            }
            let t = pos
                .get(1)
                .ok_or("usage: fsc share download [--expire 7d] ALIAS/BUCKET/KEY")?;
            let (c, bucket, key) = remote(t)?;
            let secs = duration_secs(val(&opts, "expire").or(val(&opts, "E")).unwrap_or("7d"))?
                .min(604_800);
            let url = c.presign_get(&bucket, &key, secs);
            out(
                json!({"url": url, "expire": secs}),
                format!("URL: {t}\nExpire: {secs}s\nShare: {url}"),
            );
        }
        "tag" => {
            let sub = args.first().copied().unwrap_or("");
            let t = args
                .get(1)
                .ok_or("usage: fsc tag set|list|remove ALIAS/BUCKET[/KEY] [\"k=v&k2=v2\"]")?;
            let (c, bucket, key) = remote(t)?;
            match sub {
                "set" => {
                    let tags = args
                        .get(2)
                        .ok_or("usage: fsc tag set ALIAS/BUCKET[/KEY] \"k=v&k2=v2\"")?;
                    let mut doc = String::from("<Tagging><TagSet>");
                    for kv in tags.split('&').filter(|s| !s.is_empty()) {
                        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                        doc.push_str(&format!(
                            "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                            xml_escape(k),
                            xml_escape(v)
                        ));
                    }
                    doc.push_str("</TagSet></Tagging>");
                    c.call(
                        "PUT",
                        &bucket,
                        &key,
                        &[("tagging", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                    out(json!({"status": "success"}), format!("Tags set for {t}."));
                }
                "list" => {
                    let xml = c.text("GET", &bucket, &key, &[("tagging", "")], &[], Body::Empty)?;
                    let doc = roxmltree::Document::parse(&xml).map_err(|e| e.to_string())?;
                    let mut tags = serde_json::Map::new();
                    let mut lines = Vec::new();
                    for tag in doc.descendants().filter(|n| n.tag_name().name() == "Tag") {
                        let get = |n: &str| {
                            tag.children()
                                .find(|c| c.tag_name().name() == n)
                                .and_then(|c| c.text())
                                .unwrap_or("")
                                .to_string()
                        };
                        lines.push(format!("{:<20}: {}", get("Key"), get("Value")));
                        tags.insert(get("Key"), json!(get("Value")));
                    }
                    out(json!({"tagset": tags}), lines.join("\n"));
                }
                "remove" => {
                    c.call(
                        "DELETE",
                        &bucket,
                        &key,
                        &[("tagging", "")],
                        &[],
                        Body::Empty,
                    )?;
                    out(
                        json!({"status": "success"}),
                        format!("Tags removed for {t}."),
                    );
                }
                _ => return Err("usage: fsc tag set|list|remove ...".into()),
            }
        }
        "version" => {
            let sub = args.first().copied().unwrap_or("");
            let t = args
                .get(1)
                .ok_or("usage: fsc version enable|suspend|info ALIAS/BUCKET")?;
            let (c, bucket, _) = remote(t)?;
            match sub {
                "enable" | "suspend" => {
                    let status = if sub == "enable" {
                        "Enabled"
                    } else {
                        "Suspended"
                    };
                    let doc = format!(
                        "<VersioningConfiguration><Status>{status}</Status></VersioningConfiguration>"
                    );
                    c.call(
                        "PUT",
                        &bucket,
                        "",
                        &[("versioning", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                    out(
                        json!({"status": "success", "versioning": status}),
                        format!("{t} versioning is {}.", status.to_ascii_lowercase()),
                    );
                }
                "info" => {
                    let xml =
                        c.text("GET", &bucket, "", &[("versioning", "")], &[], Body::Empty)?;
                    let status =
                        fs_client::tag(&xml, "Status").unwrap_or_else(|| "un-versioned".into());
                    out(
                        json!({"versioning": status}),
                        format!("{t} versioning is {}", status.to_ascii_lowercase()),
                    );
                }
                _ => return Err("usage: fsc version enable|suspend|info ALIAS/BUCKET".into()),
            }
        }
        "anonymous" => {
            let sub = args.first().copied().unwrap_or("");
            match sub {
                "set" => {
                    let (perm, t) = (args.get(1).copied().unwrap_or(""), args.get(2).ok_or("usage: fsc anonymous set none|download|upload|public ALIAS/BUCKET[/PREFIX]")?);
                    let (c, bucket, prefix) = remote(t)?;
                    if perm == "none" {
                        c.call("DELETE", &bucket, "", &[("policy", "")], &[], Body::Empty)?;
                    } else {
                        let doc = anonymous_policy(&bucket, &prefix, perm)?;
                        c.call(
                            "PUT",
                            &bucket,
                            "",
                            &[("policy", "")],
                            &[],
                            Body::Bytes(doc.into_bytes()),
                        )?;
                    }
                    out(
                        json!({"status": "success", "permission": perm}),
                        format!("Access permission for `{t}` is set to `{perm}`"),
                    );
                }
                // A policy document of one's own, as `mc anonymous set-json`.
                "set-json" => {
                    let (file, t) = match args {
                        [_, f, t, ..] => (*f, *t),
                        _ => return Err("usage: fsc anonymous set-json FILE ALIAS/BUCKET".into()),
                    };
                    let doc = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
                    let (c, bucket, _) = remote(t)?;
                    c.call("PUT", &bucket, "", &[("policy", "")], &[], Body::Bytes(doc))?;
                    out(
                        json!({"status": "success"}),
                        format!("Access permission for `{t}` is set from `{file}`"),
                    );
                }
                "get-json" => {
                    let t = args
                        .get(1)
                        .ok_or("usage: fsc anonymous get-json ALIAS/BUCKET")?;
                    let (c, bucket, _) = remote(t)?;
                    let doc = c
                        .text("GET", &bucket, "", &[("policy", "")], &[], Body::Empty)
                        .unwrap_or_default();
                    println!("{doc}");
                }
                "get" => {
                    let t = args
                        .get(1)
                        .ok_or("usage: fsc anonymous get ALIAS/BUCKET[/PREFIX]")?;
                    let (c, bucket, prefix) = remote(t)?;
                    let doc = c
                        .text("GET", &bucket, "", &[("policy", "")], &[], Body::Empty)
                        .unwrap_or_default();
                    let perm = ["public", "download", "upload"]
                        .into_iter()
                        .find(|p| {
                            anonymous_policy(&bucket, &prefix, p)
                                .ok()
                                .is_some_and(|d| same_json(&d, &doc))
                        })
                        .unwrap_or(if doc.is_empty() { "private" } else { "custom" });
                    out(
                        json!({"permission": perm}),
                        format!("Access permission for `{t}` is `{perm}`"),
                    );
                }
                _ => return Err("usage: fsc anonymous set|set-json|get|get-json ...".into()),
            }
        }
        "retention" => {
            let (pos, opts) = flags(args, &["version-id"])?;
            let sub = pos.first().copied().unwrap_or("");
            match sub {
                "set" => {
                    let [_, mode, validity, t] = pos.as_slice() else {
                        return Err("usage: fsc retention set [--default] GOVERNANCE|COMPLIANCE VALIDITY(30d|1y) ALIAS/BUCKET[/KEY]".into());
                    };
                    let mode = mode.to_ascii_uppercase();
                    let (c, bucket, key) = remote(t)?;
                    if has(&opts, "default") || key.is_empty() {
                        let (n, unit) = validity.split_at(validity.len() - 1);
                        let tag_name = match unit {
                            "d" => "Days",
                            "y" => "Years",
                            _ => {
                                return Err(
                                    "default retention is in days (Nd) or years (Ny)".into()
                                );
                            }
                        };
                        let doc = format!(
                            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>{mode}</Mode><{tag_name}>{n}</{tag_name}></DefaultRetention></Rule></ObjectLockConfiguration>"
                        );
                        c.call(
                            "PUT",
                            &bucket,
                            "",
                            &[("object-lock", "")],
                            &[],
                            Body::Bytes(doc.into_bytes()),
                        )?;
                    } else {
                        let until = iso_after(duration_secs(validity)?);
                        let doc = format!(
                            "<Retention><Mode>{mode}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
                        );
                        let mut q = vec![("retention", "")];
                        if let Some(v) = val(&opts, "version-id") {
                            q.push(("versionId", v));
                        }
                        let mut headers = Vec::new();
                        if has(&opts, "bypass") {
                            headers.push(("x-amz-bypass-governance-retention", "true".to_string()));
                        }
                        c.call(
                            "PUT",
                            &bucket,
                            &key,
                            &q,
                            &headers,
                            Body::Bytes(doc.into_bytes()),
                        )?;
                    }
                    out(
                        json!({"status": "success"}),
                        format!("Retention set on {t}: {mode} for {validity}."),
                    );
                }
                "info" => {
                    let t = pos
                        .get(1)
                        .ok_or("usage: fsc retention info ALIAS/BUCKET[/KEY]")?;
                    let (c, bucket, key) = remote(t)?;
                    let xml = if key.is_empty() {
                        c.text("GET", &bucket, "", &[("object-lock", "")], &[], Body::Empty)?
                    } else {
                        c.text("GET", &bucket, &key, &[("retention", "")], &[], Body::Empty)?
                    };
                    let mode = fs_client::tag(&xml, "Mode").unwrap_or_default();
                    let until = fs_client::tag(&xml, "RetainUntilDate")
                        .or_else(|| fs_client::tag(&xml, "Days").map(|d| format!("{d} days")))
                        .or_else(|| fs_client::tag(&xml, "Years").map(|y| format!("{y} years")))
                        .unwrap_or_default();
                    out(
                        json!({"mode": mode, "validity": until}),
                        format!("{t}: {mode} {until}"),
                    );
                }
                _ => return Err("usage: fsc retention set|info ...".into()),
            }
        }
        "legalhold" => {
            let sub = args.first().copied().unwrap_or("");
            let t = args
                .get(1)
                .ok_or("usage: fsc legalhold set|clear|info ALIAS/BUCKET/KEY")?;
            let (c, bucket, key) = remote(t)?;
            match sub {
                "set" | "clear" => {
                    let status = if sub == "set" { "ON" } else { "OFF" };
                    let doc = format!("<LegalHold><Status>{status}</Status></LegalHold>");
                    c.call(
                        "PUT",
                        &bucket,
                        &key,
                        &[("legal-hold", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                    out(
                        json!({"status": "success", "legalhold": status}),
                        format!("Legal hold {status} for {t}."),
                    );
                }
                "info" => {
                    let xml = c.text(
                        "GET",
                        &bucket,
                        &key,
                        &[("legal-hold", "")],
                        &[],
                        Body::Empty,
                    )?;
                    let status = fs_client::tag(&xml, "Status").unwrap_or_default();
                    out(
                        json!({"legalhold": status}),
                        format!("{t}: legal hold {status}"),
                    );
                }
                _ => return Err("usage: fsc legalhold set|clear|info ...".into()),
            }
        }
        "encrypt" => {
            let sub = args.first().copied().unwrap_or("");
            match sub {
                "set" => {
                    let (alg, t) = (
                        args.get(1).copied().unwrap_or(""),
                        args.get(2)
                            .ok_or("usage: fsc encrypt set sse-s3|sse-kms [KEY-ID] ALIAS/BUCKET")?,
                    );
                    let (algo, kms) = match alg {
                        "sse-s3" => ("AES256", String::new()),
                        "sse-kms" => ("aws:kms", format!("<KMSMasterKeyID>{}</KMSMasterKeyID>", t)),
                        _ => return Err("encryption must be sse-s3 or sse-kms".into()),
                    };
                    let t = if alg == "sse-kms" {
                        args.get(3)
                            .ok_or("usage: fsc encrypt set sse-kms KEY-ID ALIAS/BUCKET")?
                    } else {
                        t
                    };
                    let (c, bucket, _) = remote(t)?;
                    let doc = format!(
                        "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>{algo}</SSEAlgorithm>{kms}</ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>"
                    );
                    c.call(
                        "PUT",
                        &bucket,
                        "",
                        &[("encryption", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                    out(
                        json!({"status": "success"}),
                        format!("Auto encryption configuration has been set successfully for {t}"),
                    );
                }
                "info" => {
                    let t = args.get(1).ok_or("usage: fsc encrypt info ALIAS/BUCKET")?;
                    let (c, bucket, _) = remote(t)?;
                    let algo =
                        match c.text("GET", &bucket, "", &[("encryption", "")], &[], Body::Empty) {
                            Ok(xml) => fs_client::tag(&xml, "SSEAlgorithm").unwrap_or_default(),
                            Err(e) if e.status == 404 => String::new(),
                            Err(e) => return Err(e.into()),
                        };
                    out(
                        json!({"algorithm": algo}),
                        if algo.is_empty() {
                            format!("Auto encryption is not enabled for {t}")
                        } else {
                            format!("Auto encryption '{algo}' is enabled for {t}")
                        },
                    );
                }
                "clear" => {
                    let t = args.get(1).ok_or("usage: fsc encrypt clear ALIAS/BUCKET")?;
                    let (c, bucket, _) = remote(t)?;
                    c.call(
                        "DELETE",
                        &bucket,
                        "",
                        &[("encryption", "")],
                        &[],
                        Body::Empty,
                    )?;
                    out(
                        json!({"status": "success"}),
                        format!("Auto encryption configuration has been cleared for {t}"),
                    );
                }
                _ => return Err("usage: fsc encrypt set|info|clear ...".into()),
            }
        }
        "ilm" => {
            let words: Vec<&str> = args.to_vec();
            match words.as_slice() {
                // Tiers are admin calls (`fsc ilm tier ...`, in main).
                ["tier", ..] => return Ok(None),
                ["export", t] => {
                    let (c, bucket, _) = remote(t)?;
                    let xml = c.text("GET", &bucket, "", &[("lifecycle", "")], &[], Body::Empty)?;
                    println!("{xml}");
                }
                ["import", t] => {
                    let (c, bucket, _) = remote(t)?;
                    let mut doc = String::new();
                    std::io::stdin()
                        .read_to_string(&mut doc)
                        .map_err(|e| e.to_string())?;
                    c.call(
                        "PUT",
                        &bucket,
                        "",
                        &[("lifecycle", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                    out(
                        json!({"status": "success"}),
                        format!("Lifecycle configuration imported successfully to `{t}`."),
                    );
                }
                ["rule", "add", rest @ ..] => {
                    let (pos, opts) = flags(
                        rest,
                        &[
                            "expire-days",
                            "prefix",
                            "noncurrent-expire-days",
                            "transition-days",
                            "transition-tier",
                            "noncurrent-transition-days",
                            "noncurrent-transition-tier",
                        ],
                    )?;
                    let t = pos.first().ok_or("usage: fsc ilm rule add [--prefix P] [--expire-days N] [--noncurrent-expire-days N] [--transition-days N --transition-tier TIER] [--noncurrent-transition-days N --noncurrent-transition-tier TIER] ALIAS/BUCKET")?;
                    let (c, bucket, _) = remote(t)?;
                    let existing = c
                        .text("GET", &bucket, "", &[("lifecycle", "")], &[], Body::Empty)
                        .unwrap_or_default();
                    let mut rules = existing
                        .split_once("<Rule>")
                        .map(|(_, r)| {
                            format!(
                                "<Rule>{}",
                                r.rsplit_once("</LifecycleConfiguration>")
                                    .map_or(r, |(a, _)| a)
                            )
                        })
                        .unwrap_or_default();
                    let mut rule = format!(
                        "<Rule><ID>fsc-{:x}</ID><Status>Enabled</Status><Filter><Prefix>{}</Prefix></Filter>",
                        // Unique per rule (two rules added in the same
                        // second must not share an ID).
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or(0),
                        xml_escape(val(&opts, "prefix").unwrap_or(""))
                    );
                    if let Some(d) = val(&opts, "expire-days") {
                        rule.push_str(&format!("<Expiration><Days>{d}</Days></Expiration>"));
                    }
                    if let Some(d) = val(&opts, "noncurrent-expire-days") {
                        rule.push_str(&format!("<NoncurrentVersionExpiration><NoncurrentDays>{d}</NoncurrentDays></NoncurrentVersionExpiration>"));
                    }
                    match (val(&opts, "transition-days"), val(&opts, "transition-tier")) {
                        (Some(d), Some(t)) => rule.push_str(&format!(
                            "<Transition><Days>{d}</Days><StorageClass>{}</StorageClass></Transition>",
                            xml_escape(t)
                        )),
                        (None, None) => {}
                        _ => return Err("--transition-days and --transition-tier go together".into()),
                    }
                    match (
                        val(&opts, "noncurrent-transition-days"),
                        val(&opts, "noncurrent-transition-tier"),
                    ) {
                        (Some(d), Some(t)) => rule.push_str(&format!(
                            "<NoncurrentVersionTransition><NoncurrentDays>{d}</NoncurrentDays><StorageClass>{}</StorageClass></NoncurrentVersionTransition>",
                            xml_escape(t)
                        )),
                        (None, None) => {}
                        _ => {
                            return Err("--noncurrent-transition-days and --noncurrent-transition-tier go together".into());
                        }
                    }
                    rule.push_str("</Rule>");
                    rules.push_str(&rule);
                    let doc = format!("<LifecycleConfiguration>{rules}</LifecycleConfiguration>");
                    c.call(
                        "PUT",
                        &bucket,
                        "",
                        &[("lifecycle", "")],
                        &[],
                        Body::Bytes(doc.into_bytes()),
                    )?;
                    out(
                        json!({"status": "success"}),
                        format!("Lifecycle configuration rule added successfully to `{t}`."),
                    );
                }
                ["rule", "ls" | "list", t] => {
                    let (c, bucket, _) = remote(t)?;
                    let xml = c.text("GET", &bucket, "", &[("lifecycle", "")], &[], Body::Empty)?;
                    let doc = roxmltree::Document::parse(&xml).map_err(|e| e.to_string())?;
                    for r in doc.descendants().filter(|n| n.tag_name().name() == "Rule") {
                        let get = |n: &str| {
                            r.descendants()
                                .find(|c| c.tag_name().name() == n)
                                .and_then(|c| c.text())
                                .unwrap_or("")
                                .to_string()
                        };
                        out(
                            json!({"id": get("ID"), "status": get("Status"), "prefix": get("Prefix"), "expireDays": get("Days"), "noncurrentDays": get("NoncurrentDays"), "tier": get("StorageClass")}),
                            format!(
                                "{:<24} {:<8} prefix={:<16} expire={} noncurrent={}",
                                get("ID"),
                                get("Status"),
                                get("Prefix"),
                                get("Days"),
                                get("NoncurrentDays")
                            ),
                        );
                    }
                }
                ["rule", "rm" | "remove", t] => {
                    let (c, bucket, _) = remote(t)?;
                    c.call(
                        "DELETE",
                        &bucket,
                        "",
                        &[("lifecycle", "")],
                        &[],
                        Body::Empty,
                    )?;
                    out(
                        json!({"status": "success"}),
                        format!("Lifecycle configuration removed from `{t}`."),
                    );
                }
                _ => {
                    return Err(
                        "usage: fsc ilm export|import ALIAS/BUCKET, fsc ilm rule add|ls|rm ..."
                            .into(),
                    );
                }
            }
        }
        "restore" => {
            let (pos, opts) = flags(args, &["days", "version-id"])?;
            let t = pos
                .first()
                .ok_or("usage: fsc restore ALIAS/BUCKET/KEY [--days N] [--version-id V]")?;
            let (c, bucket, key) = remote(t)?;
            let days = val(&opts, "days").unwrap_or("1");
            let mut q = vec![("restore", "")];
            if let Some(v) = val(&opts, "version-id") {
                q.push(("versionId", v));
            }
            let body = format!(
                "<RestoreRequest><Days>{}</Days></RestoreRequest>",
                xml_escape(days)
            );
            let r = c.call(
                "POST",
                &bucket,
                &key,
                &q,
                &[],
                Body::Bytes(body.into_bytes()),
            )?;
            let fresh = r.status() == 202;
            out(
                json!({"status": "success", "restored": fresh}),
                if fresh {
                    format!("`{t}` restored for {days} day(s).")
                } else {
                    format!("`{t}` was already restored; it is now kept for {days} day(s).")
                },
            );
        }
        "event" => {
            let (pos, opts) = flags(args, &["event", "prefix", "suffix"])?;
            let sub = pos.first().copied().unwrap_or("");
            let t = pos.get(1).ok_or("usage: fsc event add|ls|rm ALIAS/BUCKET [ARN] [--event put,delete,get] [--prefix P] [--suffix S]")?;
            let (c, bucket, _) = remote(t)?;
            let current = c
                .text(
                    "GET",
                    &bucket,
                    "",
                    &[("notification", "")],
                    &[],
                    Body::Empty,
                )
                .unwrap_or_default();
            let mut queues: Vec<String> = current
                .split("<QueueConfiguration>")
                .skip(1)
                .map(|q| {
                    format!(
                        "<QueueConfiguration>{}",
                        q.split("</QueueConfiguration>").next().unwrap_or("")
                    ) + "</QueueConfiguration>"
                })
                .collect();
            let put = |qs: &[String]| -> Result<(), String> {
                let doc = format!(
                    "<NotificationConfiguration>{}</NotificationConfiguration>",
                    qs.join("")
                );
                c.call(
                    "PUT",
                    &bucket,
                    "",
                    &[("notification", "")],
                    &[],
                    Body::Bytes(doc.into_bytes()),
                )?;
                Ok(())
            };
            match sub {
                "add" => {
                    let arn = pos
                        .get(2)
                        .ok_or("usage: fsc event add ALIAS/BUCKET ARN [--event put,delete,get]")?;
                    let mut events = String::new();
                    for e in val(&opts, "event").unwrap_or("put,delete").split(',') {
                        let name = match e.trim() {
                            "put" => "s3:ObjectCreated:*",
                            "delete" => "s3:ObjectRemoved:*",
                            "get" => "s3:ObjectAccessed:*",
                            other if other.starts_with("s3:") => other,
                            other => {
                                return Err(format!(
                                    "unknown event type {other} (put, delete, get or an s3: name)"
                                ));
                            }
                        };
                        events.push_str(&format!("<Event>{name}</Event>"));
                    }
                    let mut filter = String::new();
                    for (n, v) in [
                        ("prefix", val(&opts, "prefix")),
                        ("suffix", val(&opts, "suffix")),
                    ] {
                        if let Some(v) = v {
                            filter.push_str(&format!(
                                "<FilterRule><Name>{n}</Name><Value>{}</Value></FilterRule>",
                                xml_escape(v)
                            ));
                        }
                    }
                    let filter = if filter.is_empty() {
                        String::new()
                    } else {
                        format!("<Filter><S3Key>{filter}</S3Key></Filter>")
                    };
                    queues.push(format!("<QueueConfiguration><Id>{arn}-{}</Id><Queue>{arn}</Queue>{events}{filter}</QueueConfiguration>", queues.len() + 1));
                    put(&queues)?;
                    out(
                        json!({"status": "success", "arn": arn}),
                        format!("Successfully added {arn}"),
                    );
                }
                "ls" | "list" => {
                    for q in &queues {
                        let get = |n: &str| fs_client::tag(q, n).unwrap_or_default();
                        let events: Vec<String> = q
                            .split("<Event>")
                            .skip(1)
                            .filter_map(|e| e.split("</Event>").next())
                            .map(str::to_string)
                            .collect();
                        out(
                            json!({"id": get("Id"), "arn": get("Queue"), "events": events}),
                            format!("{}   {}   {}", get("Queue"), events.join(","), get("Value")),
                        );
                    }
                }
                "rm" | "remove" => {
                    if has(&opts, "force") && pos.len() == 2 {
                        queues.clear();
                    } else {
                        let arn = pos
                            .get(2)
                            .ok_or("usage: fsc event rm ALIAS/BUCKET ARN (or --force for all)")?;
                        queues.retain(|q| fs_client::tag(q, "Queue").as_deref() != Some(*arn));
                    }
                    put(&queues)?;
                    out(
                        json!({"status": "success"}),
                        "Successfully removed notification(s)".into(),
                    );
                }
                _ => return Err("usage: fsc event add|ls|rm ...".into()),
            }
        }
        "watch" => {
            let (pos, opts) = flags(args, &["events", "prefix", "suffix"])?;
            let t = pos.first().ok_or("usage: fsc watch [--events put,delete,get] [--prefix P] [--suffix S] ALIAS[/BUCKET]")?;
            let (c, bucket, _) = remote(t)?;
            let mut q: Vec<(&str, String)> = Vec::new();
            for e in val(&opts, "events").unwrap_or("put,delete,get").split(',') {
                q.push((
                    "events",
                    match e.trim() {
                        "put" => "s3:ObjectCreated:*".to_string(),
                        "delete" => "s3:ObjectRemoved:*".to_string(),
                        "get" => "s3:ObjectAccessed:*".to_string(),
                        other => other.to_string(),
                    },
                ));
            }
            for k in ["prefix", "suffix"] {
                if let Some(v) = val(&opts, k) {
                    q.push((k, v.to_string()));
                }
            }
            let qr: Vec<(&str, &str)> = q.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let r = c.call("GET", &bucket, "", &qr, &[], Body::Empty)?;
            let reader = std::io::BufReader::new(r.into_reader());
            for line in std::io::BufRead::lines(reader) {
                let line = line.map_err(|e| e.to_string())?;
                if line.trim().is_empty() {
                    continue;
                }
                let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
                for rec in v["Records"].as_array().into_iter().flatten() {
                    out(
                        rec.clone(),
                        format!(
                            "[{}] {} {}/{} {}",
                            rec["eventTime"].as_str().unwrap_or(""),
                            rec["eventName"].as_str().unwrap_or(""),
                            rec["s3"]["bucket"]["name"].as_str().unwrap_or(""),
                            rec["s3"]["object"]["key"].as_str().unwrap_or(""),
                            rec["s3"]["object"]["size"]
                                .as_u64()
                                .map(size)
                                .unwrap_or_default(),
                        ),
                    );
                    let _ = std::io::Write::flush(&mut std::io::stdout());
                }
            }
        }
        "ping" => {
            let t = args.first().ok_or("usage: fsc ping ALIAS")?;
            let alias = t.split('/').next().unwrap_or(t);
            let c = client(alias)?;
            let start = std::time::Instant::now();
            let live = c.probe("/minio/health/live")?;
            let ready = c.probe("/minio/health/ready")?;
            let ms = start.elapsed().as_millis();
            out(
                json!({"alias": alias, "live": live == 200, "ready": ready == 200, "ms": ms}),
                format!(
                    "{alias}: live={} ready={} ({ms} ms)",
                    live == 200,
                    ready == 200
                ),
            );
        }
        _ => return Ok(None),
    }
    Ok(Some(()))
}

pub(crate) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn iso_after(secs: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let d = fs_client::sign::amz_date(now + secs);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &d[..4],
        &d[4..6],
        &d[6..8],
        &d[9..11],
        &d[11..13],
        &d[13..15]
    )
}

fn same_json(a: &str, b: &str) -> bool {
    match (
        serde_json::from_str::<Value>(a),
        serde_json::from_str::<Value>(b),
    ) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// mc's canned anonymous policies.
fn anonymous_policy(bucket: &str, prefix: &str, perm: &str) -> Result<String, String> {
    let res = format!("arn:aws:s3:::{bucket}/{prefix}*");
    let bucket_arn = format!("arn:aws:s3:::{bucket}");
    let (bucket_actions, object_actions): (Vec<&str>, Vec<&str>) = match perm {
        "download" => (
            vec!["s3:GetBucketLocation", "s3:ListBucket"],
            vec!["s3:GetObject"],
        ),
        "upload" => (
            vec!["s3:GetBucketLocation", "s3:ListBucketMultipartUploads"],
            vec![
                "s3:AbortMultipartUpload",
                "s3:DeleteObject",
                "s3:ListMultipartUploadParts",
                "s3:PutObject",
            ],
        ),
        "public" => (
            vec![
                "s3:GetBucketLocation",
                "s3:ListBucket",
                "s3:ListBucketMultipartUploads",
            ],
            vec![
                "s3:AbortMultipartUpload",
                "s3:DeleteObject",
                "s3:GetObject",
                "s3:ListMultipartUploadParts",
                "s3:PutObject",
            ],
        ),
        _ => return Err("permission must be none, download, upload or public".into()),
    };
    // For a prefix, listing is allowed for that prefix only (as mc does):
    // an unconditioned ListBucket would let anyone list the whole bucket.
    let mut statements = Vec::new();
    let listed = !prefix.is_empty() && bucket_actions.contains(&"s3:ListBucket");
    let bucket_actions: Vec<&str> = if listed {
        bucket_actions
            .into_iter()
            .filter(|a| *a != "s3:ListBucket")
            .collect()
    } else {
        bucket_actions
    };
    statements.push(json!({"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": bucket_actions, "Resource": [&bucket_arn]}));
    if listed {
        statements.push(json!({"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["s3:ListBucket"], "Resource": [&bucket_arn],
            "Condition": {"StringEquals": {"s3:prefix": [prefix]}}}));
    }
    statements.push(json!({"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": object_actions, "Resource": [res]}));
    Ok(json!({"Version": "2012-10-17", "Statement": statements}).to_string())
}

/// Deletes everything under `prefix` (all versions with `versions`).
fn remove_all(c: &Client, bucket: &str, prefix: &str, versions: bool) -> Result<u64, String> {
    let entries: Vec<(String, Option<String>)> = if versions {
        c.list_versions(bucket, prefix)?
            .into_iter()
            .map(|e| (e.key, e.version_id))
            .collect()
    } else {
        c.list(bucket, prefix, true)?
            .into_iter()
            .filter(|e| !e.prefix)
            .map(|e| (e.key, None))
            .collect()
    };
    let mut n = 0u64;
    for chunk in entries.chunks(1000) {
        let mut doc = String::from("<Delete><Quiet>true</Quiet>");
        for (k, v) in chunk {
            doc.push_str(&format!("<Object><Key>{}</Key>", xml_escape(k)));
            if let Some(v) = v {
                doc.push_str(&format!("<VersionId>{v}</VersionId>"));
            }
            doc.push_str("</Object>");
        }
        doc.push_str("</Delete>");
        use base64::Engine;
        let md5 = base64::engine::general_purpose::STANDARD
            .encode(<md5::Md5 as md5::Digest>::digest(doc.as_bytes()));
        let xml = c.text(
            "POST",
            bucket,
            "",
            &[("delete", "")],
            &[("content-md5", md5)],
            Body::Bytes(doc.into_bytes()),
        )?;
        if xml.contains("<Error>") {
            return Err(format!(
                "some objects could not be removed: {}",
                fs_client::tag(&xml, "Message").unwrap_or_default()
            ));
        }
        n += chunk.len() as u64;
    }
    Ok(n)
}

#[allow(clippy::too_many_arguments)]
fn copy_one(
    src: &Target,
    src_text: &str,
    dst: &Target,
    dst_is_dir: bool,
    recursive: bool,
    extra: &[(&str, String)],
    remove_source: bool,
    out: &dyn Fn(Value, String),
) -> Result<(), String> {
    let report = |s: &str, d: &str| {
        out(
            json!({"status": "success", "source": s, "target": d}),
            format!("`{s}` -> `{d}`"),
        )
    };
    match (src, dst) {
        (Target::Local(p), Target::Remote { alias, bucket, key }) => {
            let c = client(alias)?;
            if p.is_dir() {
                if !recursive {
                    return Err(format!("{}: is a directory (use --recursive)", p.display()));
                }
                for (rel, file) in walk(p)? {
                    let k = join_key(key, &rel);
                    upload(&c, bucket, &k, &file, extra)?;
                    report(
                        &file.display().to_string(),
                        &format!("{alias}/{bucket}/{k}"),
                    );
                    if remove_source {
                        let _ = std::fs::remove_file(&file);
                    }
                }
            } else {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let k = if key.is_empty() || dst_is_dir || key.ends_with('/') {
                    join_key(key, &name)
                } else {
                    key.clone()
                };
                upload(&c, bucket, &k, p, extra)?;
                report(src_text, &format!("{alias}/{bucket}/{k}"));
                if remove_source {
                    std::fs::remove_file(p).map_err(|e| e.to_string())?;
                }
            }
        }
        (Target::Remote { alias, bucket, key }, Target::Local(p)) => {
            let c = client(alias)?;
            if recursive {
                for e in c.list(bucket, key, true)?.into_iter().filter(|e| !e.prefix) {
                    let rel = e
                        .key
                        .strip_prefix(key.as_str())
                        .unwrap_or(&e.key)
                        .trim_start_matches('/');
                    let file = p.join(rel);
                    download(&c, bucket, &e.key, &file, None)?;
                    report(
                        &format!("{alias}/{bucket}/{}", e.key),
                        &file.display().to_string(),
                    );
                    if remove_source {
                        c.call("DELETE", bucket, &e.key, &[], &[], Body::Empty)?;
                    }
                }
            } else {
                let file = if p.is_dir() || dst_is_dir {
                    p.join(base_name(key))
                } else {
                    p.clone()
                };
                download(&c, bucket, key, &file, None)?;
                report(src_text, &file.display().to_string());
                if remove_source {
                    c.call("DELETE", bucket, key, &[], &[], Body::Empty)?;
                }
            }
        }
        (
            Target::Remote {
                alias: sa,
                bucket: sb,
                key: sk,
            },
            Target::Remote {
                alias: da,
                bucket: db,
                key: dk,
            },
        ) => {
            let (sc, dc) = (client(sa)?, client(da)?);
            let items: Vec<(String, u64)> = if recursive {
                sc.list(sb, sk, true)?
                    .into_iter()
                    .filter(|e| !e.prefix)
                    .map(|e| (e.key, e.size))
                    .collect()
            } else {
                let r = sc.call("HEAD", sb, sk, &[], &[], Body::Empty)?;
                vec![(
                    sk.clone(),
                    r.header("content-length")
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0),
                )]
            };
            for (k, sz) in items {
                let target_key = if recursive {
                    join_key(
                        dk,
                        k.strip_prefix(sk.as_str())
                            .unwrap_or(&k)
                            .trim_start_matches('/'),
                    )
                } else if dk.is_empty() || dst_is_dir || dk.ends_with('/') {
                    join_key(dk, base_name(&k))
                } else {
                    dk.clone()
                };
                copy_remote((&sc, sa, sb, &k), (&dc, da, db, &target_key), sz)?;
                report(
                    &format!("{sa}/{sb}/{k}"),
                    &format!("{da}/{db}/{target_key}"),
                );
                if remove_source {
                    sc.call("DELETE", sb, &k, &[], &[], Body::Empty)?;
                }
            }
        }
        (Target::Local(_), Target::Local(_)) => {
            return Err("both source and target are local paths; use cp(1)".into());
        }
    }
    Ok(())
}

fn mirror(
    src: &str,
    dst: &str,
    overwrite: bool,
    remove: bool,
    dry: bool,
    out: &dyn Fn(Value, String),
) -> Result<(), String> {
    // Source listing: relative name -> (size, etag or None).
    let (st, dt) = (target(src), target(dst));
    let list = |t: &Target| -> Result<Vec<(String, u64, Option<String>)>, String> {
        Ok(match t {
            Target::Local(p) => {
                if !p.exists() {
                    return Ok(Vec::new());
                }
                walk(p)?
                    .into_iter()
                    .map(|(rel, f)| {
                        (
                            rel,
                            std::fs::metadata(f).map(|m| m.len()).unwrap_or(0),
                            None,
                        )
                    })
                    .collect()
            }
            Target::Remote { alias, bucket, key } => {
                let base = if key.is_empty() || key.ends_with('/') {
                    key.clone()
                } else {
                    format!("{key}/")
                };
                client(alias)?
                    .list(bucket, &base, true)?
                    .into_iter()
                    .filter(|e| !e.prefix)
                    .map(|e| (e.key[base.len()..].to_string(), e.size, Some(e.etag)))
                    .collect()
            }
        })
    };
    let s = list(&st)?;
    let d = list(&dt)?;
    let dmap: std::collections::BTreeMap<&str, (u64, &Option<String>)> =
        d.iter().map(|(k, sz, e)| (k.as_str(), (*sz, e))).collect();
    let (mut copied, mut removed) = (0u64, 0u64);
    for (rel, sz, etag) in &s {
        let need = match dmap.get(rel.as_str()) {
            None => true,
            Some((dsz, detag)) => {
                overwrite && (dsz != sz || (etag.is_some() && detag.is_some() && etag != *detag))
            }
        };
        if !need {
            continue;
        }
        let join = |t: &str| {
            if t.ends_with('/') {
                format!("{t}{rel}")
            } else {
                format!("{t}/{rel}")
            }
        };
        let (from, to) = (join(src), join(dst));
        if dry {
            out(
                json!({"source": from, "target": to, "dryRun": true}),
                format!("`{from}` -> `{to}` (dry run)"),
            );
        } else {
            copy_one(
                &target(&from),
                &from,
                &target(&to),
                false,
                false,
                &[],
                false,
                out,
            )?;
        }
        copied += 1;
    }
    if remove {
        let srcs: std::collections::BTreeSet<&str> = s.iter().map(|(k, ..)| k.as_str()).collect();
        for (rel, ..) in &d {
            if srcs.contains(rel.as_str()) {
                continue;
            }
            let path = if dst.ends_with('/') {
                format!("{dst}{rel}")
            } else {
                format!("{dst}/{rel}")
            };
            if !dry {
                match target(&path) {
                    Target::Remote { alias, bucket, key } => {
                        client(&alias)?.call("DELETE", &bucket, &key, &[], &[], Body::Empty)?;
                    }
                    Target::Local(p) => {
                        std::fs::remove_file(&p).map_err(|e| format!("{}: {e}", p.display()))?
                    }
                }
            }
            out(
                json!({"removed": path, "dryRun": dry}),
                format!("Removed `{path}`{}", if dry { " (dry run)" } else { "" }),
            );
            removed += 1;
        }
    }
    out(
        json!({"status": "success", "copied": copied, "removed": removed}),
        format!("Mirrored: {copied} copied, {removed} removed."),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_durations() {
        assert_eq!(size(0), "0B");
        assert_eq!(size(1536), "1.5KiB");
        assert_eq!(size(5 * 1024 * 1024 * 1024), "5.0GiB");
        assert_eq!(duration_secs("7d").expect("d"), 604_800);
        assert_eq!(duration_secs("90").expect("s"), 90);
        assert!(duration_secs("3w").is_err());
        assert_eq!(parse_size("1GiB").expect("gib"), 1 << 30);
        assert_eq!(parse_size("1.5k").expect("k"), 1500);
        assert_eq!(parse_size("42").expect("b"), 42);
        assert!(parse_size("3x").is_err());
        assert_eq!(
            when("2026-11-25T18:03:09.826Z"),
            "[2026-11-25 18:03:09 UTC]"
        );
        assert!(
            anonymous_policy("b", "", "download")
                .expect("policy")
                .contains("s3:GetObject")
        );
    }
}

#[cfg(test)]
mod mc_compat_tests {
    use super::{anonymous_policy, flags};
    use serde_json::Value;

    #[test]
    fn mc_flag_forms() {
        let (pos, opts) = flags(&["-r", "--force", "--expire-days=7", "m/b"], &[]).expect("flags");
        assert_eq!(pos, ["m/b"]);
        assert_eq!(
            opts,
            [("r", "true"), ("force", "true"), ("expire-days", "7")]
        );
        // `-` alone (stdin) stays an argument.
        let (pos, _) = flags(&["-", "m/b/k"], &[]).expect("stdin");
        assert_eq!(pos, ["-", "m/b/k"]);
    }

    /// A prefix's anonymous policy lets anyone list that prefix only.
    #[test]
    fn anonymous_prefix_listing_is_conditioned() {
        let doc: Value =
            serde_json::from_str(&anonymous_policy("b", "pub", "download").expect("policy"))
                .expect("json");
        let st = doc["Statement"].as_array().expect("statements");
        let unconditioned_list = st.iter().any(|s| {
            s.get("Condition").is_none()
                && s["Action"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|x| x == "s3:ListBucket"))
        });
        assert!(!unconditioned_list, "{doc}");
        assert!(
            st.iter()
                .any(|s| s["Condition"]["StringEquals"]["s3:prefix"][0] == "pub"),
            "{doc}"
        );
        // A whole bucket's download policy lists the whole bucket.
        let doc = anonymous_policy("b", "", "download").expect("policy");
        assert!(!doc.contains("Condition"), "{doc}");
    }
}
