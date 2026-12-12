//! Importing a MinIO IAM export (`mc admin cluster iam export`, a zip of
//! JSON files under `iam-assets/`): policies, users, groups, policy
//! mappings and service accounts are recreated through the admin API, so
//! Flashscribe validates each one as if it were created by hand.
//!
//! STS/LDAP mappings have no counterpart and are reported as skipped.

use std::collections::BTreeMap;
use std::io::Read;

use serde_json::{Value, json};

/// Whether `data` is a zip archive.
pub fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06")
}

/// The files of a zip archive (stored and deflated entries).
pub fn unzip(data: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let u16_at = |i: usize| -> Result<usize, String> {
        data.get(i..i + 2)
            .map(|b| usize::from(u16::from_le_bytes([b[0], b[1]])))
            .ok_or_else(|| "truncated zip".to_string())
    };
    let u32_at = |i: usize| -> Result<usize, String> {
        data.get(i..i + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .ok_or_else(|| "truncated zip".to_string())
    };
    // End of central directory: the last "PK\x05\x06" (a comment may follow).
    let eocd = (0..data.len().saturating_sub(21))
        .rev()
        .find(|&i| data[i..].starts_with(b"PK\x05\x06"))
        .ok_or("not a zip file (no central directory)")?;
    let entries = u16_at(eocd + 10)?;
    let mut at = u32_at(eocd + 16)?;
    let mut out = BTreeMap::new();
    for _ in 0..entries {
        if !data.get(at..).is_some_and(|d| d.starts_with(b"PK\x01\x02")) {
            return Err("corrupt zip central directory".into());
        }
        let method = u16_at(at + 10)?;
        let csize = u32_at(at + 20)?;
        let usize_ = u32_at(at + 24)?;
        let (nlen, xlen, clen) = (u16_at(at + 28)?, u16_at(at + 30)?, u16_at(at + 32)?);
        let local = u32_at(at + 42)?;
        let name = String::from_utf8_lossy(
            data.get(at + 46..at + 46 + nlen)
                .ok_or("truncated zip entry name")?,
        )
        .into_owned();
        at += 46 + nlen + xlen + clen;
        if name.ends_with('/') {
            continue;
        }
        if !data
            .get(local..)
            .is_some_and(|d| d.starts_with(b"PK\x03\x04"))
        {
            return Err(format!("corrupt zip entry {name}"));
        }
        let start = local + 30 + u16_at(local + 26)? + u16_at(local + 28)?;
        let raw = data
            .get(start..start + csize)
            .ok_or_else(|| format!("truncated zip entry {name}"))?;
        let content = match method {
            0 => raw.to_vec(),
            8 => {
                let mut v = Vec::with_capacity(usize_);
                flate2::read::DeflateDecoder::new(raw)
                    .take(64 << 20)
                    .read_to_end(&mut v)
                    .map_err(|e| format!("{name}: {e}"))?;
                v
            }
            m => return Err(format!("{name}: unsupported zip compression method {m}")),
        };
        out.insert(name, content);
    }
    Ok(out)
}

/// One admin API call to make.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub op: &'static str,
    pub body: Value,
}

/// What an import does: the calls, in order, and what was skipped.
#[derive(Debug, Default)]
pub struct Plan {
    pub calls: Vec<Call>,
    pub skipped: Vec<String>,
}

/// MinIO's built-in policies; Flashscribe has its own with the same names.
const BUILTIN: &[&str] = &[
    "readwrite",
    "readonly",
    "writeonly",
    "diagnostics",
    "consoleAdmin",
];

fn file(files: &BTreeMap<String, Vec<u8>>, name: &str) -> Result<Option<Value>, String> {
    let Some((path, data)) = files
        .iter()
        .find(|(k, _)| k.rsplit('/').next() == Some(name))
    else {
        return Ok(None);
    };
    if data.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice(data)
        .map(Some)
        .map_err(|e| format!("{path}: {e}"))
}

fn policies_of(v: &Value) -> Vec<String> {
    v["policy"]
        .as_str()
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

/// Seconds since the epoch of an RFC 3339 time (`None` for MinIO's zero
/// times, meaning "no expiry").
fn unix_ms(s: &str) -> Option<u64> {
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    if y <= 1970 {
        return None;
    }
    let t: Vec<i64> = time
        .trim_end_matches('Z')
        .split(['+', '.'])
        .next()?
        .split(':')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    let [hh, mm, ss] = t[..] else { return None };
    // Days from civil (proleptic Gregorian).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1000).ok()
}

/// The calls that recreate a MinIO export's identities.
pub fn plan(files: &BTreeMap<String, Vec<u8>>) -> Result<Plan, String> {
    let mut p = Plan::default();
    let obj = |v: Option<Value>| -> Vec<(String, Value)> {
        v.and_then(|v| v.as_object().cloned())
            .map(|m| m.into_iter().collect())
            .unwrap_or_default()
    };
    let found = [
        "policies.json",
        "users.json",
        "groups.json",
        "svcaccts.json",
    ]
    .iter()
    .any(|n| files.keys().any(|k| k.rsplit('/').next() == Some(n)));
    if !found {
        return Err("not a MinIO IAM export (no iam-assets/*.json)".into());
    }
    for (name, doc) in obj(file(files, "policies.json")?) {
        if BUILTIN.contains(&name.as_str()) {
            continue;
        }
        p.calls.push(Call {
            op: "policy/add",
            body: json!({"name": name, "policy": doc}),
        });
    }
    let user_map: BTreeMap<String, Vec<String>> = obj(file(files, "user_mappings.json")?)
        .into_iter()
        .map(|(k, v)| (k, policies_of(&v)))
        .collect();
    for (ak, u) in obj(file(files, "users.json")?) {
        let Some(sk) = u["secretKey"].as_str().filter(|s| !s.is_empty()) else {
            p.skipped
                .push(format!("user {ak}: no secret key in the export"));
            continue;
        };
        let mut policies = policies_of(&u);
        for x in user_map.get(&ak).into_iter().flatten() {
            if !policies.contains(x) {
                policies.push(x.clone());
            }
        }
        p.calls.push(Call {
            op: "user/add",
            body: json!({"accessKey": ak, "secretKey": sk}),
        });
        if !policies.is_empty() {
            p.calls.push(Call {
                op: "policy/attach",
                body: json!({"user": ak, "policies": policies}),
            });
        }
        if u["status"].as_str() == Some("disabled") {
            p.calls.push(Call {
                op: "user/status",
                body: json!({"accessKey": ak, "status": "disabled"}),
            });
        }
    }
    let group_map: BTreeMap<String, Vec<String>> = obj(file(files, "group_mappings.json")?)
        .into_iter()
        .map(|(k, v)| (k, policies_of(&v)))
        .collect();
    for (name, g) in obj(file(files, "groups.json")?) {
        let name = g["name"].as_str().map_or(name, str::to_string);
        let members: Vec<Value> = g["members"].as_array().cloned().unwrap_or_default();
        p.calls.push(Call {
            op: "group/add",
            body: json!({"group": name, "members": members}),
        });
        let mut policies = policies_of(&g);
        for x in group_map.get(&name).into_iter().flatten() {
            if !policies.contains(x) {
                policies.push(x.clone());
            }
        }
        if !policies.is_empty() {
            p.calls.push(Call {
                op: "policy/attach",
                body: json!({"group": name, "policies": policies}),
            });
        }
        if g["status"].as_str() == Some("disabled") {
            p.calls.push(Call {
                op: "group/status",
                body: json!({"group": name, "status": "disabled"}),
            });
        }
    }
    for (ak, s) in obj(file(files, "svcaccts.json")?) {
        let ak = s["accessKey"].as_str().map_or(ak, str::to_string);
        let (Some(parent), Some(sk)) = (
            s["parent"].as_str().filter(|x| !x.is_empty()),
            s["secretKey"].as_str().filter(|x| !x.is_empty()),
        ) else {
            p.skipped
                .push(format!("service account {ak}: no parent or secret key"));
            continue;
        };
        let mut body = json!({"accessKey": ak, "secretKey": sk, "parent": parent});
        match &s["sessionPolicy"] {
            Value::Object(o) if !o.is_empty() => body["policy"] = s["sessionPolicy"].clone(),
            Value::String(x) if !x.is_empty() && x != "null" => body["policy"] = x.clone().into(),
            _ => {}
        }
        for (from, to) in [("name", "name"), ("description", "description")] {
            if let Some(v) = s[from].as_str().filter(|x| !x.is_empty()) {
                body[to] = v.into();
            }
        }
        if let Some(ms) = s["expiration"].as_str().and_then(unix_ms) {
            body["expiresMs"] = ms.into();
        }
        p.calls.push(Call {
            op: "svcacct/add",
            body,
        });
    }
    for f in ["stsuser_mappings.json", "stsgroup_mappings.json"] {
        let n = obj(file(files, f)?).len();
        if n > 0 {
            p.skipped.push(format!(
                "{n} STS/LDAP mapping(s) in {f}: no external identity provider here"
            ));
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    /// A zip with deflated entries (as `mc` writes them).
    fn zip(files: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, content) in files {
            let mut enc =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(content.as_bytes()).expect("deflate");
            let data = enc.finish().expect("deflate");
            let offset = out.len() as u32;
            let le16 = |v: usize| (v as u16).to_le_bytes();
            let le32 = |v: usize| (v as u32).to_le_bytes();
            out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00");
            out.extend_from_slice(&[0; 4]); // crc (not checked)
            out.extend_from_slice(&le32(data.len()));
            out.extend_from_slice(&le32(content.len()));
            out.extend_from_slice(&le16(name.len()));
            out.extend_from_slice(&le16(0));
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data);
            central
                .extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00");
            central.extend_from_slice(&[0; 4]);
            central.extend_from_slice(&le32(data.len()));
            central.extend_from_slice(&le32(content.len()));
            central.extend_from_slice(&le16(name.len()));
            central.extend_from_slice(&[0; 12]); // extra, comment, disk, attrs
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_at = out.len();
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00");
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&(cd_at as u32).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    #[test]
    fn translates_an_export() {
        let data = zip(&[
            (
                "iam-assets/policies.json",
                r#"{"readwrite":{"Version":"2012-10-17"},"app":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::app/*"]}]}}"#,
            ),
            (
                "iam-assets/users.json",
                r#"{"alice":{"secretKey":"alice-secret","status":"enabled"},"bob":{"secretKey":"bob-secret1","status":"disabled"}}"#,
            ),
            (
                "iam-assets/user_mappings.json",
                r#"{"alice":{"policy":"app,readonly","updatedAt":"2025-01-01T00:00:00Z"}}"#,
            ),
            (
                "iam-assets/groups.json",
                r#"{"devs":{"name":"devs","status":"enabled","members":["alice"],"policy":"app"}}"#,
            ),
            (
                "iam-assets/svcaccts.json",
                r#"{"svc1":{"parent":"alice","accessKey":"svc1","secretKey":"svc1-secret","sessionPolicy":null,"status":"on","name":"ci","description":"","expiration":"1970-01-01T00:00:00Z"}}"#,
            ),
            (
                "iam-assets/stsuser_mappings.json",
                r#"{"cn=x":{"policy":"app"}}"#,
            ),
        ]);
        assert!(is_zip(&data));
        let files = unzip(&data).expect("unzip");
        assert_eq!(files.len(), 6);
        let p = plan(&files).expect("plan");
        let ops: Vec<&str> = p.calls.iter().map(|c| c.op).collect();
        assert_eq!(
            ops,
            [
                "policy/add",
                "user/add",
                "policy/attach",
                "user/add",
                "user/status",
                "group/add",
                "policy/attach",
                "svcacct/add"
            ]
        );
        assert_eq!(
            p.calls[0].body["name"], "app",
            "built-ins are not re-created"
        );
        assert_eq!(p.calls[2].body["policies"], json!(["app", "readonly"]));
        assert!(p.calls[7].body.get("expiresMs").is_none());
        assert_eq!(p.calls[7].body["name"], "ci");
        assert_eq!(p.skipped.len(), 1);
    }

    #[test]
    fn times() {
        assert_eq!(unix_ms("1970-01-01T00:00:00Z"), None);
        assert_eq!(unix_ms("2026-01-02T03:04:05Z"), Some(1_767_323_045_000));
        assert_eq!(
            unix_ms("2026-01-02T03:04:05.123456789Z"),
            Some(1_767_323_045_000)
        );
    }
}
