//! Temporary credentials and external identities:
//!
//! - `fsc sts assume-role ALIAS [--duration S] [--policy FILE] [--save NEW]`
//! - `fsc sts web-identity URL TOKEN [--duration S] [--ca FILE] [--save NEW]`
//! - `fsc sts ldap URL USERNAME PASSWORD [--duration S] [--ca FILE] [--save NEW]`
//! - `fsc sts certificate URL --cert FILE --key FILE [--ca FILE] [--duration S] [--save NEW]`
//! - `fsc idp info ALIAS`, `fsc idp ldap policy attach|detach ALIAS POLICY... --user DN|--group DN`,
//!   `fsc idp ldap policy ls ALIAS`
//! - `fsc admin sts ls ALIAS`, `fsc admin sts revoke ALIAS ACCESSKEY`
//!
//! `--save NEW` stores the credentials as alias `NEW` (with the session token).

use std::time::{SystemTime, UNIX_EPOCH};

use fs_client::sign;
use serde_json::{Value, json};

use crate::{Alias, admin, alias, load_config, print, save_config, strs};

/// Flags after the positional arguments: `--name value` pairs.
fn flags<'a>(rest: &[&'a str]) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut out = Vec::new();
    let mut it = rest.iter();
    while let Some(f) = it.next() {
        if !f.starts_with("--") {
            return Err(format!("unexpected argument {f}"));
        }
        let (name, v) = match f.split_once('=') {
            Some((n, v)) => (n, v),
            None => (*f, *it.next().ok_or_else(|| format!("{f} needs a value"))?),
        };
        out.push((name, v));
    }
    Ok(out)
}

fn flag<'a>(fl: &[(&'a str, &'a str)], name: &str) -> Option<&'a str> {
    fl.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{tag}>"))? + start;
    Some(&xml[start..end])
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn form(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                sign::uri_encode(k, true),
                sign::uri_encode(v, true)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Calls an STS action; the credentials it returns. With `signer`, the
/// request is signed with those keys (`AssumeRole`).
fn call(
    agent: &ureq::Agent,
    url: &str,
    fields: &[(&str, &str)],
    signer: Option<&Alias>,
) -> Result<Value, String> {
    let url = url.trim_end_matches('/');
    let body = form(fields);
    let mut req = agent
        .post(&format!("{url}/"))
        .set("content-type", "application/x-www-form-urlencoded");
    if let Some(a) = signer {
        let host = url.split_once("://").map_or(url, |(_, h)| h);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut extra = vec![(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        if let Some(t) = &a.session_token {
            extra.push(("x-amz-security-token".into(), t.clone()));
        }
        for (k, v) in sign::sign_service(
            "sts",
            "POST",
            host,
            "/",
            &[],
            &extra,
            body.as_bytes(),
            &a.access_key,
            &a.secret_key,
            "us-east-1",
            now,
        ) {
            if k != "host" && k != "content-type" {
                req = req.set(&k, &v);
            }
        }
    }
    let text = match req.send_string(&body) {
        Ok(r) => r.into_string().map_err(|e| e.to_string())?,
        Err(ureq::Error::Status(code, r)) => {
            let t = r.into_string().unwrap_or_default();
            let msg = element(&t, "Message").map_or_else(|| t.clone(), unescape);
            let c = element(&t, "Code").unwrap_or("error");
            return Err(format!("{c} ({code}): {msg}"));
        }
        Err(e) => return Err(format!("{url}: {e}")),
    };
    let get = |t: &str| {
        element(&text, t)
            .map(unescape)
            .ok_or_else(|| format!("the answer has no {t}"))
    };
    Ok(json!({
        "accessKey": get("AccessKeyId")?,
        "secretKey": get("SecretAccessKey")?,
        "sessionToken": get("SessionToken")?,
        "expiration": get("Expiration")?,
    }))
}

fn show(json_out: bool, v: &Value, url: &str, save: Option<&str>) -> Result<(), String> {
    if let Some(name) = save {
        let mut cfg = load_config();
        let mut entry = json!({
            "url": url, "accessKey": v["accessKey"], "secretKey": v["secretKey"],
            "sessionToken": v["sessionToken"], "api": "s3v4", "path": "auto",
        });
        if let Ok(a) = std::env::var("FSC_CA_FILE") {
            entry["caFile"] = json!(a);
        }
        cfg["aliases"][name] = entry;
        save_config(&cfg)?;
    }
    print(json_out, v, |v| {
        let mut t = format!(
            "AccessKey    : {}\nSecretKey    : {}\nSessionToken : {}\nExpiration   : {}",
            v["accessKey"].as_str().unwrap_or_default(),
            v["secretKey"].as_str().unwrap_or_default(),
            v["sessionToken"].as_str().unwrap_or_default(),
            v["expiration"].as_str().unwrap_or_default(),
        );
        if let Some(n) = save {
            t.push_str(&format!("\nSaved as alias `{n}`."));
        }
        t
    });
    Ok(())
}

fn ca_agent(fl: &[(&str, &str)], client: Option<(&[u8], &[u8])>) -> Result<ureq::Agent, String> {
    let ca = match flag(fl, "--ca")
        .map(str::to_string)
        .or_else(|| std::env::var("FSC_CA_FILE").ok())
    {
        Some(p) => Some(read(&p)?),
        None => None,
    };
    fs_client::agent_tls(ca.as_deref(), client)
}

/// Runs a command, if it is one of these.
pub fn run(words: &[&str], json_out: bool) -> Result<Option<()>, String> {
    let ok = |msg: String| print(json_out, &json!({"status": "success"}), |_| msg);
    match words {
        ["sts", "assume-role", name, rest @ ..] => {
            let fl = flags(rest)?;
            let a = alias(name)?;
            let policy = match flag(&fl, "--policy") {
                Some(p) => Some(String::from_utf8_lossy(&read(p)?).into_owned()),
                None => None,
            };
            let mut fields = vec![("Action", "AssumeRole"), ("Version", "2011-06-15")];
            if let Some(d) = flag(&fl, "--duration") {
                fields.push(("DurationSeconds", d));
            }
            if let Some(p) = &policy {
                fields.push(("Policy", p));
            }
            let v = call(&crate::agent(&a)?, &a.url, &fields, Some(&a))?;
            show(json_out, &v, &a.url, flag(&fl, "--save"))?;
        }
        ["sts", "web-identity", url, token, rest @ ..] => {
            let fl = flags(rest)?;
            let mut fields = vec![
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("WebIdentityToken", *token),
            ];
            if let Some(d) = flag(&fl, "--duration") {
                fields.push(("DurationSeconds", d));
            }
            let v = call(&ca_agent(&fl, None)?, url, &fields, None)?;
            show(json_out, &v, url, flag(&fl, "--save"))?;
        }
        ["sts", "ldap", url, user, pass, rest @ ..] => {
            let fl = flags(rest)?;
            let mut fields = vec![
                ("Action", "AssumeRoleWithLDAPIdentity"),
                ("Version", "2011-06-15"),
                ("LDAPUsername", *user),
                ("LDAPPassword", *pass),
            ];
            if let Some(d) = flag(&fl, "--duration") {
                fields.push(("DurationSeconds", d));
            }
            let v = call(&ca_agent(&fl, None)?, url, &fields, None)?;
            show(json_out, &v, url, flag(&fl, "--save"))?;
        }
        ["sts", "certificate", url, rest @ ..] => {
            let fl = flags(rest)?;
            let cert = read(flag(&fl, "--cert").ok_or("--cert FILE is required")?)?;
            let key = read(flag(&fl, "--key").ok_or("--key FILE is required")?)?;
            let mut fields = vec![
                ("Action", "AssumeRoleWithCertificate"),
                ("Version", "2011-06-15"),
            ];
            if let Some(d) = flag(&fl, "--duration") {
                fields.push(("DurationSeconds", d));
            }
            let v = call(&ca_agent(&fl, Some((&cert, &key)))?, url, &fields, None)?;
            show(json_out, &v, url, flag(&fl, "--save"))?;
        }
        ["idp", "info", name] => {
            let v = admin(&alias(name)?, "GET", "idp/info", &[], None)?;
            print(json_out, &v, |v| {
                let s = |k: &str| v[k].as_str().unwrap_or("not configured").to_string();
                format!(
                    "OpenID Connect : {}\nLDAP           : {}\nOPA            : {}",
                    s("openid"),
                    s("ldap"),
                    s("opa")
                )
            });
        }
        [
            "idp",
            "ldap",
            "policy",
            op @ ("attach" | "detach"),
            name,
            rest @ ..,
        ] => {
            let (policies, fl): (Vec<&str>, Vec<&str>) = {
                let i = rest
                    .iter()
                    .position(|w| w.starts_with("--"))
                    .unwrap_or(rest.len());
                (rest[..i].to_vec(), rest[i..].to_vec())
            };
            let fl = flags(&fl)?;
            if policies.is_empty() {
                return Err("name at least one policy".into());
            }
            let mut body = json!({ "policies": policies });
            match (flag(&fl, "--user"), flag(&fl, "--group")) {
                (Some(u), None) => body["user"] = json!(u),
                (None, Some(g)) => body["group"] = json!(g),
                _ => return Err("give --user DN or --group DN".into()),
            }
            admin(
                &alias(name)?,
                "POST",
                &format!("idp/ldap/policy/{op}"),
                &[],
                Some(&body),
            )?;
            ok(format!(
                "Policies {}ed.",
                if *op == "attach" { "attach" } else { "detach" }
            ));
        }
        ["idp", "ldap", "policy", "list" | "ls", name] => {
            let v = admin(&alias(name)?, "GET", "idp/ldap/policy/list", &[], None)?;
            print(json_out, &v, |v| {
                v["mappings"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|m| {
                                format!(
                                    "{} {}: {}",
                                    m["kind"].as_str().unwrap_or_default(),
                                    m["dn"].as_str().unwrap_or_default(),
                                    strs(&m["policies"]).join(", ")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            });
        }
        ["admin", "sts", "list" | "ls", name] => {
            let v = admin(&alias(name)?, "GET", "sts/list", &[], None)?;
            print(json_out, &v, |v| {
                v["credentials"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|c| {
                                let s = |k: &str| c[k].as_str().unwrap_or_default().to_string();
                                format!(
                                    "{}  {}  {}  expires {}",
                                    s("accessKey"),
                                    s("provider"),
                                    if s("parent").is_empty() {
                                        s("subject")
                                    } else {
                                        s("parent")
                                    },
                                    s("expires")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            });
        }
        ["admin", "sts", "revoke", name, ak] => {
            admin(
                &alias(name)?,
                "POST",
                "sts/revoke",
                &[],
                Some(&json!({ "accessKey": ak })),
            )?;
            ok(format!("Revoked {ak}."));
        }
        _ => return Ok(None),
    }
    Ok(Some(()))
}
