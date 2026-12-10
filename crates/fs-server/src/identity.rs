//! External identities from the environment (MinIO's variable names work
//! too): an OpenID Connect provider, an LDAP directory, TLS client
//! certificates, and an Open Policy Agent deciding access.

use std::sync::Arc;

use fs_core_io::Clock;
use fs_s3::auth::ClientCert;
use fs_s3::ldap::{Ldap, LdapConfig};
use fs_s3::oidc::{Oidc, OidcConfig};
use fs_s3::opa::Opa;

use crate::env;

fn on(names: &[&str]) -> bool {
    env(names).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1"))
}

fn agent(ca: &[&str]) -> Result<ureq::Agent, String> {
    let pem = match env(ca) {
        None => None,
        Some(p) => Some(std::fs::read(&p).map_err(|e| format!("{} ({p}): {e}", ca[0]))?),
    };
    fs_client::agent_tls(pem.as_deref(), None)
}

/// The OpenID Connect provider (`FLASHSCRIBE_IDENTITY_OPENID_CONFIG_URL`).
pub fn oidc(clock: &Arc<dyn Clock>) -> Result<Option<Arc<Oidc>>, String> {
    let Some(url) = env(&[
        "FLASHSCRIBE_IDENTITY_OPENID_CONFIG_URL",
        "MINIO_IDENTITY_OPENID_CONFIG_URL",
    ]) else {
        return Ok(None);
    };
    let cfg = OidcConfig {
        config_url: url,
        client_ids: env(&[
            "FLASHSCRIBE_IDENTITY_OPENID_CLIENT_ID",
            "MINIO_IDENTITY_OPENID_CLIENT_ID",
        ])
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
        .unwrap_or_default(),
        claim_name: env(&[
            "FLASHSCRIBE_IDENTITY_OPENID_CLAIM_NAME",
            "MINIO_IDENTITY_OPENID_CLAIM_NAME",
        ])
        .unwrap_or_else(|| "policy".into()),
        role_policy: env(&[
            "FLASHSCRIBE_IDENTITY_OPENID_ROLE_POLICY",
            "MINIO_IDENTITY_OPENID_ROLE_POLICY",
        ]),
    };
    let agent = agent(&["FLASHSCRIBE_IDENTITY_OPENID_CAPATH"])?;
    eprintln!("identity: OpenID Connect provider {}", cfg.config_url);
    Ok(Some(Arc::new(Oidc::new(cfg, agent, clock.clone()))))
}

/// The LDAP directory (`FLASHSCRIBE_IDENTITY_LDAP_SERVER_ADDR`).
pub fn ldap() -> Result<Option<Arc<Ldap>>, String> {
    let v = |n: &str| {
        env(&[
            &format!("FLASHSCRIBE_IDENTITY_LDAP_{n}"),
            &format!("MINIO_IDENTITY_LDAP_{n}"),
        ])
    };
    let Some(addr) = v("SERVER_ADDR") else {
        return Ok(None);
    };
    let b = |n: &str| {
        on(&[
            &format!("FLASHSCRIBE_IDENTITY_LDAP_{n}"),
            &format!("MINIO_IDENTITY_LDAP_{n}"),
        ])
    };
    let cfg = LdapConfig {
        server_addr: addr,
        insecure: b("SERVER_INSECURE"),
        starttls: b("SERVER_STARTTLS"),
        tls_skip_verify: b("TLS_SKIP_VERIFY"),
        lookup_bind_dn: v("LOOKUP_BIND_DN").unwrap_or_default(),
        lookup_bind_password: v("LOOKUP_BIND_PASSWORD").unwrap_or_default(),
        user_base_dn: v("USER_DN_SEARCH_BASE_DN")
            .ok_or("LDAP needs FLASHSCRIBE_IDENTITY_LDAP_USER_DN_SEARCH_BASE_DN")?,
        user_filter: v("USER_DN_SEARCH_FILTER")
            .ok_or("LDAP needs FLASHSCRIBE_IDENTITY_LDAP_USER_DN_SEARCH_FILTER")?,
        group_base_dn: v("GROUP_SEARCH_BASE_DN").unwrap_or_default(),
        group_filter: v("GROUP_SEARCH_FILTER").unwrap_or_default(),
    };
    eprintln!("identity: LDAP server {}", cfg.server_addr);
    Ok(Some(Arc::new(Ldap::new(cfg))))
}

/// Whether clients may present certificates (`FLASHSCRIBE_IDENTITY_TLS_ENABLE`).
pub fn tls_enabled() -> bool {
    on(&[
        "FLASHSCRIBE_IDENTITY_TLS_ENABLE",
        "MINIO_IDENTITY_TLS_ENABLE",
    ])
}

/// The Open Policy Agent (`FLASHSCRIBE_POLICY_OPA_URL`).
pub fn opa() -> Result<Option<Arc<Opa>>, String> {
    let Some(url) = env(&["FLASHSCRIBE_POLICY_OPA_URL", "MINIO_POLICY_OPA_URL"]) else {
        return Ok(None);
    };
    let token = env(&[
        "FLASHSCRIBE_POLICY_OPA_AUTH_TOKEN",
        "MINIO_POLICY_OPA_AUTH_TOKEN",
    ]);
    eprintln!("policy: Open Policy Agent at {url}");
    Ok(Some(Arc::new(Opa::new(
        &url,
        token,
        agent(&["FLASHSCRIBE_POLICY_OPA_CAPATH"])?,
    ))))
}

/// The common name and expiry of a (verified) client certificate.
pub fn client_cert(der: &[u8]) -> Option<ClientCert> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let cn = cert
        .subject()
        .iter_common_name()
        .next()?
        .as_str()
        .ok()?
        .to_string();
    let not_after = cert.validity().not_after.timestamp();
    Some(ClientCert {
        common_name: cn,
        not_after_ms: u64::try_from(not_after).ok()? * 1000,
    })
}

/// Object Lambda webhooks: `FLASHSCRIBE_LAMBDA_WEBHOOK_ENABLE_<ID>=on` with
/// `_ENDPOINT_<ID>` (and optional `_AUTH_TOKEN_<ID>`, `_CLIENT_CERT_<ID>`,
/// `_CLIENT_KEY_<ID>`), or the same with `MINIO_`. The CAs in the certs
/// directory's `CAs/` are trusted besides the public roots.
pub fn lambdas(
    certs_dir: Option<&std::path::Path>,
) -> Result<Vec<Arc<fs_s3::lambda::Lambda>>, String> {
    let mut names: Vec<String> = std::env::vars()
        .filter_map(|(k, v)| {
            let id = k
                .strip_prefix("FLASHSCRIBE_LAMBDA_WEBHOOK_ENABLE_")
                .or_else(|| k.strip_prefix("MINIO_LAMBDA_WEBHOOK_ENABLE_"))?;
            matches!(v.to_ascii_lowercase().as_str(), "on" | "true" | "1" | "yes")
                .then(|| id.to_string())
        })
        .collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut ca = Vec::new();
    if let Some(d) = certs_dir
        && let Ok(entries) = std::fs::read_dir(d.join("CAs"))
    {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.extension().is_some_and(|x| x == "crt" || x == "pem")
                && let Ok(pem) = std::fs::read(&p)
            {
                ca.extend_from_slice(&pem);
                ca.push(b'\n');
            }
        }
    }
    let mut out = Vec::new();
    for id in names {
        let get = |what: &str| {
            env(&[
                &format!("FLASHSCRIBE_LAMBDA_WEBHOOK_{what}_{id}"),
                &format!("MINIO_LAMBDA_WEBHOOK_{what}_{id}"),
            ])
        };
        let endpoint = get("ENDPOINT").ok_or_else(|| {
            format!("Object Lambda {id}: no FLASHSCRIBE_LAMBDA_WEBHOOK_ENDPOINT_{id}")
        })?;
        let read =
            |p: String| std::fs::read(&p).map_err(|e| format!("Object Lambda {id}: {p}: {e}"));
        let client = match (get("CLIENT_CERT"), get("CLIENT_KEY")) {
            (Some(c), Some(k)) => Some((read(c)?, read(k)?)),
            (None, None) => None,
            _ => {
                return Err(format!(
                    "Object Lambda {id}: give both a client certificate and key"
                ));
            }
        };
        let agent = fs_client::agent_tls(
            (!ca.is_empty()).then_some(ca.as_slice()),
            client.as_ref().map(|(c, k)| (c.as_slice(), k.as_slice())),
        )?;
        let l = fs_s3::lambda::Lambda::new(&id, &endpoint, get("AUTH_TOKEN"), agent);
        eprintln!("Object Lambda: {} -> {endpoint}", l.arn());
        out.push(Arc::new(l));
    }
    Ok(out)
}
