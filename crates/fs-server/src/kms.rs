//! The KMS from the environment (MinIO's variable names work too).
//!
//! At most one external KMS: KES (`FLASHSCRIBE_KMS_KES_ENDPOINT`), Vault
//! (`FLASHSCRIBE_KMS_VAULT_ENDPOINT`), AWS KMS (`FLASHSCRIBE_KMS_AWS_REGION`),
//! Google Cloud KMS (`FLASHSCRIBE_KMS_GCP_KEY_RING`) or Azure Key Vault
//! (`FLASHSCRIBE_KMS_AZURE_VAULT`). Without one, the built-in KMS serves keys
//! derived from `FLASHSCRIBE_KMS_SECRET_KEY` (which stays needed to read
//! objects written before an external KMS was configured).

use std::sync::Arc;

use fs_core_io::Clock;
use fs_s3::kms::{Aws, Azure, Builtin, Gcp, Kes, Kms, KmsHandle, Vault, VaultAuth};

use crate::env;

fn file(names: &[&str]) -> Result<Option<Vec<u8>>, String> {
    match env(names) {
        None => Ok(None),
        Some(p) => std::fs::read(&p)
            .map(Some)
            .map_err(|e| format!("{} ({p}): {e}", names[0])),
    }
}

fn agent(ca: &[&str]) -> Result<ureq::Agent, String> {
    fs_client::agent_tls(file(ca)?.as_deref(), None)
}

fn key_name(names: &[&str], what: &str) -> Result<String, String> {
    env(names).ok_or_else(|| format!("{what}: {} (the default key) is required", names[0]))
}

/// The configured KMS, if any.
pub fn from_env(clock: &Arc<dyn Clock>) -> Result<Option<Arc<KmsHandle>>, String> {
    let mut found: Vec<Arc<dyn Kms>> = Vec::new();
    if let Some(ep) = env(&["FLASHSCRIBE_KMS_KES_ENDPOINT", "MINIO_KMS_KES_ENDPOINT"]) {
        if env(&["FLASHSCRIBE_KMS_KES_API_KEY", "MINIO_KMS_KES_API_KEY"]).is_some() {
            return Err("KES API keys are not supported; give a client certificate \
                (FLASHSCRIBE_KMS_KES_CLIENT_CERT and FLASHSCRIBE_KMS_KES_CLIENT_KEY)"
                .into());
        }
        let cert = file(&["FLASHSCRIBE_KMS_KES_CLIENT_CERT", "MINIO_KMS_KES_CERT_FILE"])?;
        let key = file(&["FLASHSCRIBE_KMS_KES_CLIENT_KEY", "MINIO_KMS_KES_KEY_FILE"])?;
        let (Some(cert), Some(key)) = (cert, key) else {
            return Err(
                "KES needs FLASHSCRIBE_KMS_KES_CLIENT_CERT and FLASHSCRIBE_KMS_KES_CLIENT_KEY"
                    .into(),
            );
        };
        let ca = file(&["FLASHSCRIBE_KMS_KES_CAPATH", "MINIO_KMS_KES_CAPATH"])?;
        let agent = fs_client::agent_tls(ca.as_deref(), Some((&cert, &key)))?;
        let name = key_name(
            &["FLASHSCRIBE_KMS_KES_KEY_NAME", "MINIO_KMS_KES_KEY_NAME"],
            "KES",
        )?;
        found.push(Arc::new(Kes::new(&ep, agent, &name)?));
    }
    if let Some(ep) = env(&["FLASHSCRIBE_KMS_VAULT_ENDPOINT"]) {
        let auth = match (
            env(&["FLASHSCRIBE_KMS_VAULT_TOKEN", "VAULT_TOKEN"]),
            env(&["FLASHSCRIBE_KMS_VAULT_APPROLE_ID"]),
            env(&["FLASHSCRIBE_KMS_VAULT_APPROLE_SECRET"]),
        ) {
            (_, Some(r), Some(s)) => VaultAuth::AppRole(r, s),
            (Some(t), _, _) => VaultAuth::Token(t),
            _ => {
                return Err("Vault needs FLASHSCRIBE_KMS_VAULT_TOKEN, or \
                    FLASHSCRIBE_KMS_VAULT_APPROLE_ID and FLASHSCRIBE_KMS_VAULT_APPROLE_SECRET"
                    .into());
            }
        };
        found.push(Arc::new(Vault::new(
            &ep,
            &env(&["FLASHSCRIBE_KMS_VAULT_TRANSIT_MOUNT"]).unwrap_or_else(|| "transit".into()),
            &env(&["FLASHSCRIBE_KMS_VAULT_NAMESPACE"]).unwrap_or_default(),
            auth,
            agent(&["FLASHSCRIBE_KMS_VAULT_CAPATH"])?,
            &key_name(&["FLASHSCRIBE_KMS_VAULT_KEY_NAME"], "Vault")?,
            clock.clone(),
        )));
    }
    if let Some(region) = env(&["FLASHSCRIBE_KMS_AWS_REGION"]) {
        let ak = env(&["FLASHSCRIBE_KMS_AWS_ACCESS_KEY", "AWS_ACCESS_KEY_ID"])
            .ok_or("AWS KMS needs FLASHSCRIBE_KMS_AWS_ACCESS_KEY (or AWS_ACCESS_KEY_ID)")?;
        let sk = env(&["FLASHSCRIBE_KMS_AWS_SECRET_KEY", "AWS_SECRET_ACCESS_KEY"])
            .ok_or("AWS KMS needs FLASHSCRIBE_KMS_AWS_SECRET_KEY (or AWS_SECRET_ACCESS_KEY)")?;
        found.push(Arc::new(Aws::new(
            &env(&["FLASHSCRIBE_KMS_AWS_ENDPOINT"]).unwrap_or_default(),
            &region,
            &ak,
            &sk,
            &env(&["FLASHSCRIBE_KMS_AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN"]).unwrap_or_default(),
            agent(&["FLASHSCRIBE_KMS_AWS_CAPATH"])?,
            &key_name(&["FLASHSCRIBE_KMS_AWS_KEY_NAME"], "AWS KMS")?,
            clock.clone(),
        )));
    }
    if let Some(ring) = env(&["FLASHSCRIBE_KMS_GCP_KEY_RING"]) {
        let creds = file(&[
            "FLASHSCRIBE_KMS_GCP_CREDENTIALS_FILE",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ])?
        .map(|c| String::from_utf8_lossy(&c).into_owned())
        .unwrap_or_default();
        found.push(Arc::new(Gcp::new(
            &env(&["FLASHSCRIBE_KMS_GCP_ENDPOINT"]).unwrap_or_default(),
            &ring,
            &creds,
            agent(&["FLASHSCRIBE_KMS_GCP_CAPATH"])?,
            &key_name(&["FLASHSCRIBE_KMS_GCP_KEY_NAME"], "Cloud KMS")?,
            clock.clone(),
        )));
    }
    if let Some(vault) = env(&["FLASHSCRIBE_KMS_AZURE_VAULT"]) {
        let need = |n: &str| env(&[n]).ok_or_else(|| format!("Azure Key Vault needs {n}"));
        found.push(Arc::new(Azure::new(
            &vault,
            &env(&["FLASHSCRIBE_KMS_AZURE_LOGIN_ENDPOINT"]).unwrap_or_default(),
            &need("FLASHSCRIBE_KMS_AZURE_TENANT_ID")?,
            &need("FLASHSCRIBE_KMS_AZURE_CLIENT_ID")?,
            &need("FLASHSCRIBE_KMS_AZURE_CLIENT_SECRET")?,
            agent(&["FLASHSCRIBE_KMS_AZURE_CAPATH"])?,
            &key_name(&["FLASHSCRIBE_KMS_AZURE_KEY_NAME"], "Azure Key Vault")?,
            clock.clone(),
        )));
    }
    if found.len() > 1 {
        return Err("more than one KMS is configured; choose one".into());
    }
    if let Some(k) = found.pop() {
        return Ok(Some(KmsHandle::new(k)));
    }
    match env(&["FLASHSCRIBE_KMS_SECRET_KEY", "MINIO_KMS_SECRET_KEY"]) {
        None => Ok(None),
        Some(v) => {
            let (name, key) = fs_s3::sse::parse_named_master_key(&v).ok_or(
                "FLASHSCRIBE_KMS_SECRET_KEY must be NAME:BASE64 (or BASE64) of a 32-byte key",
            )?;
            let name = name.unwrap_or_else(|| fs_s3::kms::BUILTIN_DEFAULT.to_string());
            Ok(Some(KmsHandle::new(Arc::new(Builtin::new(&name, key)))))
        }
    }
}

/// Makes sure the default key works (creating it if it does not exist);
/// logs the outcome. Runs in the background: a KMS that is down at start
/// only fails encrypted requests until it is back.
pub fn check_default(kms: &Arc<KmsHandle>) {
    let k = kms.kms();
    let name = k.default_key().to_string();
    match kms.check(&name) {
        Ok(()) => eprintln!("kms: {} at {}, default key {name}", k.kind(), k.endpoint()),
        Err(first) => match kms.create_key(&name).and_then(|()| kms.check(&name)) {
            Ok(()) => eprintln!(
                "kms: {} at {}, default key {name} (created)",
                k.kind(),
                k.endpoint()
            ),
            Err(e) => eprintln!(
                "kms: {} at {}: the default key {name} cannot be used: {first}; creating it: {e}",
                k.kind(),
                k.endpoint()
            ),
        },
    }
}
