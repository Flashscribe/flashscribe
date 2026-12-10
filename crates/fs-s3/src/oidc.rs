//! OpenID Connect for `AssumeRoleWithWebIdentity`: ID tokens (JWTs) checked
//! against the provider's published keys.
//!
//! The provider is found through its discovery document
//! (`.../.well-known/openid-configuration`): its `issuer` and `jwks_uri`.
//! Keys are fetched once and again when a token names an unknown key id.
//! A token is accepted when its signature verifies (RS256/384/512,
//! ES256/384), `iss` is the provider, `aud` (or `azp`) holds the client id,
//! and it is within `nbf`..`exp` (one minute of leeway).

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use fs_core_io::Clock;
use serde_json::{Map, Value};

/// How a provider is configured.
#[derive(Debug, Clone, Default)]
pub struct OidcConfig {
    /// The discovery document's URL.
    pub config_url: String,
    /// Client ids tokens must be issued to (any one).
    pub client_ids: Vec<String>,
    /// The claim naming policies (default `policy`).
    pub claim_name: String,
    /// A policy for every token instead of a claim (`role_policy`).
    pub role_policy: Option<String>,
}

/// A provider.
pub struct Oidc {
    cfg: OidcConfig,
    agent: ureq::Agent,
    clock: Arc<dyn Clock>,
    /// The issuer and its keys.
    keys: Mutex<Option<(String, Vec<Value>)>>,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Oidc({})", self.cfg.config_url)
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn get_json(agent: &ureq::Agent, url: &str) -> Result<Value, String> {
    let t = agent
        .get(url)
        .call()
        .map_err(|e| format!("{url}: {e}"))?
        .into_string()
        .map_err(err)?;
    serde_json::from_str(&t).map_err(|e| format!("{url}: {e}"))
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    B64URL
        .decode(s.trim_end_matches('='))
        .map_err(|_| "the token is not valid base64url".to_string())
}

/// Verifies `sig` over `msg` with JWK `key` and algorithm `alg`.
fn verify_sig(key: &Value, alg: &str, msg: &[u8], sig: &[u8]) -> Result<(), String> {
    use ring::signature as rs;
    let field = |n: &str| -> Result<Vec<u8>, String> {
        b64(key[n]
            .as_str()
            .ok_or_else(|| format!("the key has no {n}"))?)
    };
    let ok = match alg {
        "RS256" | "RS384" | "RS512" => {
            if key["kty"] != "RSA" {
                return Err("the key is not an RSA key".into());
            }
            let params = match alg {
                "RS256" => &rs::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &rs::RSA_PKCS1_2048_8192_SHA384,
                _ => &rs::RSA_PKCS1_2048_8192_SHA512,
            };
            rs::RsaPublicKeyComponents {
                n: field("n")?,
                e: field("e")?,
            }
            .verify(params, msg, sig)
            .is_ok()
        }
        "ES256" | "ES384" => {
            let (crv, params) = if alg == "ES256" {
                ("P-256", &rs::ECDSA_P256_SHA256_FIXED)
            } else {
                ("P-384", &rs::ECDSA_P384_SHA384_FIXED)
            };
            if key["kty"] != "EC" || key["crv"] != crv {
                return Err(format!("the key is not an EC {crv} key"));
            }
            let mut point = vec![4u8];
            point.extend(field("x")?);
            point.extend(field("y")?);
            rs::UnparsedPublicKey::new(params, point)
                .verify(msg, sig)
                .is_ok()
        }
        a => return Err(format!("unsupported algorithm {a}")),
    };
    if ok {
        Ok(())
    } else {
        Err("the token's signature does not verify".into())
    }
}

impl Oidc {
    /// A provider.
    pub fn new(cfg: OidcConfig, agent: ureq::Agent, clock: Arc<dyn Clock>) -> Self {
        Self {
            cfg,
            agent,
            clock,
            keys: Mutex::new(None),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    fn fetch(&self) -> Result<(String, Vec<Value>), String> {
        let d = get_json(&self.agent, &self.cfg.config_url)?;
        let issuer = d["issuer"]
            .as_str()
            .ok_or("the discovery document has no issuer")?
            .to_string();
        let jwks = d["jwks_uri"]
            .as_str()
            .ok_or("the discovery document has no jwks_uri")?;
        let keys = get_json(&self.agent, jwks)?["keys"]
            .as_array()
            .cloned()
            .ok_or("the key set has no keys")?;
        Ok((issuer, keys))
    }

    /// The provider's issuer and the key for `kid` (fetching the keys
    /// again when it is not known).
    fn key(&self, kid: Option<&str>) -> Result<(String, Vec<Value>), String> {
        let pick = |keys: &[Value]| -> Vec<Value> {
            keys.iter()
                .filter(|k| kid.is_none_or(|id| k["kid"].as_str() == Some(id)))
                .filter(|k| k["use"].as_str().is_none_or(|u| u == "sig"))
                .cloned()
                .collect()
        };
        let mut cache = self
            .keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((iss, keys)) = cache.as_ref() {
            let found = pick(keys);
            if !found.is_empty() {
                return Ok((iss.clone(), found));
            }
        }
        let (iss, keys) = crate::kms::blocking(|| self.fetch())?;
        let found = pick(&keys);
        *cache = Some((iss.clone(), keys));
        if found.is_empty() {
            return Err(format!(
                "the provider has no key {}",
                kid.unwrap_or("for signing")
            ));
        }
        Ok((iss, found))
    }

    /// Verifies an ID token; its claims.
    pub fn verify(&self, token: &str) -> Result<Map<String, Value>, String> {
        let parts: Vec<&str> = token.trim().split('.').collect();
        let [h, p, s] = parts[..] else {
            return Err("the token is not a JWT".into());
        };
        let header: Value =
            serde_json::from_slice(&b64(h)?).map_err(|_| "the token's header is not JSON")?;
        let claims: Map<String, Value> =
            serde_json::from_slice(&b64(p)?).map_err(|_| "the token's claims are not JSON")?;
        let alg = header["alg"].as_str().unwrap_or_default();
        let (issuer, keys) = self.key(header["kid"].as_str())?;
        let msg = format!("{h}.{p}");
        let sig = b64(s)?;
        let mut last = String::new();
        if !keys
            .iter()
            .any(|k| match verify_sig(k, alg, msg.as_bytes(), &sig) {
                Ok(()) => true,
                Err(e) => {
                    last = e;
                    false
                }
            })
        {
            return Err(last);
        }
        if claims.get("iss").and_then(Value::as_str) != Some(issuer.as_str()) {
            return Err(format!("the token was not issued by {issuer}"));
        }
        let aud: Vec<&str> = match claims.get("aud") {
            Some(Value::String(a)) => vec![a.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let azp = claims.get("azp").and_then(Value::as_str);
        if !self.cfg.client_ids.is_empty()
            && !self
                .cfg
                .client_ids
                .iter()
                .any(|c| aud.contains(&c.as_str()) || azp == Some(c.as_str()))
        {
            return Err("the token was not issued to this client".into());
        }
        let now = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000_000).unwrap_or(0);
        let exp = claims
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or("the token has no expiry")?;
        if now > exp + 60 {
            return Err("the token has expired".into());
        }
        if claims
            .get("nbf")
            .and_then(Value::as_u64)
            .is_some_and(|nbf| nbf > now + 60)
        {
            return Err("the token is not valid yet".into());
        }
        Ok(claims)
    }

    /// The policies a token's claims grant.
    pub fn policies(&self, claims: &Map<String, Value>) -> Vec<String> {
        if let Some(p) = &self.cfg.role_policy {
            return p
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        let name = if self.cfg.claim_name.is_empty() {
            "policy"
        } else {
            &self.cfg.claim_name
        };
        match claims.get(name) {
            Some(Value::String(s)) => s
                .split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect(),
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_tokens() {
        let key = serde_json::json!({"kty": "RSA", "n": "AQAB", "e": "AQAB"});
        assert!(verify_sig(&key, "none", b"x", b"y").is_err());
        assert!(verify_sig(&key, "RS256", b"x", b"y").is_err());
        assert!(
            verify_sig(&key, "ES256", b"x", b"y").is_err(),
            "wrong key type"
        );
    }
}
