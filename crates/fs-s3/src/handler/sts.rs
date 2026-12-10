//! The STS API (`POST /` with an `Action` form field), as MinIO serves it:
//! temporary credentials for
//!
//! - `AssumeRole`: an IAM user (or the root user), signed with its own
//!   keys; the credentials have its rights, narrowed by an optional session
//!   `Policy`;
//! - `AssumeRoleWithWebIdentity`: an OpenID Connect ID token; policies from
//!   the token's policy claim (or the configured role policy);
//! - `AssumeRoleWithLDAPIdentity`: an LDAP username and password; policies
//!   mapped to the user's DN and groups;
//! - `AssumeRoleWithCertificate`: the TLS client certificate; the policy
//!   named like its common name.
//!
//! Temporary credentials are IAM records (`sts/<access key>`), so they are
//! replicated like users, end when their parent is disabled or removed,
//! and expired ones are removed by [`S3Service::sts_housekeeping`].
//! Requests with them must carry the session token.

use std::collections::BTreeMap;

use http::HeaderValue;
use http::request::Parts;
use serde_json::Value;
use sha2::{Digest, Sha256};

use fs_core_io::{Disk, EntropyExt};
use fs_iam::{Kind, TempCredential};

use super::{Resp, S3Service, full};
use crate::auth::{AuthContext, ClientCert, SignedRequest, authenticate};
use crate::encode::hex;
use crate::error::S3Error;
use crate::xml::Xml;

/// The actions served.
pub(super) const ACTIONS: &[&str] = &[
    "AssumeRole",
    "AssumeRoleWithWebIdentity",
    "AssumeRoleWithLDAPIdentity",
    "AssumeRoleWithCertificate",
];

const NS: &str = "https://sts.amazonaws.com/doc/2011-06-15/";
/// The largest form body.
pub(super) const MAX_BODY: usize = 64 * 1024;

fn invalid(msg: impl Into<String>) -> S3Error {
    S3Error {
        status: 400,
        code: "InvalidParameterValue",
        message: msg.into(),
        headers: Vec::new(),
    }
}

fn denied(msg: impl Into<String>) -> S3Error {
    S3Error::access_denied().with_message(msg.into())
}

/// An error in STS's format (`ErrorResponse/Error`).
pub(super) fn error_resp(e: &S3Error, request_id: &str) -> Resp {
    let mut x = Xml::bare(&format!("ErrorResponse xmlns=\"{NS}\""));
    x.open("Error")
        .elem(
            "Type",
            if e.status >= 500 {
                "Receiver"
            } else {
                "Sender"
            },
        )
        .elem("Code", e.code)
        .elem("Message", &e.message)
        .close("Error")
        .elem("RequestId", request_id);
    full(e.status, Some("text/xml"), x.finish("ErrorResponse"))
}

/// The fields of a form body (`application/x-www-form-urlencoded`).
pub(super) fn form_pairs(body: &[u8]) -> Option<Vec<(String, String)>> {
    let s = std::str::from_utf8(body).ok()?;
    crate::encode::query_pairs(&s.trim().replace('+', "%20"))
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Serves an STS action. `params` are the query and form fields.
    pub(super) async fn sts(
        &self,
        parts: &Parts,
        path: &str,
        host_bucket: Option<&str>,
        params: &[(String, String)],
        body: &[u8],
    ) -> Result<Resp, S3Error> {
        let p = |k: &str| {
            params
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
                .filter(|v| !v.is_empty())
        };
        let action = p("Action").unwrap_or_default();
        if p("Version").is_some_and(|v| v != "2011-06-15") {
            return Err(invalid("Version must be 2011-06-15"));
        }
        let duration = |max: u64| -> Result<u64, S3Error> {
            match p("DurationSeconds") {
                None => Ok(3600.min(max)),
                Some(d) => {
                    let d: u64 = d
                        .parse()
                        .map_err(|_| invalid("DurationSeconds must be a number"))?;
                    if (900..=max).contains(&d) {
                        Ok(d)
                    } else {
                        Err(invalid(format!(
                            "DurationSeconds must be between 900 and {max}"
                        )))
                    }
                }
            }
        };
        let session_policy = match p("Policy") {
            None => None,
            Some(s) if s.len() > 16 * 1024 => return Err(invalid("the Policy is too large")),
            Some(s) => Some(s.to_string()),
        };
        let now = self.now_ms();
        let mut t = TempCredential {
            access_key: String::new(),
            secret_key: String::new(),
            session_token: String::new(),
            expires_ms: 0,
            parent: String::new(),
            subject: String::new(),
            provider: String::new(),
            policies: Vec::new(),
            groups: Vec::new(),
            session_policy,
            claims: BTreeMap::new(),
        };
        let dir = self.directory();
        let secs;
        match action {
            "AssumeRole" => {
                let auth = self.sts_authenticate(parts, path, host_bucket, body)?;
                if auth.access_key.is_empty() {
                    return Err(denied("AssumeRole must be signed"));
                }
                let id = dir
                    .resolve(&auth.access_key)
                    .ok_or_else(S3Error::invalid_access_key)?;
                if !matches!(id.kind, Kind::Root | Kind::User) {
                    return Err(denied(
                        "only users can assume roles (not service accounts or temporary credentials)",
                    ));
                }
                secs = duration(43_200)?;
                t.parent = auth.access_key.clone();
                t.subject = auth.access_key;
                t.provider = "assume-role".into();
            }
            "AssumeRoleWithWebIdentity" => {
                let oidc = self
                    .cfg
                    .oidc
                    .clone()
                    .ok_or_else(|| invalid("no OpenID Connect provider is configured"))?;
                let token =
                    p("WebIdentityToken").ok_or_else(|| invalid("WebIdentityToken is required"))?;
                let claims = oidc.verify(token).map_err(denied)?;
                let policies = oidc.policies(&claims);
                if policies.is_empty() {
                    return Err(denied("the token names no policy"));
                }
                if let Some(missing) = policies.iter().find(|n| !dir.policy_exists(n)) {
                    return Err(denied(format!(
                        "the token names policy {missing}, which does not exist"
                    )));
                }
                let mut max = 7 * 86_400;
                if let Some(exp) = claims.get("exp").and_then(Value::as_u64) {
                    // No longer than the token, but at least the minimum.
                    max = max.min(exp.saturating_sub(now / 1000).max(900));
                }
                secs = duration(max)?;
                t.subject = claims
                    .get("sub")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                t.provider = "oidc".into();
                t.policies = policies;
                t.claims = claims.into_iter().collect();
            }
            "AssumeRoleWithLDAPIdentity" => {
                let ldap = self
                    .cfg
                    .ldap
                    .clone()
                    .ok_or_else(|| invalid("no LDAP server is configured"))?;
                let user = p("LDAPUsername").ok_or_else(|| invalid("LDAPUsername is required"))?;
                let pass = p("LDAPPassword").ok_or_else(|| invalid("LDAPPassword is required"))?;
                let login = match ldap.login(user, pass).await {
                    Ok(l) => l,
                    Err(crate::ldap::LdapError::Denied(m)) => return Err(denied(m)),
                    Err(crate::ldap::LdapError::Failed(m)) => {
                        eprintln!("ldap: {m}");
                        return Err(S3Error::internal().with_message("the LDAP server failed"));
                    }
                };
                if dir.ldap_policies(&login.dn, &login.groups).is_empty() {
                    return Err(denied(format!(
                        "no policy is mapped to {} or its groups",
                        login.dn
                    )));
                }
                secs = duration(7 * 86_400)?;
                t.subject = login.dn.clone();
                t.provider = "ldap".into();
                t.groups = login.groups;
                t.claims
                    .insert("username".into(), Value::String(user.to_string()));
                t.claims.insert("user".into(), Value::String(login.dn));
            }
            "AssumeRoleWithCertificate" => {
                let cert = parts
                    .extensions
                    .get::<ClientCert>()
                    .ok_or_else(|| denied("no client certificate was presented (TLS with client certificates enabled is required)"))?;
                if !dir.policy_exists(&cert.common_name) {
                    return Err(denied(format!(
                        "no policy is named like the certificate's common name {}",
                        cert.common_name
                    )));
                }
                let left = cert.not_after_ms.saturating_sub(now) / 1000;
                if left < 900 {
                    return Err(denied("the certificate expires too soon"));
                }
                secs = duration(left.min(7 * 86_400))?;
                t.subject = cert.common_name.clone();
                t.provider = "certificate".into();
                t.policies = vec![cert.common_name.clone()];
                t.claims
                    .insert("cn".into(), Value::String(cert.common_name.clone()));
            }
            _ => return Err(invalid(format!("unknown action {action}"))),
        }
        drop(dir);
        t.expires_ms = now + secs * 1000;
        t.access_key = self.sts_string(20, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        t.secret_key = self.sts_string(
            40,
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        );
        t.session_token = self.sts_string(
            64,
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        );
        self.iam_change(|d| Ok(vec![d.add_temporary(&t)?]))?;
        let name = format!("{action}Response");
        let result = format!("{action}Result");
        let mut x = Xml::bare(&format!("{name} xmlns=\"{NS}\""));
        x.open(&result)
            .open("Credentials")
            .elem("AccessKeyId", &t.access_key)
            .elem("SecretAccessKey", &t.secret_key)
            .elem("SessionToken", &t.session_token)
            .elem("Expiration", crate::time::iso8601(t.expires_ms))
            .close("Credentials");
        match action {
            "AssumeRole" => {
                x.open("AssumedRoleUser")
                    .elem("Arn", format!("arn:aws:sts:::assumed-role/{}", t.parent))
                    .elem("AssumedRoleId", format!("{}:{}", t.access_key, t.parent))
                    .close("AssumedRoleUser");
            }
            "AssumeRoleWithWebIdentity" => {
                x.elem("SubjectFromWebIdentityToken", &t.subject);
            }
            _ => {}
        }
        x.close(&result)
            .open("ResponseMetadata")
            .elem("RequestId", hex(&self.random::<8>()))
            .close("ResponseMetadata");
        Ok(full(200, Some("text/xml"), x.finish(&name)))
    }

    /// A random string from `alphabet`.
    pub(super) fn sts_string(&self, n: usize, alphabet: &[u8]) -> String {
        let mut b = vec![0u8; n];
        self.entropy.fill_bytes(&mut b);
        b.iter()
            .map(|x| alphabet[usize::from(*x) % alphabet.len()] as char)
            .collect()
    }

    /// Checks an `AssumeRole` request's signature. STS clients sign the
    /// form body's hash without sending it in `x-amz-content-sha256`.
    fn sts_authenticate(
        &self,
        parts: &Parts,
        path: &str,
        host_bucket: Option<&str>,
        body: &[u8],
    ) -> Result<AuthContext, S3Error> {
        let hash = hex(&Sha256::digest(body));
        let mut headers = parts.headers.clone();
        match super::header(&headers, "x-amz-content-sha256") {
            None => {
                headers.insert(
                    "x-amz-content-sha256",
                    HeaderValue::from_str(&hash).map_err(|_| S3Error::internal())?,
                );
            }
            Some("UNSIGNED-PAYLOAD") => {}
            Some(h) if h == hash => {}
            Some(_) => return Err(S3Error::sha256_mismatch()),
        }
        let dir = self.directory();
        authenticate(
            &SignedRequest {
                method: parts.method.as_str(),
                path,
                raw_query: parts.uri.query(),
                headers: &headers,
                raw_path: parts.uri.path(),
                host_bucket,
            },
            &super::authz::DirSecrets {
                dir: &dir,
                now_ms: self.now_ms(),
            },
            self.now_secs(),
        )
    }

    /// Removes expired temporary credentials (run now and then).
    pub fn sts_housekeeping(&self) -> Result<usize, S3Error> {
        let now = self.now_ms();
        let mut n = 0;
        if self.directory().expired_temporary(now).is_empty() {
            return Ok(0);
        }
        self.iam_change(|d| {
            let c = d.expired_temporary(now);
            n = c.len();
            Ok(c)
        })?;
        Ok(n)
    }
}
