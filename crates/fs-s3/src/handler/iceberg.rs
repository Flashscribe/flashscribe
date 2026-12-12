//! The Iceberg REST catalog of metadata tables, read only, at
//! `/flashscribe/iceberg` (clients take that as the catalog URI and add
//! `/v1/...`).
//!
//! One namespace, [`NAMESPACE`], holds a table per indexed bucket, named
//! like the bucket. Clients authenticate with OAuth2 client credentials
//! (the access key as client id, the secret key as client secret) at
//! `/v1/oauth/tokens`, or sign each request with SigV4. A caller sees and
//! loads only the tables of buckets whose versions it may list.
//!
//! Loading a table returns its metadata and, for the root user and IAM
//! users, vended credentials: temporary credentials (one hour) that can
//! read that table's files and nothing else, with the S3 endpoint, so
//! engines need no S3 configuration of their own.

use std::collections::BTreeMap;

use base64::Engine;
use http::request::Parts;
use http::{HeaderMap, Method};
use serde_json::{Value, json};

use fs_core_io::Disk;
use fs_iam::{Kind, TempCredential};

use super::authz::Caller;
use super::index::{NAMESPACE, SYSTEM_BUCKET};
use super::{Raw, Resp, S3Service, full, header};
use crate::auth::{SignedRequest, authenticate, ct_eq, hmac};

/// The catalog's path prefix.
pub const PREFIX: &str = "/flashscribe/iceberg";
/// Token and vended credential lifetime.
const TTL_SECS: u64 = 3600;
/// A vended credential is reused while it has at least this long left.
const REUSE_SECS: u64 = 900;
const PROVIDER: &str = "iceberg";

fn error(status: u16, kind: &str, message: impl Into<String>) -> Resp {
    let v = json!({"error": {"message": message.into(), "type": kind, "code": status}});
    full(status, Some("application/json"), v.to_string())
}

fn ok(v: &Value) -> Resp {
    full(200, Some("application/json"), v.to_string())
}

fn form(body: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            let dec = |s: &str| super::percent_decode(&s.replace('+', " "));
            Some((dec(k)?, dec(v)?))
        })
        .collect()
}

/// `Authorization: Basic base64(urlencode(id):urlencode(secret))`.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let b64 = header(headers, "authorization")?
        .strip_prefix("Basic ")?
        .trim();
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let raw = String::from_utf8(raw).ok()?;
    let (id, secret) = raw.split_once(':')?;
    let dec = |s: &str| super::percent_decode(&s.replace('+', " "));
    Some((dec(id)?, dec(secret)?))
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    fn token_key(&self) -> [u8; 32] {
        hmac(
            self.iam_root.secret_key.as_bytes(),
            b"flashscribe iceberg catalog tokens",
        )
    }

    /// A bearer token for `access_key`, valid until `exp_ms`.
    fn token(&self, access_key: &str, exp_ms: u64) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = b64.encode(json!({"ak": access_key, "exp": exp_ms}).to_string());
        let sig = b64.encode(hmac(&self.token_key(), payload.as_bytes()));
        format!("{payload}.{sig}")
    }

    /// The access key a valid, unexpired token names.
    fn token_access_key(&self, token: &str) -> Option<String> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let (payload, sig) = token.split_once('.')?;
        let want = hmac(&self.token_key(), payload.as_bytes());
        if !ct_eq(&b64.decode(sig).ok()?, &want) {
            return None;
        }
        let v: Value = serde_json::from_slice(&b64.decode(payload).ok()?).ok()?;
        let exp = v["exp"].as_u64()?;
        (exp > self.now_ms()).then(|| v["ak"].as_str().map(str::to_string))?
    }

    /// The caller: a bearer token, a SigV4 signature, or nobody.
    fn catalog_caller(&self, parts: &Parts, path: &str) -> Result<Option<Caller>, Resp> {
        let unauthorized = || error(401, "NotAuthorizedException", "Not authorized");
        let Some(auth) = header(&parts.headers, "authorization") else {
            return Ok(None);
        };
        let ak = if let Some(t) = auth.strip_prefix("Bearer ") {
            self.token_access_key(t.trim()).ok_or_else(unauthorized)?
        } else {
            let dir = self.directory();
            let ctx = authenticate(
                &SignedRequest {
                    method: parts.method.as_str(),
                    path,
                    raw_query: parts.uri.query(),
                    headers: &parts.headers,
                    raw_path: parts.uri.path(),
                    host_bucket: None,
                },
                &super::DirSecrets {
                    dir: &dir,
                    now_ms: self.now_ms(),
                },
                self.now_secs(),
            )
            .map_err(|e| error(401, "NotAuthorizedException", e.message))?;
            ctx.access_key
        };
        let id = self.directory().resolve(&ak).ok_or_else(unauthorized)?;
        Ok(Some(Caller { id: Some(id) }))
    }

    /// Handles a catalog request (`rest` is the path after [`PREFIX`]).
    pub(super) async fn iceberg(&self, parts: &Parts, rest: &str, body: Raw) -> Resp {
        let path = format!("{PREFIX}{rest}");
        let rest = rest.strip_prefix("/v1").unwrap_or(rest);
        if parts.method == Method::POST && rest == "/oauth/tokens" {
            let raw = match body.read_all(64 * 1024).await {
                Ok(r) => r,
                Err(e) => return error(400, "BadRequestException", e.to_string()),
            };
            let mut f = form(&raw);
            // Client credentials may come in HTTP Basic instead (RFC 6749
            // 2.3.1; DuckDB sends them so), form-encoded before base64.
            if let Some((id, secret)) = basic_credentials(&parts.headers) {
                f.entry("client_id".into()).or_insert(id);
                f.entry("client_secret".into()).or_insert(secret);
            }
            return self.oauth_token(&f);
        }
        let caller = match self.catalog_caller(parts, &path) {
            Ok(Some(c)) => c,
            Ok(None) => return error(401, "NotAuthorizedException", "Authentication is required"),
            Err(r) => return r,
        };
        let segs: Vec<&str> = rest.trim_matches('/').split('/').collect();
        let head = parts.method == Method::HEAD;
        let read = parts.method == Method::GET || head;
        let ns_ok = |ns: &str| super::percent_decode(ns).as_deref() == Some(NAMESPACE);
        match segs.as_slice() {
            ["config"] if read => ok(&json!({
                "defaults": {},
                "overrides": {},
                "endpoints": [
                    "GET /v1/{prefix}/namespaces",
                    "GET /v1/{prefix}/namespaces/{namespace}",
                    "HEAD /v1/{prefix}/namespaces/{namespace}",
                    "GET /v1/{prefix}/namespaces/{namespace}/tables",
                    "GET /v1/{prefix}/namespaces/{namespace}/tables/{table}",
                    "HEAD /v1/{prefix}/namespaces/{namespace}/tables/{table}",
                ],
            })),
            ["namespaces"] if read => {
                let nested = url_query(parts, "parent").is_some();
                let list: Vec<Value> = if nested {
                    vec![]
                } else {
                    vec![json!([NAMESPACE])]
                };
                ok(&json!({"namespaces": list}))
            }
            ["namespaces", ns] if read => {
                if !ns_ok(ns) {
                    return error(404, "NoSuchNamespaceException", "Namespace does not exist");
                }
                if head {
                    return full(204, None, "");
                }
                ok(&json!({"namespace": [NAMESPACE], "properties": {}}))
            }
            ["namespaces", ns, "tables"] if read => {
                if !ns_ok(ns) {
                    return error(404, "NoSuchNamespaceException", "Namespace does not exist");
                }
                let tables = self.index_configs().unwrap_or_default();
                let ids: Vec<Value> = tables
                    .keys()
                    .filter(|b| self.may_read_table(&caller, b))
                    .map(|b| json!({"namespace": [NAMESPACE], "name": b}))
                    .collect();
                ok(&json!({"identifiers": ids}))
            }
            ["namespaces", ns, "tables", table] if read => {
                if !ns_ok(ns) {
                    return error(404, "NoSuchNamespaceException", "Namespace does not exist");
                }
                let Some(table) = super::percent_decode(table) else {
                    return error(400, "BadRequestException", "Invalid table name");
                };
                self.load_table(parts, &caller, &table, head).await
            }
            ["namespaces", ..] | ["tables", ..] | ["transactions", ..] => error(
                406,
                "UnsupportedOperationException",
                "Metadata tables are read only; they are written by the server",
            ),
            _ => error(
                400,
                "BadRequestException",
                format!("Unknown catalog path {path}"),
            ),
        }
    }

    fn oauth_token(&self, f: &BTreeMap<String, String>) -> Resp {
        let bad = |m: &str| {
            let v = json!({"error": "invalid_client", "error_description": m});
            full(401, Some("application/json"), v.to_string())
        };
        if f.get("grant_type").map(String::as_str) != Some("client_credentials") {
            let v = json!({"error": "unsupported_grant_type", "error_description": "only client_credentials is supported"});
            return full(400, Some("application/json"), v.to_string());
        }
        let (Some(id), Some(secret)) = (f.get("client_id"), f.get("client_secret")) else {
            return bad("client_id and client_secret are required");
        };
        let dir = self.directory();
        // Temporary credentials need their session token: not usable here.
        if dir.session_token(id).is_some() {
            return bad("temporary credentials cannot obtain catalog tokens");
        }
        match dir.secret(id, self.now_ms()) {
            Some(s) if ct_eq(s.as_bytes(), secret.as_bytes()) => {}
            _ => return bad("invalid client credentials"),
        }
        let token = self.token(id, self.now_ms() + TTL_SECS * 1000);
        ok(&json!({
            "access_token": token,
            "token_type": "bearer",
            "expires_in": TTL_SECS,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
        }))
    }

    async fn load_table(&self, parts: &Parts, caller: &Caller, table: &str, head: bool) -> Resp {
        let missing = || {
            error(
                404,
                "NoSuchTableException",
                format!("Table does not exist: {NAMESPACE}.{table}"),
            )
        };
        if !matches!(self.index_config(table), Ok(Some(_))) {
            return missing();
        }
        if !self.may_read_table(caller, table) {
            return error(
                403,
                "ForbiddenException",
                format!("Not allowed to read {NAMESPACE}.{table}"),
            );
        }
        let state = match self.table_state(table).await {
            Ok(Some(s)) => s,
            // Enabled but not built yet.
            Ok(None) => return missing(),
            Err(e) => return error(500, "ServiceUnavailableException", e),
        };
        let Some(loc) = state.metadata_location() else {
            return missing();
        };
        if head {
            return full(204, None, "");
        }
        let key = loc
            .strip_prefix(&format!("s3://{SYSTEM_BUCKET}/"))
            .unwrap_or_default();
        let meta: Value = match self.system_read(key).await {
            Ok(Some(b)) => match serde_json::from_slice(&b) {
                Ok(v) => v,
                Err(e) => return error(500, "ServiceUnavailableException", e.to_string()),
            },
            Ok(None) => {
                return error(
                    503,
                    "ServiceUnavailableException",
                    "table metadata is missing",
                );
            }
            Err(e) => return error(500, "ServiceUnavailableException", e),
        };
        let mut config = serde_json::Map::new();
        config.insert("s3.endpoint".into(), json!(self.endpoint(&parts.headers)));
        config.insert("s3.path-style-access".into(), json!("true"));
        config.insert("s3.region".into(), json!(self.cfg.region));
        config.insert("client.region".into(), json!(self.cfg.region));
        match self.vend(caller, table) {
            Ok(Some(t)) => {
                config.insert("s3.access-key-id".into(), json!(t.access_key));
                config.insert("s3.secret-access-key".into(), json!(t.secret_key));
                config.insert("s3.session-token".into(), json!(t.session_token));
                config.insert(
                    "s3.session-token-expires-at-ms".into(),
                    json!(t.expires_ms.to_string()),
                );
            }
            Ok(None) => {}
            Err(e) => return error(500, "ServiceUnavailableException", e),
        }
        ok(&json!({"metadata-location": loc, "metadata": meta, "config": config}))
    }

    /// The S3 endpoint as the client reached it.
    fn endpoint(&self, headers: &HeaderMap) -> String {
        let scheme = header(headers, "x-forwarded-proto").unwrap_or(if self.cfg.tls {
            "https"
        } else {
            "http"
        });
        let host = header(headers, "x-forwarded-host")
            .or_else(|| header(headers, "host"))
            .unwrap_or("localhost");
        format!("{scheme}://{host}")
    }

    /// Temporary credentials that may read `table`'s files, for the root
    /// user and IAM users (others use their own S3 credentials).
    fn vend(&self, caller: &Caller, table: &str) -> Result<Option<TempCredential>, String> {
        let Some(id) = &caller.id else {
            return Ok(None);
        };
        if !matches!(id.kind, Kind::Root | Kind::User) {
            return Ok(None);
        }
        let policy = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:ListBucketVersions"],
                "Resource": [format!("arn:aws:s3:::{table}")],
            }],
        })
        .to_string();
        let now = self.now_ms();
        let dir = self.directory();
        if let Some(t) = dir.temporary().find(|t| {
            t.provider == PROVIDER
                && t.parent == id.user
                && t.session_policy.as_deref() == Some(policy.as_str())
                && t.expires_ms > now + REUSE_SECS * 1000
        }) {
            return Ok(Some(t.clone()));
        }
        drop(dir);
        let t = TempCredential {
            access_key: self.sts_string(20, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            secret_key: self.sts_string(
                40,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            ),
            session_token: self.sts_string(
                64,
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
            ),
            expires_ms: now + TTL_SECS * 1000,
            parent: id.user.clone(),
            subject: id.user.clone(),
            provider: PROVIDER.into(),
            policies: Vec::new(),
            groups: Vec::new(),
            session_policy: Some(policy),
            claims: BTreeMap::new(),
        };
        self.iam_change(|d| Ok(vec![d.add_temporary(&t)?]))
            .map_err(|e| e.message)?;
        Ok(Some(t))
    }
}

fn url_query(parts: &Parts, name: &str) -> Option<String> {
    parts
        .uri
        .query()
        .and_then(super::query_pairs)
        .and_then(|q| q.into_iter().find(|(k, _)| k == name).map(|(_, v)| v))
}
