//! MCP server (I3): agents reach the store through the Model Context
//! Protocol, as an IAM principal.
//!
//! `POST /flashscribe/mcp` speaks MCP's Streamable HTTP transport (JSON-RPC
//! 2.0, protocol 2025-06-18; 2025-03-26 and 2024-11-05 are accepted). The
//! server is stateless: every request is authenticated, with SigV4 like any
//! S3 request or with `Authorization: Bearer ACCESS_KEY:SECRET_KEY[:SESSION_TOKEN]`
//! for clients that only send bearer tokens, and answers with one JSON body
//! (no server-sent events, no session id).
//!
//! Tools: `list`, `get_object`, `put_object` (only with
//! [`S3Config::mcp_writes`](super::S3Config::mcp_writes)), `search`,
//! `graph_neighbors`, `prompt_object`, `recall`, `sql` (S3 Select),
//! `explain_access`, and `remember` and `forget` (with writes on; I4, see
//! [`super::agent`]). Every tool runs as the caller: object
//! tools go through the same request path as S3 ([`S3Service::s3_op`]: the
//! same checks, authorization, encryption and handlers), `search` through
//! the search tier's per-hit recheck, and `explain_access` through the one
//! policy evaluator ([`S3Service::decide`]).

use std::sync::Mutex;

use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, Method};
use http_body_util::BodyExt;
use serde_json::{Map, Value, json};

use fs_core_io::Disk;

use super::authz::Caller;
use super::{Query, ReqInfo, Resp, S3Service, header};
use crate::auth::{AuthContext, ChunkSigner, Payload, SecretStore, ct_eq};
use crate::body::Raw;
use crate::encode::uri_encode;
use crate::error::S3Error;

/// The endpoint's path.
pub const PATH: &str = "/flashscribe/mcp";
/// Largest request body (a `put_object` carries its content).
pub const MAX_BODY: usize = 16 << 20;
/// Protocol versions spoken, newest first.
pub const VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// `get_object`'s default and largest `maxBytes`.
const GET_DEFAULT: u64 = 1 << 20;
const GET_LIMIT: u64 = 8 << 20;
/// Largest S3 Select answer read, and returned as rows.
const SQL_READ_LIMIT: usize = 32 << 20;
const SQL_ROWS_BYTES: usize = 1 << 20;
/// Objects listed per page by default, and at most.
const LIST_DEFAULT: u64 = 100;
const LIST_LIMIT: u64 = 1000;

const INSTRUCTIONS: &str = "Flashscribe is an S3-compatible object store. \
You act as one IAM principal and see only what it may see. Start with `list` \
(no arguments lists buckets), read with `get_object` (use extract=true for \
PDF and Office files), query CSV/JSON/Parquet objects with `sql` (S3 Select: \
SELECT ... FROM S3Object), find content with `search` (buckets with search \
enabled), and ask `explain_access` why an action is allowed or denied.";

/// A JSON-RPC error object.
fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// A tool's answer: the value as text (every client shows it) and as
/// structured content (2025-06-18 clients).
fn tool_ok(v: Value) -> Value {
    let structured = if v.is_object() {
        v
    } else {
        json!({ "result": v })
    };
    json!({
        "content": [{"type": "text", "text": serde_json::to_string_pretty(&structured).unwrap_or_default()}],
        "structuredContent": structured,
        "isError": false,
    })
}

/// A tool that failed: the reason, for the model to read.
fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{"type": "text", "text": message.into()}],
        "isError": true,
    })
}

pub(super) fn s3_message(e: &S3Error) -> String {
    format!("{}: {}", e.code, e.message)
}

fn json_body(status: u16, v: &Value) -> Resp {
    super::admin::json_resp(status, v)
}

/// 401 with the bearer challenge.
fn unauthorized(message: &str) -> Resp {
    let mut r = json_body(401, &rpc_error(&Value::Null, -32001, message));
    if let Ok(v) = http::HeaderValue::from_str("Bearer realm=\"flashscribe\"") {
        r.headers_mut().insert("www-authenticate", v);
    }
    r
}

/// 405 for the transport's GET (server-sent events) and DELETE (sessions),
/// which a stateless server does not offer.
pub(super) fn not_allowed() -> Resp {
    let mut r = json_body(
        405,
        &rpc_error(&Value::Null, -32000, "only POST is supported"),
    );
    r.headers_mut()
        .insert("allow", http::HeaderValue::from_static("POST"));
    r
}

fn str_arg<'a>(args: &'a Value, name: &str) -> Option<&'a str> {
    args.get(name).and_then(Value::as_str)
}

fn need<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    str_arg(args, name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("`{name}` is required"))
}

/// The tools, with their JSON Schemas.
fn tools(writes: bool) -> Value {
    let ro = json!({"readOnlyHint": true, "openWorldHint": false});
    let mut list = vec![
        json!({
            "name": "list",
            "title": "List buckets or objects",
            "description": "Without `bucket`, lists the buckets the caller may see. With `bucket`, lists objects under `prefix`, grouped into folders at `delimiter` (default \"/\"; empty for a flat listing). Pass `continuationToken` from a truncated answer for the next page.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string", "description": "Bucket to list; omit to list buckets"},
                    "prefix": {"type": "string", "description": "Only keys starting with this"},
                    "delimiter": {"type": "string", "description": "Group keys at this character (default \"/\")"},
                    "maxKeys": {"type": "integer", "minimum": 1, "maximum": LIST_LIMIT, "description": "Objects per page (default 100)"},
                    "continuationToken": {"type": "string", "description": "From the previous page"}
                },
                "additionalProperties": false
            },
            "annotations": ro,
        }),
        json!({
            "name": "get_object",
            "title": "Read an object",
            "description": "Reads an object (or a byte range of it). Text is returned as text; with `extract: true`, PDF, Office (DOCX/PPTX/XLSX/ODF), HTML and other documents are returned as their extracted text; anything else comes back base64-encoded. At most `maxBytes` (default 1 MiB, at most 8 MiB) are returned.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string"},
                    "versionId": {"type": "string", "description": "A specific version (default: the current one)"},
                    "offset": {"type": "integer", "minimum": 0, "description": "First byte to read"},
                    "length": {"type": "integer", "minimum": 1, "description": "Bytes to read from `offset`"},
                    "maxBytes": {"type": "integer", "minimum": 1, "maximum": GET_LIMIT},
                    "extract": {"type": "boolean", "description": "Return the document's text (PDF, Office, HTML...)"}
                },
                "required": ["bucket", "key"],
                "additionalProperties": false
            },
            "annotations": ro,
        }),
        json!({
            "name": "search",
            "title": "Search a bucket",
            "description": "Full-text and semantic (hybrid) search over a bucket with search enabled. Only objects the caller may read now, in their current version, are returned, with the matching passage.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "query": {"type": "string", "description": "What to look for"},
                    "mode": {"type": "string", "enum": ["hybrid", "text", "vector"], "description": "Default hybrid"},
                    "prefix": {"type": "string", "description": "Only keys starting with this"},
                    "k": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Hits wanted (default 10)"},
                    "minSeq": {"type": "integer", "description": "Wait until writes up to this x-flashscribe-seq are searchable"},
                    "expand": {"type": "boolean", "description": "Also return objects linked to the top hits (references, lineage, similar objects); off by default"}
                },
                "required": ["bucket", "query"],
                "additionalProperties": false
            },
            "annotations": ro,
        }),
        json!({
            "name": "graph_neighbors",
            "title": "Follow an object's links",
            "description": "The objects linked to an object in a bucket with search enabled: what it references and what references it, its lineage (derived_from), similar objects, shared tags, its prefix and versions. Only nodes the caller may read now are returned or followed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string", "description": "The object's key"},
                    "node": {"type": "string", "description": "Or a node id: o:KEY, p:PREFIX/, t:NAME=VALUE, e:ENTITY, v:KEY@VERSION"},
                    "kinds": {"type": "array", "items": {"type": "string", "enum": fs_search::graph::KINDS}, "description": "Edge kinds to follow (default: all but version_of)"},
                    "depth": {"type": "integer", "minimum": 1, "maximum": 3, "description": "1 (default): direct neighbours; more returns the subgraph"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Most nodes (default 50)"}
                },
                "required": ["bucket"],
                "additionalProperties": false
            },
            "annotations": ro,
        }),
        json!({
            "name": "prompt_object",
            "title": "Ask the model about an object",
            "description": "Asks the server's language model a question about one object the caller may read (text, JSON, CSV, HTML, PDF text...). The most relevant passages are sent with the question; the answer cites them as [n]. Spends the bucket's AI token budget.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string"},
                    "prompt": {"type": "string", "description": "The question or instruction"},
                    "versionId": {"type": "string"},
                    "maxTokens": {"type": "integer", "minimum": 1, "maximum": 8192, "description": "Longest answer, in tokens (default 512)"}
                },
                "required": ["bucket", "key", "prompt"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": true, "openWorldHint": true},
        }),
        json!({
            "name": "recall",
            "title": "Recall agent memories",
            "description": "The memories stored under a namespace (bucket/NAMESPACE/mem-*.json) most relevant to a query, ranked by relevance, importance and recency. Needs search on the bucket.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "namespace": {"type": "string", "description": "e.g. agents/planner"},
                    "query": {"type": "string"},
                    "k": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Most memories (default 5)"},
                    "minSeq": {"type": "integer", "description": "Wait until writes up to this x-flashscribe-seq are searchable"}
                },
                "required": ["bucket", "namespace", "query"],
                "additionalProperties": false
            },
            "annotations": ro,
        }),
        json!({
            "name": "sql",
            "title": "Query an object with SQL",
            "description": "Runs an S3 Select query on one CSV, JSON or Parquet object (optionally GZIP or BZIP2 compressed), e.g. `SELECT s.name FROM S3Object s WHERE CAST(s.age AS INT) > 30 LIMIT 10`. Rows come back as JSON objects. The format is taken from `format`, else from the content type or extension.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string"},
                    "expression": {"type": "string", "description": "SQL over S3Object"},
                    "format": {"type": "string", "enum": ["csv", "json", "jsonl", "parquet"]},
                    "csvHeader": {"type": "string", "enum": ["USE", "IGNORE", "NONE"], "description": "CSV header line (default USE: columns by name)"},
                    "csvDelimiter": {"type": "string", "description": "CSV field delimiter (default \",\")"},
                    "compression": {"type": "string", "enum": ["NONE", "GZIP", "BZIP2"]}
                },
                "required": ["bucket", "key", "expression"],
                "additionalProperties": false
            },
            "annotations": ro,
        }),
        json!({
            "name": "explain_access",
            "title": "Explain an access decision",
            "description": "Says whether an S3 action (e.g. s3:GetObject, s3:PutObject, s3:ListBucket) on a bucket or object is allowed for the caller, or for another user (`user`, admins only), and why: the identity policies and statements that apply, the bucket policy, ownership and ACLs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "description": "e.g. s3:GetObject"},
                    "bucket": {"type": "string"},
                    "key": {"type": "string", "description": "For object actions"},
                    "user": {"type": "string", "description": "Access key of the principal to explain (default: the caller)"}
                },
                "required": ["action"],
                "additionalProperties": false
            },
            "annotations": ro,
        }),
    ];
    if writes {
        list.push(json!({
            "name": "put_object",
            "title": "Write an object",
            "description": "Writes an object (replacing the current version, or adding a version in a versioned bucket). Give `text` or `base64`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string"},
                    "text": {"type": "string", "description": "Content as UTF-8 text"},
                    "base64": {"type": "string", "description": "Content, base64-encoded"},
                    "contentType": {"type": "string"}
                },
                "required": ["bucket", "key"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false},
        }));
    }
    if writes {
        list.push(json!({
            "name": "remember",
            "title": "Store an agent memory",
            "description": "Stores a memory (a short text) under a namespace in a bucket, as a new object bucket/NAMESPACE/mem-*.json that `recall` finds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "namespace": {"type": "string"},
                    "text": {"type": "string"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                    "importance": {"type": "number", "minimum": 0, "maximum": 1, "description": "Default 0.5"}
                },
                "required": ["bucket", "namespace", "text"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
        }));
        list.push(json!({
            "name": "forget",
            "title": "Delete an agent memory",
            "description": "Deletes a memory by its key (as `recall` or `remember` returned it).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bucket": {"type": "string"},
                    "key": {"type": "string"}
                },
                "required": ["bucket", "key"],
                "additionalProperties": false
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false},
        }));
    }
    Value::Array(list)
}

/// Reads a response body, at most `limit` bytes; whether there was more.
pub(super) async fn read_body(resp: Resp, limit: usize) -> Result<(Vec<u8>, bool), String> {
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| e.to_string())?;
        if let Ok(d) = frame.into_data() {
            out.extend_from_slice(&d);
            if out.len() > limit {
                out.truncate(limit);
                return Ok((out, true));
            }
        }
    }
    Ok((out, false))
}

pub(super) fn resp_header(r: &Resp, name: &str) -> Option<String> {
    r.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Whether bytes of this type are best shown as text.
fn text_like(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.starts_with("text/")
        || [
            "json",
            "xml",
            "yaml",
            "javascript",
            "csv",
            "toml",
            "sql",
            "x-sh",
            "markdown",
        ]
        .iter()
        .any(|t| ct.contains(t))
}

/// `data` as UTF-8, allowing a character cut at the end by a byte limit.
fn utf8_prefix(data: &[u8], truncated: bool) -> Option<&str> {
    match std::str::from_utf8(data) {
        Ok(s) => Some(s),
        Err(e) if truncated && e.error_len().is_none() => {
            std::str::from_utf8(&data[..e.valid_up_to()]).ok()
        }
        Err(_) => None,
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Checks bearer credentials `ACCESS_KEY:SECRET_KEY[:SESSION_TOKEN]`.
    fn mcp_bearer(&self, token: &str) -> Result<AuthContext, String> {
        let mut it = token.trim().splitn(3, ':');
        let (ak, secret, session) = (
            it.next().unwrap_or_default(),
            it.next().unwrap_or_default(),
            it.next(),
        );
        let dir = self.directory();
        let store = super::authz::DirSecrets {
            dir: &dir,
            now_ms: self.now_ms(),
        };
        let ok = !ak.is_empty()
            && store
                .secret(ak)
                .is_some_and(|s| ct_eq(s.as_bytes(), secret.as_bytes()))
            && match store.session_token(ak) {
                None => session.is_none(),
                Some(t) => session.is_some_and(|s| ct_eq(t.as_bytes(), s.as_bytes())),
            };
        if !ok {
            return Err("the bearer credentials are not valid".into());
        }
        Ok(AuthContext {
            access_key: ak.to_string(),
            payload: Payload::Unsigned,
            signer: ChunkSigner::unused(),
        })
    }

    /// Answers `POST /flashscribe/mcp` with a bearer token, before SigV4.
    pub(super) async fn mcp_with_bearer(
        &self,
        parts: &http::request::Parts,
        body: Raw,
        token: &str,
    ) -> Resp {
        match self.mcp_bearer(token) {
            Ok(auth) => self.mcp(parts, body, &auth).await,
            Err(e) => unauthorized(&e),
        }
    }

    /// Answers `POST /flashscribe/mcp` for an authenticated request.
    pub(super) async fn mcp(
        &self,
        parts: &http::request::Parts,
        body: Raw,
        auth: &AuthContext,
    ) -> Resp {
        if parts.method != Method::POST {
            return not_allowed();
        }
        if auth.access_key.is_empty() {
            return unauthorized("the MCP server needs credentials (SigV4 or a bearer token)");
        }
        let caller = match self.caller(auth) {
            Ok(c) => c,
            Err(e) => return unauthorized(&e.message),
        };
        if let Some(v) = header(&parts.headers, "mcp-protocol-version")
            && !VERSIONS.contains(&v)
        {
            return json_body(
                400,
                &rpc_error(
                    &Value::Null,
                    -32600,
                    &format!("unsupported MCP-Protocol-Version {v}"),
                ),
            );
        }
        let raw = match self.collect(body, &parts.headers, auth, MAX_BODY).await {
            Ok(r) => r,
            Err(e) => {
                return json_body(e.status, &rpc_error(&Value::Null, -32600, &s3_message(&e)));
            }
        };
        let Ok(msg) = serde_json::from_slice::<Value>(&raw) else {
            return json_body(400, &rpc_error(&Value::Null, -32700, "parse error"));
        };
        match msg {
            Value::Array(batch) => {
                if batch.is_empty() {
                    return json_body(400, &rpc_error(&Value::Null, -32600, "empty batch"));
                }
                let mut out = Vec::new();
                for m in &batch {
                    if let Some(r) = self.mcp_message(parts, auth, &caller, m).await {
                        out.push(r);
                    }
                }
                if out.is_empty() {
                    super::empty(202)
                } else {
                    json_body(200, &Value::Array(out))
                }
            }
            m => match self.mcp_message(parts, auth, &caller, &m).await {
                Some(r) => json_body(200, &r),
                // Notifications and responses: accepted, nothing to say.
                None => super::empty(202),
            },
        }
    }

    /// One JSON-RPC message; `None` for notifications and responses.
    async fn mcp_message(
        &self,
        parts: &http::request::Parts,
        auth: &AuthContext,
        caller: &Caller,
        m: &Value,
    ) -> Option<Value> {
        let id = m.get("id").cloned();
        if !m.is_object() || m["jsonrpc"] != "2.0" {
            return Some(rpc_error(
                id.as_ref().unwrap_or(&Value::Null),
                -32600,
                "not a JSON-RPC 2.0 message",
            ));
        }
        let Some(method) = m["method"].as_str() else {
            // A response to a server request (we send none).
            return None;
        };
        // Notifications (`notifications/initialized`, cancellations...).
        let id = id?;
        let params = m.get("params").cloned().unwrap_or(json!({}));
        Some(match method {
            "initialize" => {
                let asked = params["protocolVersion"].as_str().unwrap_or_default();
                let version = if VERSIONS.contains(&asked) {
                    asked
                } else {
                    VERSIONS[0]
                };
                rpc_result(
                    &id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {
                            "name": "flashscribe",
                            "title": "Flashscribe object store",
                            "version": env!("CARGO_PKG_VERSION"),
                        },
                        "instructions": INSTRUCTIONS,
                    }),
                )
            }
            "ping" => rpc_result(&id, json!({})),
            "tools/list" => rpc_result(&id, json!({"tools": tools(self.cfg.mcp_writes)})),
            "tools/call" => {
                let Some(name) = params["name"].as_str() else {
                    return Some(rpc_error(&id, -32602, "tools/call needs a tool name"));
                };
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                if !args.is_object() {
                    return Some(rpc_error(&id, -32602, "arguments must be an object"));
                }
                let out = match name {
                    "list" => self.tool_list(parts, auth, &args).await,
                    "get_object" => self.tool_get(parts, auth, &args).await,
                    "put_object" => self.tool_put(parts, auth, &args).await,
                    "search" => self.tool_search(auth, caller, &args).await,
                    "graph_neighbors" => self.tool_graph(auth, caller, &args).await,
                    "sql" => self.tool_sql(parts, auth, &args).await,
                    "explain_access" => self.tool_explain(parts, caller, &args),
                    "prompt_object" => self.tool_ai(parts, auth, "prompt-object", &args).await,
                    "recall" => self.tool_ai(parts, auth, "memory/recall", &args).await,
                    "remember" => self.tool_ai(parts, auth, "memory/remember", &args).await,
                    "forget" => self.tool_ai(parts, auth, "memory/forget", &args).await,
                    _ => return Some(rpc_error(&id, -32602, &format!("unknown tool {name}"))),
                };
                rpc_result(
                    &id,
                    match out {
                        Ok(v) => tool_ok(v),
                        Err(e) => tool_err(e),
                    },
                )
            }
            _ => rpc_error(&id, -32601, &format!("method {method} not found")),
        })
    }

    /// Runs an S3 request as the caller through the regular request path.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn mcp_s3(
        &self,
        outer: &http::request::Parts,
        auth: &AuthContext,
        method: Method,
        bucket: &str,
        key: &str,
        query: &[(&str, String)],
        headers: &[(&str, String)],
        body: Vec<u8>,
    ) -> Result<Resp, S3Error> {
        let path = match (bucket.is_empty(), key.is_empty()) {
            (true, _) => "/".to_string(),
            (false, true) => format!("/{bucket}"),
            (false, false) => format!("/{bucket}/{key}"),
        };
        let mut uri = match (bucket.is_empty(), key.is_empty()) {
            (true, _) => "/".to_string(),
            (false, true) => format!("/{}", uri_encode(bucket, true)),
            (false, false) => format!("/{}/{}", uri_encode(bucket, true), uri_encode(key, false)),
        };
        if !query.is_empty() {
            let qs: Vec<String> = query
                .iter()
                .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
                .collect();
            uri = format!("{uri}?{}", qs.join("&"));
        }
        let mut b = http::Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        let (mut parts, ()) = b
            .body(())
            .map_err(|e| S3Error::invalid_argument(e.to_string()))?
            .into_parts();
        if let Some(a) = outer.extensions.get::<std::net::SocketAddr>() {
            parts.extensions.insert(*a);
        }
        let inner = AuthContext {
            access_key: auth.access_key.clone(),
            payload: Payload::Unsigned,
            signer: ChunkSigner::unused(),
        };
        let q = Query(
            query
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
        );
        let info = Mutex::new(ReqInfo::default());
        self.s3_op(
            &parts,
            &path,
            q,
            Raw::Bytes(Some(Bytes::from(body))),
            &inner,
            &info,
        )
        .await
    }

    async fn tool_list(
        &self,
        parts: &http::request::Parts,
        auth: &AuthContext,
        args: &Value,
    ) -> Result<Value, String> {
        let bucket = str_arg(args, "bucket").unwrap_or_default();
        if bucket.is_empty() {
            let r = self
                .mcp_s3(parts, auth, Method::GET, "", "", &[], &[], Vec::new())
                .await
                .map_err(|e| s3_message(&e))?;
            let (xml, _) = read_body(r, 16 << 20).await?;
            let xml = String::from_utf8_lossy(&xml);
            let buckets: Vec<Value> = crate::xml::elements(&xml, "Bucket")
                .into_iter()
                .map(|b| {
                    json!({
                        "name": crate::xml::element_text(b, "Name").flatten(),
                        "created": crate::xml::element_text(b, "CreationDate").flatten(),
                    })
                })
                .collect();
            return Ok(json!({ "buckets": buckets }));
        }
        let max = args["maxKeys"]
            .as_u64()
            .unwrap_or(LIST_DEFAULT)
            .clamp(1, LIST_LIMIT);
        let mut q: Vec<(&str, String)> = vec![
            ("list-type", "2".into()),
            ("max-keys", max.to_string()),
            (
                "delimiter",
                str_arg(args, "delimiter").unwrap_or("/").to_string(),
            ),
        ];
        if let Some(p) = str_arg(args, "prefix") {
            q.push(("prefix", p.to_string()));
        }
        if let Some(t) = str_arg(args, "continuationToken") {
            q.push(("continuation-token", t.to_string()));
        }
        q.retain(|(k, v)| *k != "delimiter" || !v.is_empty());
        let r = self
            .mcp_s3(parts, auth, Method::GET, bucket, "", &q, &[], Vec::new())
            .await
            .map_err(|e| s3_message(&e))?;
        let (xml, _) = read_body(r, 64 << 20).await?;
        let xml = String::from_utf8_lossy(&xml);
        let text = |x: &str, t: &str| crate::xml::element_text(x, t).flatten();
        let objects: Vec<Value> = crate::xml::elements(&xml, "Contents")
            .into_iter()
            .map(|c| {
                json!({
                    "key": text(c, "Key"),
                    "size": text(c, "Size").and_then(|s| s.parse::<u64>().ok()),
                    "lastModified": text(c, "LastModified"),
                    "etag": text(c, "ETag").map(|e| e.trim_matches('"').to_string()),
                })
            })
            .collect();
        let prefixes: Vec<Value> = crate::xml::elements(&xml, "CommonPrefixes")
            .into_iter()
            .filter_map(|c| text(c, "Prefix"))
            .map(Value::String)
            .collect();
        Ok(json!({
            "bucket": bucket,
            "prefix": str_arg(args, "prefix").unwrap_or(""),
            "objects": objects,
            "prefixes": prefixes,
            "isTruncated": text(&xml, "IsTruncated").as_deref() == Some("true"),
            "nextContinuationToken": text(&xml, "NextContinuationToken"),
        }))
    }

    async fn tool_get(
        &self,
        parts: &http::request::Parts,
        auth: &AuthContext,
        args: &Value,
    ) -> Result<Value, String> {
        let (bucket, key) = (need(args, "bucket")?, need(args, "key")?);
        let max = args["maxBytes"]
            .as_u64()
            .unwrap_or(GET_DEFAULT)
            .clamp(1, GET_LIMIT);
        let extract = args["extract"].as_bool().unwrap_or(false);
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(v) = str_arg(args, "versionId") {
            q.push(("versionId", v.to_string()));
        }
        let mut h: Vec<(&str, String)> = Vec::new();
        let offset = args["offset"].as_u64();
        let length = args["length"].as_u64().filter(|l| *l > 0);
        if offset.is_some() || length.is_some() {
            let start = offset.unwrap_or(0);
            h.push((
                "range",
                match length {
                    Some(l) => format!("bytes={start}-{}", start + l - 1),
                    None => format!("bytes={start}-"),
                },
            ));
        }
        let r = self
            .mcp_s3(parts, auth, Method::GET, bucket, key, &q, &h, Vec::new())
            .await
            .map_err(|e| s3_message(&e))?;
        let content_type = resp_header(&r, "content-type").unwrap_or_default();
        let size = resp_header(&r, "content-range")
            .and_then(|c| c.rsplit('/').next().and_then(|s| s.parse::<u64>().ok()))
            .or_else(|| resp_header(&r, "content-length").and_then(|s| s.parse().ok()));
        let mut meta = json!({
            "bucket": bucket,
            "key": key,
            "versionId": resp_header(&r, "x-amz-version-id"),
            "etag": resp_header(&r, "etag").map(|e| e.trim_matches('"').to_string()),
            "contentType": content_type,
            "size": size,
            "contentRange": resp_header(&r, "content-range"),
        });
        let (data, truncated) = read_body(r, usize::try_from(max).unwrap_or(usize::MAX)).await?;
        meta["returnedBytes"] = json!(data.len());
        meta["truncated"] = json!(truncated);
        if extract {
            if truncated {
                return Err(format!(
                    "the object is larger than maxBytes ({max}); raise maxBytes (up to {GET_LIMIT}) to extract its text"
                ));
            }
            let Some((kind, text)) = fs_search::extract::extract(&content_type, key, &data) else {
                return Err("no text could be extracted from this object".into());
            };
            meta["extracted"] = json!(kind.name());
            meta["text"] = json!(text);
            return Ok(meta);
        }
        if let Some(t) =
            utf8_prefix(&data, truncated).filter(|t| text_like(&content_type) || !t.contains('\0'))
        {
            meta["text"] = json!(t);
        } else {
            meta["base64"] = json!(base64::engine::general_purpose::STANDARD.encode(&data));
        }
        Ok(meta)
    }

    /// `prompt_object`, `recall`, and (with writes on) `remember` and
    /// `forget`: the AI API's operations, as the caller.
    async fn tool_ai(
        &self,
        parts: &http::request::Parts,
        auth: &AuthContext,
        op: &str,
        args: &Value,
    ) -> Result<Value, String> {
        let writes = matches!(op, "memory/remember" | "memory/forget");
        if writes && !self.cfg.mcp_writes {
            return Err(
                "writes through MCP are turned off on this server (FLASHSCRIBE_MCP_WRITES=on turns them on)"
                    .into(),
            );
        }
        self.agent_api(parts, auth, op, args)
            .await
            .map_err(|e| s3_message(&e))
    }

    async fn tool_put(
        &self,
        parts: &http::request::Parts,
        auth: &AuthContext,
        args: &Value,
    ) -> Result<Value, String> {
        if !self.cfg.mcp_writes {
            return Err(
                "writes through MCP are turned off on this server (FLASHSCRIBE_MCP_WRITES=on turns them on)"
                    .into(),
            );
        }
        let (bucket, key) = (need(args, "bucket")?, need(args, "key")?);
        let data = match (str_arg(args, "text"), str_arg(args, "base64")) {
            (Some(t), None) => t.as_bytes().to_vec(),
            (None, Some(b)) => base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .map_err(|_| "`base64` is not valid base64".to_string())?,
            _ => return Err("give exactly one of `text` and `base64`".into()),
        };
        let mut h: Vec<(&str, String)> = vec![("content-length", data.len().to_string())];
        let ct = str_arg(args, "contentType")
            .map(str::to_string)
            .or_else(|| str_arg(args, "text").map(|_| "text/plain; charset=utf-8".to_string()));
        if let Some(ct) = ct {
            h.push(("content-type", ct));
        }
        let r = self
            .mcp_s3(parts, auth, Method::PUT, bucket, key, &[], &h, data)
            .await
            .map_err(|e| s3_message(&e))?;
        Ok(json!({
            "bucket": bucket,
            "key": key,
            "etag": resp_header(&r, "etag").map(|e| e.trim_matches('"').to_string()),
            "versionId": resp_header(&r, "x-amz-version-id"),
            "seq": resp_header(&r, "x-flashscribe-seq").and_then(|s| s.parse::<u64>().ok()),
        }))
    }

    async fn tool_search(
        &self,
        auth: &AuthContext,
        caller: &Caller,
        args: &Value,
    ) -> Result<Value, String> {
        let mut req = json!({
            "bucket": need(args, "bucket")?,
            "query": need(args, "query")?,
            "k": args["k"].as_u64().unwrap_or(10).clamp(1, 100),
        });
        for f in ["mode", "prefix", "minSeq", "expand"] {
            if let Some(v) = args.get(f) {
                req[f] = v.clone();
            }
        }
        self.search_query(caller, &auth.access_key, &req)
            .await
            .map_err(|e| s3_message(&e))
    }

    async fn tool_graph(
        &self,
        auth: &AuthContext,
        caller: &Caller,
        args: &Value,
    ) -> Result<Value, String> {
        let mut req = json!({"bucket": need(args, "bucket")?});
        match (args["node"].as_str(), args["key"].as_str()) {
            (Some(n), _) => req["node"] = json!(n),
            (None, Some(k)) => req["key"] = json!(k),
            _ => return Err("key or node is required".into()),
        }
        if let Some(k) = args.get("kinds") {
            req["kinds"] = k.clone();
        }
        let depth = args["depth"].as_u64().unwrap_or(1).clamp(1, 3);
        let limit = args["limit"].as_u64().unwrap_or(50).clamp(1, 200);
        req["limit"] = json!(limit);
        let op = if depth == 1 {
            "neighbors"
        } else {
            req["depth"] = json!(depth);
            "subgraph"
        };
        self.graph_query(caller, &auth.access_key, op, &req)
            .await
            .map_err(|e| s3_message(&e))
    }

    async fn tool_sql(
        &self,
        parts: &http::request::Parts,
        auth: &AuthContext,
        args: &Value,
    ) -> Result<Value, String> {
        let (bucket, key) = (need(args, "bucket")?, need(args, "key")?);
        let expression = need(args, "expression")?;
        let lower = key.to_ascii_lowercase();
        let (base, ext_compression) = if let Some(b) = lower.strip_suffix(".gz") {
            (b.to_string(), "GZIP")
        } else if let Some(b) = lower.strip_suffix(".bz2") {
            (b.to_string(), "BZIP2")
        } else {
            (lower.clone(), "NONE")
        };
        let format = match str_arg(args, "format") {
            Some(f) => f.to_ascii_lowercase(),
            None => {
                let ct = self
                    .store
                    .head_object(bucket, key)
                    .map(|r| r.content_type.to_ascii_lowercase())
                    .unwrap_or_default();
                if base.ends_with(".parquet") || ct.contains("parquet") {
                    "parquet".into()
                } else if base.ends_with(".jsonl") || base.ends_with(".ndjson") {
                    "jsonl".into()
                } else if base.ends_with(".json") || ct.contains("json") {
                    "json".into()
                } else {
                    "csv".into()
                }
            }
        };
        let compression = str_arg(args, "compression").unwrap_or(ext_compression);
        if !matches!(compression, "NONE" | "GZIP" | "BZIP2") {
            return Err("compression is NONE, GZIP or BZIP2".into());
        }
        let esc = crate::xml::escape;
        let input = match format.as_str() {
            "csv" => {
                let header_info = str_arg(args, "csvHeader").unwrap_or("USE");
                if !matches!(header_info, "USE" | "IGNORE" | "NONE") {
                    return Err("csvHeader is USE, IGNORE or NONE".into());
                }
                let delim = str_arg(args, "csvDelimiter").unwrap_or(",");
                format!(
                    "<CSV><FileHeaderInfo>{header_info}</FileHeaderInfo><FieldDelimiter>{}</FieldDelimiter></CSV>",
                    esc(delim)
                )
            }
            // A JSON document, or one per line: S3 Select reads a stream
            // of documents either way ("LINES" also covers one document).
            "json" => "<JSON><Type>DOCUMENT</Type></JSON>".into(),
            "jsonl" => "<JSON><Type>LINES</Type></JSON>".into(),
            "parquet" => "<Parquet/>".into(),
            f => return Err(format!("unknown format {f} (csv, json, jsonl or parquet)")),
        };
        let compression = if format == "parquet" {
            String::new()
        } else {
            format!("<CompressionType>{compression}</CompressionType>")
        };
        let xml = format!(
            "<SelectObjectContentRequest><Expression>{}</Expression><ExpressionType>SQL</ExpressionType>\
<InputSerialization>{compression}{input}</InputSerialization>\
<OutputSerialization><JSON><RecordDelimiter>\n</RecordDelimiter></JSON></OutputSerialization></SelectObjectContentRequest>",
            esc(expression)
        );
        let q = [("select", String::new()), ("select-type", "2".to_string())];
        let r = self
            .mcp_s3(
                parts,
                auth,
                Method::POST,
                bucket,
                key,
                &q,
                &[("content-type", "application/xml".into())],
                xml.into_bytes(),
            )
            .await
            .map_err(|e| s3_message(&e))?;
        let (stream, over) = read_body(r, SQL_READ_LIMIT).await?;
        if over {
            return Err("the answer is too large; narrow the query or add LIMIT".into());
        }
        let msgs = crate::select::event::decode(&stream)?;
        let mut records = Vec::new();
        let mut scanned = None;
        for m in &msgs {
            if m.header(":message-type") == Some("error") {
                return Err(format!(
                    "{}: {}",
                    m.header(":error-code").unwrap_or("SelectError"),
                    m.header(":error-message").unwrap_or("the query failed")
                ));
            }
            match m.header(":event-type") {
                Some("Records") => records.extend_from_slice(&m.payload),
                Some("Stats") => {
                    let s = String::from_utf8_lossy(&m.payload);
                    scanned = crate::xml::element_text(&s, "BytesScanned")
                        .flatten()
                        .and_then(|v| v.parse::<u64>().ok());
                }
                _ => {}
            }
        }
        let text = String::from_utf8_lossy(&records);
        let mut rows = Vec::new();
        let mut used = 0usize;
        let mut truncated = false;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            used += line.len();
            if used > SQL_ROWS_BYTES {
                truncated = true;
                break;
            }
            rows.push(serde_json::from_str::<Value>(line).unwrap_or_else(|_| json!(line)));
        }
        Ok(json!({
            "bucket": bucket,
            "key": key,
            "format": format,
            "rows": rows,
            "rowCount": rows.len(),
            "truncated": truncated,
            "bytesScanned": scanned,
        }))
    }

    fn tool_explain(
        &self,
        parts: &http::request::Parts,
        caller: &Caller,
        args: &Value,
    ) -> Result<Value, String> {
        let action = need(args, "action")?;
        if !action.contains(':') {
            return Err("`action` is a namespaced action such as s3:GetObject".into());
        }
        let bucket = str_arg(args, "bucket").unwrap_or_default();
        let key = str_arg(args, "key").unwrap_or_default();
        let target = match str_arg(args, "user").filter(|u| !u.is_empty()) {
            Some(u) if Some(u) != caller.id.as_ref().map(|i| i.access_key.as_str()) => {
                if !self.admin_allowed(caller, "admin:GetUser") {
                    return Err("explaining another user's access needs admin:GetUser".to_string());
                }
                Caller {
                    id: Some(
                        self.directory()
                            .resolve(u)
                            .ok_or_else(|| format!("no user with access key {u}"))?,
                    ),
                }
            }
            _ => caller.clone(),
        };
        let b = if bucket.is_empty() {
            None
        } else {
            self.store.head_bucket(bucket).ok()
        };
        let obj = if key.is_empty() || b.is_none() {
            None
        } else {
            self.store.head_object(bucket, key).ok()
        };
        let peer = parts
            .extensions
            .get::<std::net::SocketAddr>()
            .map(std::net::SocketAddr::ip);
        let ctx = self.context(
            &target,
            &HeaderMap::new(),
            &Query(Vec::new()),
            peer,
            obj.as_ref(),
        );
        let mut why = Map::new();
        let system = super::search::is_system_bucket(bucket);
        let allowed = if system {
            why.insert(
                "reason".into(),
                json!(
                    "a system bucket: only the server writes it, and only the root user reads it"
                ),
            );
            target.is_root() && matches!(action, "s3:GetObject" | "s3:ListBucket")
        } else {
            self.decide(
                &target,
                action,
                !key.is_empty(),
                bucket,
                key,
                b.as_ref(),
                obj.as_ref(),
                &ctx,
                Some(&mut why),
            )
            .is_ok()
        };
        let principal = target.id.as_ref().map_or(json!({"anonymous": true}), |i| {
            json!({
                "accessKey": i.access_key,
                "user": i.user,
                "kind": format!("{:?}", i.kind),
                "groups": i.groups,
            })
        });
        let mut out = json!({
            "principal": principal,
            "action": action,
            "bucket": bucket,
            "key": key,
            "bucketExists": bucket.is_empty() || b.is_some(),
            "objectExists": if key.is_empty() { Value::Null } else { json!(obj.is_some()) },
            "allowed": allowed,
        });
        if let Some(o) = out.as_object_mut() {
            o.extend(why);
        }
        Ok(out)
    }
}
