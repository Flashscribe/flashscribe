//! GET with `lambdaArn`: the object as an Object Lambda webhook transforms it.
//!
//! The request is authorized as a GetObject first. The webhook gets an
//! event shaped as S3 Object Lambda's (`getObjectContext` with a presigned
//! `inputS3Url` valid for an hour, `outputRoute`, `outputToken`;
//! `userRequest`, `userIdentity`, `configuration`, `protocolVersion`) and
//! answers with the transformed content and the route and token in
//! `x-amz-request-route` / `x-amz-request-token`. An answer without them
//! is refused. An error is forwarded: the webhook's status, or
//! `x-amz-fwd-status` with `x-amz-fwd-error-code` and
//! `x-amz-fwd-error-message`.

use std::io::Read;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use serde_json::json;

use super::{Query, Resp, S3Body, S3Service};
use crate::error::S3Error;
use fs_core_io::Disk;

/// Headers of the webhook's answer passed on to the client.
const PASSED: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "content-disposition",
    "cache-control",
    "expires",
    "etag",
    "last-modified",
];

fn xml_error(status: u16, code: &str, message: &str, resource: &str) -> Resp {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource></Error>",
        crate::xml::escape(code),
        crate::xml::escape(message),
        crate::xml::escape(resource)
    );
    let mut r = Response::new(S3Body::Full(Some(Bytes::from(body))));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    r.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/xml"));
    r
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// The configured Object Lambda ARNs.
    pub fn lambda_arns(&self) -> Vec<String> {
        self.cfg.lambdas.iter().map(|l| l.arn()).collect()
    }

    pub(super) async fn lambda_get(
        &self,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        access_key: &str,
    ) -> Result<Resp, S3Error> {
        let arn = q.get("lambdaArn").unwrap_or("");
        let lambda = self
            .cfg
            .lambdas
            .iter()
            .find(|l| l.arn() == arn)
            .cloned()
            .ok_or_else(|| S3Error::invalid_argument(format!("no Object Lambda {arn}")))?;
        // The object must exist (and be readable): its absence is the
        // usual NoSuchKey, not the webhook's business.
        let vid = super::version_param(q)?;
        self.store
            .open_version(bucket, key, vid.as_deref())
            .await
            .map_err(S3Error::from)?;

        let header = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
        let host = header("host").unwrap_or("localhost").to_string();
        let scheme = if self.cfg.tls { "https" } else { "http" };
        // Virtual-host style requests name the bucket in the host.
        let vhost = self
            .cfg
            .domain
            .as_deref()
            .is_some_and(|d| host.split(':').next() == Some(&format!("{bucket}.{d}")));
        let path = if vhost {
            format!("/{key}")
        } else {
            format!("/{bucket}/{key}")
        };
        let signer = fs_client::sign::Signer {
            access_key: self.iam_root.access_key.clone(),
            secret_key: self.iam_root.secret_key.clone(),
            region: self.cfg.region.clone(),
            session_token: None,
        };
        let extra: Vec<(String, String)> = vid
            .iter()
            .map(|v| ("versionId".to_string(), v.clone()))
            .collect();
        let now = self.now_ms() / 1000;
        let input = format!(
            "{scheme}://{host}{}?{}",
            fs_client::sign::uri_encode(&path, false),
            signer.presign_with("GET", &host, &path, &extra, 3600, now)
        );
        let route = format!("{:016x}{:016x}", self.entropy(), self.entropy());
        let token = format!("{:016x}{:016x}", self.entropy(), self.entropy());
        let mut user_headers = serde_json::Map::new();
        for (n, v) in headers {
            if n == "authorization" || n.as_str().starts_with("x-amz-security") {
                continue;
            }
            if let Ok(v) = v.to_str() {
                user_headers.insert(n.to_string(), json!(v));
            }
        }
        let query: Vec<String> =
            q.0.iter()
                .filter(|(k, _)| !k.starts_with("X-Amz-"))
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        fs_client::sign::uri_encode(k, true),
                        fs_client::sign::uri_encode(v, true)
                    )
                })
                .collect();
        let event = json!({
            "xAmzRequestId": route,
            "getObjectContext": {
                "inputS3Url": input,
                "outputRoute": route,
                "outputToken": token,
            },
            "configuration": {
                "accessPointArn": arn,
                "supportingAccessPointArn": arn,
                "payload": "",
            },
            "userRequest": {
                "url": format!("{scheme}://{host}{}?{}", fs_client::sign::uri_encode(&path, false), query.join("&")),
                "headers": user_headers,
            },
            "userIdentity": {
                "type": if access_key.is_empty() { "AnonymousUser" } else { "IAMUser" },
                "principalId": access_key,
                "accessKeyId": access_key,
            },
            "protocolVersion": "1.00",
        });

        let resource = format!("/{bucket}/{key}");
        let answer = tokio::task::spawn_blocking(move || lambda.call(&event))
            .await
            .map_err(|e| S3Error::internal().with_message(e.to_string()))?;
        let answer = match answer {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{e}");
                return Ok(xml_error(
                    502,
                    "LambdaUnavailable",
                    "the Object Lambda webhook did not answer",
                    &resource,
                ));
            }
        };
        let get = |n: &str| {
            answer
                .headers
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.as_str())
        };
        // A forwarded error (or any status but 200).
        let fwd: Option<u16> = get("x-amz-fwd-status").and_then(|s| s.parse().ok());
        if answer.status != 200 || fwd.is_some_and(|s| s >= 300) {
            let status = fwd.unwrap_or(answer.status);
            let code = get("x-amz-fwd-error-code")
                .unwrap_or("LambdaError")
                .to_string();
            let mut msg = get("x-amz-fwd-error-message").map(str::to_string);
            if msg.is_none() {
                let mut text = String::new();
                let _ = answer.body.take(4096).read_to_string(&mut text);
                msg = Some(if text.is_empty() {
                    format!("the Object Lambda webhook answered {}", answer.status)
                } else {
                    text
                });
            }
            return Ok(xml_error(
                status,
                &code,
                msg.as_deref().unwrap_or_default(),
                &resource,
            ));
        }
        if get("x-amz-request-route") != Some(route.as_str())
            || get("x-amz-request-token") != Some(token.as_str())
        {
            return Ok(xml_error(
                502,
                "LambdaResponseInvalid",
                "the Object Lambda answer does not carry the request's route and token",
                &resource,
            ));
        }
        let mut h = HeaderMap::new();
        for (n, v) in &answer.headers {
            if (PASSED.contains(&n.as_str()) || n.starts_with("x-amz-meta-"))
                && let (Ok(n), Ok(v)) = (
                    http::header::HeaderName::from_bytes(n.as_bytes()),
                    HeaderValue::from_str(v),
                )
            {
                h.insert(n, v);
            }
        }
        let status = fwd.unwrap_or(200);
        let mut body = answer.body;
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(4);
        tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                match body.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx
                            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(e));
                        break;
                    }
                }
            }
        });
        let mut r = Response::new(S3Body::Stream(rx));
        *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
        *r.headers_mut() = h;
        Ok(r)
    }
}
