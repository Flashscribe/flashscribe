//! Bucket event notifications: the `NotificationConfiguration` (targets
//! named by MinIO-style ARNs such as `arn:minio:sqs::1:webhook`), event
//! generation in the AWS S3 event record format, the replicated delivery
//! outbox (the server's worker delivers it), and `ListenBucketNotification`
//! streaming (`GET /bucket?events=...`, used by `fsc watch` and `mc watch`).

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Response};
use serde_json::{Value, json};

use fs_core_io::Disk;
use fs_store::ObjectRecord;

use super::{Query, Resp, S3Body, S3Service, header, hv};
use crate::config;
use crate::error::S3Error;

/// One configured notification rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    pub id: String,
    pub arn: String,
    pub events: Vec<String>,
    pub prefix: String,
    pub suffix: String,
}

/// Event names S3 defines (patterns may end in `*`).
const EVENTS: &[&str] = &[
    "s3:ObjectCreated:*",
    "s3:ObjectCreated:Put",
    "s3:ObjectCreated:Post",
    "s3:ObjectCreated:Copy",
    "s3:ObjectCreated:CompleteMultipartUpload",
    "s3:ObjectCreated:PutTagging",
    "s3:ObjectCreated:DeleteTagging",
    "s3:ObjectCreated:PutRetention",
    "s3:ObjectCreated:PutLegalHold",
    "s3:ObjectRemoved:*",
    "s3:ObjectRemoved:Delete",
    "s3:ObjectRemoved:DeleteMarkerCreated",
    "s3:ObjectAccessed:*",
    "s3:ObjectAccessed:Get",
    "s3:ObjectAccessed:Head",
    "s3:ObjectTagging:*",
    "s3:ObjectTagging:Put",
    "s3:ObjectTagging:Delete",
];

fn invalid_arn() -> S3Error {
    S3Error::invalid_argument(
        "A specified destination ARN does not exist or is not well-formed. Verify the destination ARN.",
    )
}

/// Whether event `name` matches `pattern` (`s3:ObjectCreated:*` style).
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(p) => name.starts_with(p),
        None => pattern == name,
    }
}

/// Parses a `NotificationConfiguration`; `known` lists the configured target ARNs.
pub(crate) fn parse(doc: &str, known: &[String]) -> Result<Vec<Rule>, S3Error> {
    let d = config::parse(doc)?;
    let root = d.root_element();
    if root.tag_name().name() != "NotificationConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let mut rules = Vec::new();
    for (kind, arn_tag) in [
        ("QueueConfiguration", "Queue"),
        ("TopicConfiguration", "Topic"),
        ("CloudFunctionConfiguration", "CloudFunction"),
    ] {
        for c in config::children(root, kind) {
            let arn = config::child_text(c, arn_tag).ok_or_else(S3Error::malformed_xml)?;
            if !known.contains(&arn) {
                return Err(invalid_arn());
            }
            let events: Vec<String> = config::children(c, "Event")
                .map(|e| e.text().unwrap_or("").trim().to_string())
                .collect();
            if events.is_empty() {
                return Err(S3Error::malformed_xml());
            }
            if let Some(bad) = events.iter().find(|e| !EVENTS.contains(&e.as_str())) {
                return Err(S3Error::invalid_argument(format!(
                    "The event {bad} is not supported"
                )));
            }
            let (mut prefix, mut suffix) = (String::new(), String::new());
            if let Some(f) = config::children(c, "Filter").next()
                && let Some(k) = config::children(f, "S3Key").next()
            {
                for r in config::children(k, "FilterRule") {
                    let name = config::child_text(r, "Name").unwrap_or_default();
                    let value = config::child_text(r, "Value").unwrap_or_default();
                    match name.to_ascii_lowercase().as_str() {
                        "prefix" => prefix = value,
                        "suffix" => suffix = value,
                        _ => {
                            return Err(S3Error::invalid_argument(
                                "filter rule name must be prefix or suffix",
                            ));
                        }
                    }
                }
            }
            rules.push(Rule {
                id: config::child_text(c, "Id")
                    .unwrap_or_else(|| format!("{kind}-{}", rules.len() + 1)),
                arn,
                events,
                prefix,
                suffix,
            });
        }
    }
    Ok(rules)
}

/// What happened, for one object.
#[derive(Debug, Clone, Default)]
pub(crate) struct Happened {
    /// `s3:ObjectCreated:Put` etc.
    pub name: String,
    pub bucket: String,
    pub key: String,
    pub access_key: String,
    pub source_ip: String,
    pub user_agent: String,
    pub request_id: String,
    /// Set for created/accessed events (from the store).
    pub record: Option<ObjectRecord>,
    /// Version id of a delete marker created / version removed.
    pub version_id: Option<String>,
}

/// A response streaming one JSON line per broadcast item that `line` keeps
/// (`None` skips it), with a blank line every 10 s while idle so proxies
/// keep the connection open. Ends when the client goes away. Items missed
/// because the client reads too slowly are skipped, or reported as
/// `{"dropped": n}` lines with `report_drops`.
pub(super) fn json_lines<T: Clone + Send + 'static>(
    mut rx: tokio::sync::broadcast::Receiver<T>,
    report_drops: bool,
    mut line: impl FnMut(T) -> Option<String> + Send + 'static,
) -> Resp {
    let (tx, body) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let next = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await;
            let text = match next {
                Err(_) => " \n".to_string(),
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                    if !report_drops {
                        continue;
                    }
                    format!("{}\n", json!({ "dropped": n }))
                }
                Ok(Err(_)) => break,
                Ok(Ok(item)) => match line(item) {
                    Some(l) => format!("{l}\n"),
                    None => continue,
                },
            };
            if tx.send(Ok(Bytes::from(text))).await.is_err() {
                break;
            }
        }
    });
    let mut r = Response::new(S3Body::Stream(body));
    r.headers_mut()
        .insert("content-type", hv("application/json"));
    r
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Whether anything listens for events in `bucket`.
    pub(crate) fn events_wanted(&self, bucket: &str) -> bool {
        self.events.receiver_count() > 0
            || self.store.head_bucket(bucket).is_ok_and(|b| {
                b.config("notification")
                    .is_some_and(|d| d.contains("Configuration>"))
            })
    }

    fn record_json(&self, h: &Happened, rule_id: &str) -> Value {
        let now = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0);
        let mut object = json!({
            "key": crate::encode::uri_encode(&h.key, false),
            "sequencer": format!("{:016X}", self.clock.wall_unix_nanos() % u128::from(u64::MAX)),
        });
        if let Some(r) = &h.record {
            object["size"] = json!(super::compress::logical_size(r));
            object["eTag"] = json!(r.etag);
            object["contentType"] = json!(r.content_type);
            object["userMetadata"] = Value::Object(
                r.user_meta
                    .iter()
                    .map(|(k, v)| (format!("X-Amz-Meta-{k}"), json!(v)))
                    .collect(),
            );
            if !r.version_id.is_empty() {
                object["versionId"] = json!(r.version_id);
            }
        }
        if let Some(v) = &h.version_id {
            object["versionId"] = json!(v);
        }
        json!({
            "eventVersion": "2.0",
            "eventSource": "flashscribe:s3",
            "awsRegion": self.cfg.region,
            "eventTime": crate::time::iso8601(now),
            "eventName": h.name.trim_start_matches("s3:"),
            "userIdentity": {"principalId": h.access_key},
            "requestParameters": {"principalId": h.access_key, "region": self.cfg.region, "sourceIPAddress": h.source_ip},
            "responseElements": {"x-amz-request-id": h.request_id},
            "s3": {
                "s3SchemaVersion": "1.0",
                "configurationId": rule_id,
                "bucket": {"name": h.bucket, "ownerIdentity": {"principalId": h.access_key}, "arn": format!("arn:aws:s3:::{}", h.bucket)},
                "object": object,
            },
            "source": {"host": h.source_ip, "userAgent": h.user_agent},
        })
    }

    /// Queues an event for the bucket's matching rules and listeners.
    pub(crate) fn emit(&self, h: Happened) {
        if self.events.receiver_count() > 0 {
            let record = self.record_json(&h, "");
            let _ = self
                .events
                .send((h.bucket.clone(), h.name.clone(), h.key.clone(), record));
        }
        let Ok(b) = self.store.head_bucket(&h.bucket) else {
            return;
        };
        let Some(doc) = b.config("notification") else {
            return;
        };
        let Ok(rules) = parse(doc, &self.cfg.notify_arns) else {
            return;
        };
        let mut out = Vec::new();
        for r in rules.iter().filter(|r| {
            r.events.iter().any(|p| matches(p, &h.name))
                && h.key.starts_with(&r.prefix)
                && h.key.ends_with(&r.suffix)
        }) {
            let entry = json!({
                "arn": r.arn,
                "eventName": h.name,
                "key": format!("{}/{}", h.bucket, h.key),
                "record": self.record_json(&h, &r.id),
            });
            out.push(entry.to_string());
        }
        if !out.is_empty()
            && let Err(e) = self.store.events_enqueue(&out)
        {
            eprintln!("events: could not queue {} event(s): {e}", out.len());
        }
    }

    /// `GET /bucket?events=...`: streams matching events as JSON lines.
    pub(super) fn listen(&self, bucket: &str, q: &Query) -> Result<Resp, S3Error> {
        let patterns: Vec<String> =
            q.0.iter()
                .filter(|(k, _)| k == "events")
                .flat_map(|(_, v)| v.split(',').map(str::to_string).collect::<Vec<_>>())
                .filter(|e| !e.is_empty())
                .collect();
        if let Some(bad) = patterns.iter().find(|e| !EVENTS.contains(&e.as_str())) {
            return Err(S3Error::invalid_argument(format!(
                "The event {bad} is not supported"
            )));
        }
        if !bucket.is_empty() {
            self.store.head_bucket(bucket)?;
        }
        let prefix = q.get("prefix").unwrap_or("").to_string();
        let suffix = q.get("suffix").unwrap_or("").to_string();
        let bucket = bucket.to_string();
        Ok(json_lines(
            self.events.subscribe(),
            false,
            move |(b, name, key, record)| {
                let wanted = (bucket.is_empty() || b == bucket)
                    && (patterns.is_empty() || patterns.iter().any(|p| matches(p, &name)))
                    && key.starts_with(&prefix)
                    && key.ends_with(&suffix);
                wanted.then(|| json!({"Records": [record]}).to_string())
            },
        ))
    }

    /// Emits the event a finished request implies (called with its response).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn after_request(
        &self,
        method: &http::Method,
        api: &str,
        bucket: &str,
        key: &str,
        req_headers_copy: bool,
        status: u16,
        resp_headers: &HeaderMap,
        who: (&str, &str, &str, &str),
    ) {
        if !(200..300).contains(&status) || bucket.is_empty() || !self.events_wanted(bucket) {
            return;
        }
        let (access_key, source_ip, user_agent, request_id) = who;
        // POST Object: the key is in the Location header.
        let key = if key.is_empty() {
            match header(resp_headers, "location")
                .and_then(|l| l.strip_prefix(&format!("/{bucket}/")))
            {
                Some(k) if api == "putobject" => k.to_string(),
                _ => return,
            }
        } else {
            key.to_string()
        };
        let post = api == "putobject"
            && *method == http::Method::POST
            && header(resp_headers, "location").is_some();
        let name = match api {
            "putobject" if post => "s3:ObjectCreated:Post",
            "putobject" if req_headers_copy => "s3:ObjectCreated:Copy",
            "putobject" if *method == http::Method::POST => {
                "s3:ObjectCreated:CompleteMultipartUpload"
            }
            "putobject" if *method == http::Method::PUT => "s3:ObjectCreated:Put",
            "getobject" | "getobjectversion" if *method == http::Method::HEAD => {
                "s3:ObjectAccessed:Head"
            }
            "getobject" | "getobjectversion" => "s3:ObjectAccessed:Get",
            "deleteobject" | "deleteobjectversion" => {
                if header(resp_headers, "x-amz-delete-marker") == Some("true")
                    && api == "deleteobject"
                {
                    "s3:ObjectRemoved:DeleteMarkerCreated"
                } else {
                    "s3:ObjectRemoved:Delete"
                }
            }
            "putobjecttagging" | "putobjectversiontagging" => "s3:ObjectCreated:PutTagging",
            "deleteobjecttagging" | "deleteobjectversiontagging" => {
                "s3:ObjectCreated:DeleteTagging"
            }
            "putobjectretention" => "s3:ObjectCreated:PutRetention",
            "putobjectlegalhold" => "s3:ObjectCreated:PutLegalHold",
            _ => return,
        };
        let record = if name.starts_with("s3:ObjectRemoved") {
            None
        } else {
            self.store.head_object(bucket, &key).ok()
        };
        self.emit(Happened {
            name: name.to_string(),
            bucket: bucket.to_string(),
            key,
            access_key: access_key.to_string(),
            source_ip: source_ip.to_string(),
            user_agent: user_agent.to_string(),
            request_id: request_id.to_string(),
            record,
            version_id: header(resp_headers, "x-amz-version-id").map(str::to_string),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_matching() {
        let arn = "arn:minio:sqs::1:webhook".to_string();
        let doc = format!(
            "<NotificationConfiguration><QueueConfiguration><Id>r1</Id><Queue>{arn}</Queue><Event>s3:ObjectCreated:*</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value>img/</Value></FilterRule><FilterRule><Name>suffix</Name><Value>.jpg</Value></FilterRule></S3Key></Filter></QueueConfiguration></NotificationConfiguration>"
        );
        let rules = parse(&doc, std::slice::from_ref(&arn)).expect("parse");
        assert_eq!(rules[0].prefix, "img/");
        assert_eq!(rules[0].suffix, ".jpg");
        assert!(parse(&doc, &[]).is_err(), "unknown ARN");
        assert!(matches("s3:ObjectCreated:*", "s3:ObjectCreated:Put"));
        assert!(!matches("s3:ObjectCreated:Put", "s3:ObjectCreated:Copy"));
    }
}
