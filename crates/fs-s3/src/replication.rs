//! Bucket replication (M7): which versions go where, and the step that
//! sends one queued change to a remote bucket.
//!
//! A bucket's `ReplicationConfiguration` (S3's XML) names destination ARNs;
//! the remote targets they resolve to (endpoint, credentials, bucket, sync or
//! async) are kept with the bucket. Each change to a replicated bucket
//! (a new version, a delete marker, a version removed, tags or a lock changed)
//! queues one [`Task`] per matching target in the replicated outbox the
//! event notifications use. A worker on the coordinator delivers them per
//! target, in order, retrying with backoff; a sync target is also sent the
//! change before the request that made it returns.
//!
//! A replica keeps its source's version id, time and ETag, and lands at its
//! place in the target's version order (see `fs_meta::versions`), so two
//! buckets replicating to each other converge: both hold the same versions
//! in the same order. Writes that are themselves replicas are not queued
//! again, which keeps active-active replication from looping.

use fs_store::ObjectRecord;
use serde_json::{Value, json};

use crate::config::{child_text, children, parse};
use crate::error::S3Error;

/// Bucket configuration holding the remote targets (JSON).
pub const TARGETS_CONFIG: &str = "replication-targets";

/// One replication rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// `ID`.
    pub id: String,
    /// `Priority` (higher wins when rules overlap on one destination).
    pub priority: i64,
    /// `Status` is `Enabled`.
    pub enabled: bool,
    /// Key prefix filter.
    pub prefix: String,
    /// Tags that must all be present.
    pub tags: Vec<(String, String)>,
    /// `DeleteMarkerReplication` is `Enabled`.
    pub delete_markers: bool,
    /// `DeleteReplication` is `Enabled` (MinIO's extension: version deletes).
    pub deletes: bool,
    /// `ExistingObjectReplication` is `Enabled`.
    pub existing: bool,
    /// `Destination/Bucket`: a target ARN, or `arn:aws:s3:::bucket`.
    pub destination: String,
}

impl Rule {
    fn matches(&self, key: &str, tags: &[(String, String)]) -> bool {
        self.enabled && key.starts_with(&self.prefix) && self.tags.iter().all(|t| tags.contains(t))
    }
}

/// Parses a `ReplicationConfiguration` document.
pub fn parse_rules(doc: &str) -> Result<Vec<Rule>, S3Error> {
    let d = parse(doc)?;
    let root = d.root_element();
    if root.tag_name().name() != "ReplicationConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let status = |n: roxmltree::Node<'_, '_>, name: &str| {
        children(n, name)
            .next()
            .and_then(|c| child_text(c, "Status"))
            .is_some_and(|s| s == "Enabled")
    };
    let mut rules = Vec::new();
    for r in children(root, "Rule") {
        let mut prefix = child_text(r, "Prefix").unwrap_or_default();
        let mut tags = Vec::new();
        if let Some(f) = children(r, "Filter").next() {
            if let Some(p) = child_text(f, "Prefix") {
                prefix = p;
            }
            let tag = |t: roxmltree::Node<'_, '_>| {
                (
                    child_text(t, "Key").unwrap_or_default(),
                    child_text(t, "Value").unwrap_or_default(),
                )
            };
            tags.extend(children(f, "Tag").map(tag));
            if let Some(a) = children(f, "And").next() {
                if let Some(p) = child_text(a, "Prefix") {
                    prefix = p;
                }
                tags.extend(children(a, "Tag").map(tag));
            }
        }
        let destination = children(r, "Destination")
            .next()
            .and_then(|d| child_text(d, "Bucket"))
            .ok_or_else(S3Error::malformed_xml)?;
        rules.push(Rule {
            id: child_text(r, "ID").unwrap_or_default(),
            priority: child_text(r, "Priority")
                .and_then(|p| p.parse().ok())
                .unwrap_or(0),
            enabled: child_text(r, "Status").as_deref() == Some("Enabled"),
            prefix,
            tags,
            delete_markers: status(r, "DeleteMarkerReplication"),
            deletes: status(r, "DeleteReplication"),
            existing: status(r, "ExistingObjectReplication"),
            destination,
        });
    }
    if rules.is_empty() {
        return Err(S3Error::malformed_xml());
    }
    Ok(rules)
}

/// A remote bucket replicated to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `arn:minio:replication::<id>:<bucket>`, what rules name.
    pub arn: String,
    /// `http(s)://host:port` of the remote server.
    pub endpoint: String,
    /// Credentials with replication rights on the remote bucket.
    pub access_key: String,
    /// Secret.
    pub secret_key: String,
    /// The remote bucket.
    pub bucket: String,
    /// Replicate before acknowledging the write (falls back to the queue).
    pub sync: bool,
}

impl Target {
    /// As stored with the bucket.
    pub fn to_json(&self) -> Value {
        json!({"arn": self.arn, "endpoint": self.endpoint, "accessKey": self.access_key,
               "secretKey": self.secret_key, "bucket": self.bucket, "sync": self.sync})
    }

    /// From the stored form.
    pub fn from_json(v: &Value) -> Option<Self> {
        Some(Self {
            arn: v["arn"].as_str()?.to_string(),
            endpoint: v["endpoint"].as_str()?.to_string(),
            access_key: v["accessKey"].as_str()?.to_string(),
            secret_key: v["secretKey"].as_str().unwrap_or("").to_string(),
            bucket: v["bucket"].as_str()?.to_string(),
            sync: v["sync"].as_bool().unwrap_or(false),
        })
    }
}

/// The targets kept with a bucket (its `replication-targets` config).
pub fn targets(config: Option<&str>) -> Vec<Target> {
    config
        .and_then(|c| serde_json::from_str::<Value>(c).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(Target::from_json)
        .collect()
}

/// Serializes targets for the bucket config.
pub fn targets_json(t: &[Target]) -> String {
    Value::Array(t.iter().map(Target::to_json).collect()).to_string()
}

/// The target a rule's destination names: by ARN, or by bucket for an
/// `arn:aws:s3:::bucket` destination.
pub fn resolve<'a>(targets: &'a [Target], destination: &str) -> Option<&'a Target> {
    targets.iter().find(|t| t.arn == destination).or_else(|| {
        let b = destination.strip_prefix("arn:aws:s3:::")?;
        targets.iter().find(|t| t.bucket == b)
    })
}

/// What a task replicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// A new version (or one that existed before replication was set up).
    Put,
    /// A delete marker.
    DeleteMarker,
    /// A version removed for good.
    DeleteVersion,
    /// A version's tags, retention or legal hold changed.
    Meta,
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Op::Put => "put",
            Op::DeleteMarker => "delete-marker",
            Op::DeleteVersion => "delete-version",
            Op::Meta => "meta",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "put" => Op::Put,
            "delete-marker" => Op::DeleteMarker,
            "delete-version" => Op::DeleteVersion,
            "meta" => Op::Meta,
            _ => return None,
        })
    }
}

/// One queued change for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    /// Source bucket.
    pub bucket: String,
    /// Key.
    pub key: String,
    /// The version concerned ("" for the null version).
    pub version_id: String,
    /// What to do.
    pub op: Op,
    /// Target ARN.
    pub arn: String,
    /// The version's time (delete markers are recreated with it).
    pub mtime_ms: u64,
}

/// Marks outbox entries that are replication tasks, not events.
pub const KIND: &str = "repl";

impl Task {
    /// The outbox entry.
    pub fn encode(&self) -> String {
        json!({"kind": KIND, "bucket": self.bucket, "key": self.key, "vid": self.version_id,
               "op": self.op.name(), "arn": self.arn, "mtime": self.mtime_ms})
        .to_string()
    }

    /// From an outbox entry (`None`: not a replication task).
    pub fn decode(entry: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(entry).ok()?;
        if v["kind"] != KIND {
            return None;
        }
        Some(Self {
            bucket: v["bucket"].as_str()?.to_string(),
            key: v["key"].as_str()?.to_string(),
            version_id: v["vid"].as_str().unwrap_or("").to_string(),
            op: Op::parse(v["op"].as_str()?)?,
            arn: v["arn"].as_str()?.to_string(),
            mtime_ms: v["mtime"].as_u64().unwrap_or(0),
        })
    }
}

/// Whether an outbox entry is a replication task (event delivery skips them).
pub fn is_task(entry: &str) -> bool {
    (entry.contains("\"kind\":\"repl\"") || entry.contains("\"kind\":\"site\""))
        && serde_json::from_str::<Value>(entry)
            .is_ok_and(|v| v["kind"] == KIND || v["kind"] == crate::site::KIND)
}

/// The tasks a change to `key` makes: one per target whose (highest
/// priority, enabled, matching) rule covers this kind of change.
#[allow(clippy::too_many_arguments)]
pub fn plan(
    rules: &[Rule],
    targets: &[Target],
    bucket: &str,
    key: &str,
    tags: &[(String, String)],
    version_id: &str,
    op: Op,
    mtime_ms: u64,
) -> Vec<Task> {
    let mut best: Vec<(&Rule, &Target)> = Vec::new();
    for r in rules.iter().filter(|r| r.matches(key, tags)) {
        let Some(t) = resolve(targets, &r.destination) else {
            continue;
        };
        match best.iter_mut().find(|(_, bt)| bt.arn == t.arn) {
            Some(slot) if slot.0.priority < r.priority => *slot = (r, t),
            Some(_) => {}
            None => best.push((r, t)),
        }
    }
    best.into_iter()
        .filter(|(r, _)| match op {
            Op::DeleteMarker => r.delete_markers,
            Op::DeleteVersion => r.deletes,
            Op::Put | Op::Meta => true,
        })
        .map(|(_, t)| Task {
            bucket: bucket.to_string(),
            key: key.to_string(),
            version_id: version_id.to_string(),
            op,
            arn: t.arn.clone(),
            mtime_ms,
        })
        .collect()
}

/// Header names of a replica write (those MinIO uses, so either kind of
/// server can be a target).
pub mod headers {
    /// Marks a replica write.
    pub const REQUEST: &str = "x-minio-source-replication-request";
    /// The source's version id.
    pub const VERSION_ID: &str = "x-minio-source-version-id";
    /// The source's modification time (RFC 3339, ms precision).
    pub const MTIME: &str = "x-minio-source-mtime";
    /// The source's ETag.
    pub const ETAG: &str = "x-minio-source-etag";
    /// A delete marker (on a DELETE).
    pub const DELETE_MARKER: &str = "x-minio-source-deletemarker";
}

/// What a remote bucket must do for the worker; implemented over HTTP by the
/// server and in-process by the simulator.
pub trait Remote {
    /// The content of a version as it streams in.
    type Body;
    /// Writes a replica of `rec` (with its version id, time, ETag, metadata,
    /// tags, lock) with content `body`.
    fn put_version(
        &self,
        key: &str,
        rec: &ObjectRecord,
        body: Self::Body,
    ) -> impl std::future::Future<Output = Result<(), String>>;
    /// Recreates a delete marker with its version id and time.
    fn put_marker(
        &self,
        key: &str,
        version_id: &str,
        mtime_ms: u64,
    ) -> impl std::future::Future<Output = Result<(), String>>;
    /// Removes a version (absent counts as done).
    fn delete_version(
        &self,
        key: &str,
        version_id: &str,
    ) -> impl std::future::Future<Output = Result<(), String>>;
    /// Sets a version's tags, retention and legal hold as `rec` has them.
    fn put_meta(
        &self,
        key: &str,
        rec: &ObjectRecord,
    ) -> impl std::future::Future<Output = Result<(), String>>;
}

/// RFC 3339 with milliseconds, UTC (the replica time header).
pub fn mtime_header(ms: u64) -> String {
    crate::time::iso8601(ms)
}

/// Parses the replica time header (RFC 3339; MinIO sends nanoseconds).
pub fn parse_mtime(v: &str) -> Option<u64> {
    crate::time::parse_iso8601(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"<ReplicationConfiguration>
  <Role></Role>
  <Rule><ID>docs</ID><Status>Enabled</Status><Priority>2</Priority>
    <Filter><And><Prefix>docs/</Prefix><Tag><Key>t</Key><Value>1</Value></Tag></And></Filter>
    <DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication>
    <DeleteReplication><Status>Disabled</Status></DeleteReplication>
    <Destination><Bucket>arn:minio:replication::a:dst</Bucket></Destination></Rule>
  <Rule><ID>all</ID><Status>Enabled</Status><Priority>1</Priority><Filter><Prefix></Prefix></Filter>
    <DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication>
    <DeleteReplication><Status>Enabled</Status></DeleteReplication>
    <Destination><Bucket>arn:aws:s3:::other</Bucket></Destination></Rule>
</ReplicationConfiguration>"#;

    fn targets() -> Vec<Target> {
        let t = |arn: &str, b: &str| Target {
            arn: arn.into(),
            endpoint: "http://x".into(),
            access_key: "a".into(),
            secret_key: "s".into(),
            bucket: b.into(),
            sync: false,
        };
        vec![
            t("arn:minio:replication::a:dst", "dst"),
            t("arn:minio:replication::b:other", "other"),
        ]
    }

    #[test]
    fn plans_by_rule_filters_and_flags() {
        let rules = parse_rules(DOC).expect("parse");
        assert_eq!(rules.len(), 2);
        let tg = targets();
        let tags = vec![("t".to_string(), "1".to_string())];
        let arns = |key: &str, tags: &[(String, String)], op| -> Vec<String> {
            plan(&rules, &tg, "b", key, tags, "v", op, 1)
                .into_iter()
                .map(|t| t.arn)
                .collect()
        };
        assert_eq!(arns("docs/a", &tags, Op::Put).len(), 2);
        assert_eq!(
            arns("docs/a", &[], Op::Put),
            vec!["arn:minio:replication::b:other"]
        );
        assert_eq!(
            arns("docs/a", &tags, Op::DeleteMarker),
            vec!["arn:minio:replication::a:dst"]
        );
        assert_eq!(
            arns("x", &tags, Op::DeleteVersion),
            vec!["arn:minio:replication::b:other"]
        );
        let task = &plan(&rules, &tg, "b", "docs/a", &tags, "v1", Op::Put, 7)[0];
        assert_eq!(Task::decode(&task.encode()).as_ref(), Some(task));
        assert!(is_task(&task.encode()));
        assert!(!is_task(
            r#"{"arn":"x","eventName":"s3:ObjectCreated:Put"}"#
        ));
    }

    #[test]
    fn mtime_round_trips() {
        for ms in [0u64, 1_700_000_000_123, 1_796_218_358_000] {
            assert_eq!(parse_mtime(&mtime_header(ms)), Some(ms));
        }
        assert_eq!(
            parse_mtime("2026-12-02T17:56:36.642123456Z"),
            parse_mtime("2026-12-02T17:56:36.642Z")
        );
    }
}
