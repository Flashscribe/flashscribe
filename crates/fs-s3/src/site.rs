//! Site replication: several sites (each a server or cluster) kept as one.
//!
//! Every bucket exists on every site and replicates its objects to every
//! other site (active-active bucket replication, set up automatically), and
//! bucket configuration and IAM (users, groups, policies, service accounts)
//! follow. As with MinIO's site replication, any site can take any change.
//!
//! Changes travel as tasks in the same outbox as object replication,
//! delivered in order to each peer and retried until they land. Concurrent
//! changes converge by last writer wins: every bucket's state, and every IAM
//! record, carries a stamp `(time ms, site name)`, and a site applies an
//! incoming change only if its stamp is newer than the one it has.

use serde_json::{Value, json};

/// The system setting holding this site's configuration.
pub const CONFIG: &str = "site-replication";

/// Outbox task kind.
pub const KIND: &str = "site";

/// Bucket configurations that belong to one site and are not sent: object
/// replication wiring (made per site) and migration cutover state.
pub const LOCAL_CONFIGS: &[&str] = &["replication", crate::replication::TARGETS_CONFIG, "cutover"];

/// ARN prefix of the bucket replication targets site replication creates.
pub const ARN_TAG: &str = "site-";

/// One site of the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Name, unique in the group.
    pub name: String,
    /// `http(s)://host:port`.
    pub endpoint: String,
    /// Credentials with admin rights there.
    pub access_key: String,
    /// Secret.
    pub secret_key: String,
}

impl Peer {
    /// As stored and sent.
    pub fn to_json(&self) -> Value {
        json!({"name": self.name, "endpoint": self.endpoint,
               "accessKey": self.access_key, "secretKey": self.secret_key})
    }

    /// From [`Self::to_json`].
    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        let p = Self {
            name: s("name")?,
            endpoint: s("endpoint")?.trim_end_matches('/').to_string(),
            access_key: s("accessKey")?,
            secret_key: s("secretKey")?,
        };
        (valid_name(&p.name) && !p.endpoint.is_empty()).then_some(p)
    }
}

/// A site name: what bucket replication ARNs carry.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// This site's view of the group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// This site's name.
    pub me: String,
    /// Every site, this one included.
    pub sites: Vec<Peer>,
}

impl Config {
    /// As stored.
    pub fn to_json(&self) -> Value {
        json!({"self": self.me, "sites": self.sites.iter().map(Peer::to_json).collect::<Vec<_>>()})
    }

    /// From [`Self::to_json`] (or an `add` / `join` request).
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let me = v["self"].as_str().unwrap_or_default().to_string();
        let sites = v["sites"]
            .as_array()
            .ok_or("sites: a list is required")?
            .iter()
            .map(|p| Peer::from_json(p).ok_or_else(|| format!("invalid site {p}")))
            .collect::<Result<Vec<_>, _>>()?;
        if sites.len() < 2 {
            return Err("site replication needs at least two sites".into());
        }
        let mut names: Vec<&str> = sites.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        if names.len() != sites.len() {
            return Err("site names must be distinct".into());
        }
        if !sites.iter().any(|p| p.name == me) {
            return Err(format!("this site ({me:?}) is not in the list"));
        }
        Ok(Self { me, sites })
    }

    /// The other sites.
    pub fn others(&self) -> impl Iterator<Item = &Peer> {
        self.sites.iter().filter(|p| p.name != self.me)
    }

    /// A site by name.
    pub fn peer(&self, name: &str) -> Option<&Peer> {
        self.sites.iter().find(|p| p.name == name)
    }
}

/// When and where a change was made; the larger wins.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub u64, pub String);

impl Stamp {
    /// `"<ms> <site>"`, as stored.
    pub fn encode(&self) -> String {
        format!("{} {}", self.0, self.1)
    }

    /// From [`Self::encode`].
    pub fn decode(s: &str) -> Option<Self> {
        let (t, site) = s.split_once(' ')?;
        Some(Self(t.parse().ok()?, site.to_string()))
    }

    /// As sent: `[ms, site]`.
    pub fn to_json(&self) -> Value {
        json!([self.0, self.1])
    }

    /// From [`Self::to_json`].
    pub fn from_json(v: &Value) -> Option<Self> {
        Some(Self(v[0].as_u64()?, v[1].as_str()?.to_string()))
    }
}

/// System setting holding a bucket's stamp.
pub fn bucket_stamp_key(bucket: &str) -> String {
    format!("site/stamp/bucket/{bucket}")
}

/// System setting holding an IAM record's stamp.
pub fn iam_stamp_key(record: &str) -> String {
    format!("site/stamp/iam/{record}")
}

/// A change for one peer.
#[derive(Debug, Clone, PartialEq)]
pub struct SiteTask {
    /// The peer's name.
    pub peer: String,
    /// The change (`{"t": "bucket" | "bucket-delete" | "iam", ...}`).
    pub op: Value,
}

impl SiteTask {
    /// As queued.
    pub fn encode(&self) -> String {
        json!({"kind": KIND, "peer": self.peer, "op": self.op}).to_string()
    }

    /// From [`Self::encode`] (`None`: another kind of outbox entry).
    pub fn decode(entry: &str) -> Option<Self> {
        if !entry.contains("\"kind\":\"site\"") {
            return None;
        }
        let v: Value = serde_json::from_str(entry).ok()?;
        (v["kind"] == KIND).then(|| Self {
            peer: v["peer"].as_str().unwrap_or_default().to_string(),
            op: v["op"].clone(),
        })
    }

    /// What delivery backs off on (a peer's site tasks wait in order).
    pub fn lane(&self) -> String {
        format!("site:{}", self.peer)
    }
}

/// A bucket's full replicated state.
pub fn bucket_op(bucket: &str, stamp: &Stamp, rec: &fs_store::BucketRecord) -> Value {
    let configs: Vec<Value> = rec
        .configs
        .iter()
        .filter(|(n, _)| !LOCAL_CONFIGS.contains(&n.as_str()))
        .map(|(n, d)| json!([n, d]))
        .collect();
    json!({"t": "bucket", "bucket": bucket, "stamp": stamp.to_json(),
           "location": rec.location, "objectLock": rec.object_lock, "configs": configs})
}

/// A bucket removed.
pub fn bucket_delete_op(bucket: &str, stamp: &Stamp) -> Value {
    json!({"t": "bucket-delete", "bucket": bucket, "stamp": stamp.to_json()})
}

/// IAM record changes, each with its stamp.
pub fn iam_op(changes: &[(String, Option<String>, Stamp)]) -> Value {
    let c: Vec<Value> = changes
        .iter()
        .map(|(k, v, s)| json!([k, v, s.to_json()]))
        .collect();
    json!({"t": "iam", "changes": c})
}

/// The bucket replication rules site replication sets on a bucket: one
/// rule per other site, everything replicated.
pub fn rules_xml(arns: &[String]) -> String {
    let mut x = String::from("<ReplicationConfiguration><Role></Role>");
    for (i, arn) in arns.iter().enumerate() {
        x.push_str(&format!(
            "<Rule><ID>site-repl-{i}</ID><Status>Enabled</Status><Priority>{}</Priority>\
             <Filter><Prefix></Prefix></Filter>\
             <DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication>\
             <DeleteReplication><Status>Enabled</Status></DeleteReplication>\
             <ExistingObjectReplication><Status>Enabled</Status></ExistingObjectReplication>\
             <Destination><Bucket>{arn}</Bucket></Destination></Rule>",
            i + 1
        ));
    }
    x.push_str("</ReplicationConfiguration>");
    x
}

/// The ARN of the target replicating `bucket` to site `peer`.
pub fn arn(peer: &str, bucket: &str) -> String {
    format!("arn:minio:replication::{ARN_TAG}{peer}:{bucket}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip_and_checks() {
        let v = json!({"self": "a", "sites": [
            {"name": "a", "endpoint": "http://a:9000/", "accessKey": "k", "secretKey": "s"},
            {"name": "b", "endpoint": "http://b:9000", "accessKey": "k", "secretKey": "s"}]});
        let c = Config::from_json(&v).expect("valid");
        assert_eq!(c.sites[0].endpoint, "http://a:9000");
        assert_eq!(Config::from_json(&c.to_json()).expect("round trip"), c);
        assert_eq!(c.others().count(), 1);
        let mut bad = v.clone();
        bad["self"] = json!("z");
        assert!(Config::from_json(&bad).is_err());
        bad["self"] = json!("a");
        bad["sites"][1]["name"] = json!("a");
        assert!(Config::from_json(&bad).is_err());
    }

    #[test]
    fn stamps_order_by_time_then_site() {
        assert!(Stamp(2, "a".into()) > Stamp(1, "z".into()));
        assert!(Stamp(1, "b".into()) > Stamp(1, "a".into()));
        let s = Stamp(17, "x".into());
        assert_eq!(Stamp::decode(&s.encode()), Some(s.clone()));
        assert_eq!(Stamp::from_json(&s.to_json()), Some(s));
    }

    #[test]
    fn tasks_round_trip() {
        let t = SiteTask {
            peer: "b".into(),
            op: bucket_delete_op("x", &Stamp(1, "a".into())),
        };
        assert_eq!(SiteTask::decode(&t.encode()), Some(t));
        assert_eq!(SiteTask::decode(r#"{"kind":"repl"}"#), None);
    }
}
