//! Request metrics (Prometheus text format, with MinIO's v2 metric names so
//! existing dashboards keep working) and the audit log hook.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Latency histogram bucket bounds, seconds.
const BUCKETS: [f64; 9] = [0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0, 10.0];

#[derive(Debug, Default, Clone)]
struct ApiStats {
    requests: u64,
    errors_4xx: u64,
    errors_5xx: u64,
    rx: u64,
    tx: u64,
    latency: [u64; BUCKETS.len() + 1],
    latency_sum: f64,
}

/// Usage of one bucket, from the periodic scan.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BucketUsage {
    /// Current (non-delete-marker) objects.
    pub objects: u64,
    /// All versions, delete markers included.
    pub versions: u64,
    /// Bytes of all versions.
    pub bytes: u64,
}

/// Server-wide counters.
#[derive(Debug, Default)]
pub struct Metrics {
    apis: Mutex<BTreeMap<String, ApiStats>>,
    inflight: AtomicI64,
    rejected_auth: AtomicU64,
    usage: Mutex<BTreeMap<String, BucketUsage>>,
    /// Bytes written per bucket since the last usage scan (for quotas).
    written: Mutex<BTreeMap<String, u64>>,
    usage_scans: AtomicU64,
    heal: Mutex<Option<String>>,
}

/// Point-in-time state the scrape adds to the counters.
#[derive(Debug, Default, Clone)]
pub struct Gauges {
    /// Drives in the set.
    pub drives_total: usize,
    /// Drives currently online.
    pub drives_online: usize,
    /// Metadata replicas in sync.
    pub meta_in_sync: usize,
    /// Metadata replicas configured.
    pub meta_replicas: usize,
    /// Write quorum still available.
    pub healthy: bool,
    /// Buckets.
    pub buckets: usize,
    /// Data and parity shards per block.
    pub data_shards: usize,
    /// Parity shards per block.
    pub parity_shards: usize,
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl Metrics {
    /// A request started.
    pub fn begin(&self) {
        self.inflight.fetch_add(1, Ordering::Relaxed);
    }

    /// A request finished.
    pub fn finish(&self, api: &str, status: u16, rx: u64, tx: u64, seconds: f64) {
        self.inflight.fetch_sub(1, Ordering::Relaxed);
        if status == 403 || status == 401 {
            self.rejected_auth.fetch_add(1, Ordering::Relaxed);
        }
        let mut apis = self
            .apis
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = apis.entry(api.to_string()).or_default();
        s.requests += 1;
        if (400..500).contains(&status) {
            s.errors_4xx += 1;
        } else if status >= 500 {
            s.errors_5xx += 1;
        }
        s.rx += rx;
        s.tx += tx;
        let i = BUCKETS
            .iter()
            .position(|b| seconds <= *b)
            .unwrap_or(BUCKETS.len());
        s.latency[i] += 1;
        s.latency_sum += seconds;
    }

    /// Replaces the bucket usage figures (from a scan).
    pub fn set_usage(&self, usage: BTreeMap<String, BucketUsage>) {
        *self
            .usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = usage;
        self.written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.usage_scans.fetch_add(1, Ordering::Relaxed);
    }

    /// The last scan's bucket usage.
    /// Records bytes written to `bucket` (counted against its quota until
    /// the next usage scan).
    pub fn add_written(&self, bucket: &str, bytes: u64) {
        *self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(bucket.to_string())
            .or_default() += bytes;
    }

    /// Bytes `bucket` holds for quota purposes: the last usage scan plus
    /// what was written since (approximate, like MinIO's scanner-based
    /// quotas: deletes count once the next scan runs).
    pub fn quota_usage(&self, bucket: &str) -> u64 {
        let scanned = self
            .usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(bucket)
            .map_or(0, |u| u.bytes);
        let written = self
            .written
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(bucket)
            .copied()
            .unwrap_or(0);
        scanned + written
    }

    pub fn usage(&self) -> BTreeMap<String, BucketUsage> {
        self.usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Records the last heal report (for the console and `fsc admin info`).
    pub fn set_heal(&self, report: String) {
        *self
            .heal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(report);
    }

    /// The last heal report.
    pub fn last_heal(&self) -> Option<String> {
        self.heal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Prometheus text exposition.
    pub fn render(&self, g: &Gauges) -> String {
        let mut out = String::new();
        let mut metric = |name: &str, kind: &str, help: &str, samples: Vec<(String, String)>| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (labels, v) in samples {
                if labels.is_empty() {
                    let _ = writeln!(out, "{name} {v}");
                } else {
                    let _ = writeln!(out, "{name}{{{labels}}} {v}");
                }
            }
        };
        let one = |v: String| vec![(String::new(), v)];
        let apis = self
            .apis
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let per_api = |f: &dyn Fn(&ApiStats) -> u64| -> Vec<(String, String)> {
            apis.iter()
                .map(|(a, s)| (format!("api=\"{}\"", escape(a)), f(s).to_string()))
                .collect()
        };
        metric(
            "minio_s3_requests_total",
            "counter",
            "Total S3 requests",
            per_api(&|s| s.requests),
        );
        metric(
            "minio_s3_requests_errors_total",
            "counter",
            "Total S3 requests with (4xx and 5xx) errors",
            per_api(&|s| s.errors_4xx + s.errors_5xx),
        );
        metric(
            "minio_s3_requests_4xx_errors_total",
            "counter",
            "Total S3 requests with (4xx) errors",
            per_api(&|s| s.errors_4xx),
        );
        metric(
            "minio_s3_requests_5xx_errors_total",
            "counter",
            "Total S3 requests with (5xx) errors",
            per_api(&|s| s.errors_5xx),
        );
        metric(
            "minio_s3_requests_inflight_total",
            "gauge",
            "Total S3 requests currently in flight",
            one(self.inflight.load(Ordering::Relaxed).max(0).to_string()),
        );
        metric(
            "minio_s3_requests_rejected_auth_total",
            "counter",
            "Total S3 requests rejected for auth failure",
            one(self.rejected_auth.load(Ordering::Relaxed).to_string()),
        );
        metric(
            "minio_s3_traffic_received_bytes",
            "counter",
            "Total number of s3 bytes received",
            one(apis.values().map(|s| s.rx).sum::<u64>().to_string()),
        );
        metric(
            "minio_s3_traffic_sent_bytes",
            "counter",
            "Total number of s3 bytes sent",
            one(apis.values().map(|s| s.tx).sum::<u64>().to_string()),
        );
        // Latency histogram per API.
        let _ = writeln!(
            out,
            "# HELP minio_s3_requests_ttfb_seconds_distribution Distribution of time to first byte across API calls\n# TYPE minio_s3_requests_ttfb_seconds_distribution histogram"
        );
        for (a, s) in &apis {
            let mut cum = 0u64;
            for (i, b) in BUCKETS.iter().enumerate() {
                cum += s.latency[i];
                let _ = writeln!(
                    out,
                    "minio_s3_requests_ttfb_seconds_distribution_bucket{{api=\"{}\",le=\"{b}\"}} {cum}",
                    escape(a)
                );
            }
            cum += s.latency[BUCKETS.len()];
            let _ = writeln!(
                out,
                "minio_s3_requests_ttfb_seconds_distribution_bucket{{api=\"{}\",le=\"+Inf\"}} {cum}\nminio_s3_requests_ttfb_seconds_distribution_sum{{api=\"{0}\"}} {}\nminio_s3_requests_ttfb_seconds_distribution_count{{api=\"{0}\"}} {cum}",
                escape(a),
                s.latency_sum
            );
        }
        let mut metric = |name: &str, kind: &str, help: &str, samples: Vec<(String, String)>| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (labels, v) in samples {
                if labels.is_empty() {
                    let _ = writeln!(out, "{name} {v}");
                } else {
                    let _ = writeln!(out, "{name}{{{labels}}} {v}");
                }
            }
        };
        let one = |v: String| vec![(String::new(), v)];
        metric(
            "minio_cluster_drive_total",
            "gauge",
            "Total drives in the cluster",
            one(g.drives_total.to_string()),
        );
        metric(
            "minio_cluster_drive_online_total",
            "gauge",
            "Total drives online in the cluster",
            one(g.drives_online.to_string()),
        );
        metric(
            "minio_cluster_drive_offline_total",
            "gauge",
            "Total drives offline in the cluster",
            one((g.drives_total - g.drives_online.min(g.drives_total)).to_string()),
        );
        metric(
            "minio_cluster_nodes_online_total",
            "gauge",
            "Total number of nodes online",
            one("1".into()),
        );
        metric(
            "minio_cluster_nodes_offline_total",
            "gauge",
            "Total number of nodes offline",
            one("0".into()),
        );
        metric(
            "minio_cluster_health_status",
            "gauge",
            "Get current cluster health status",
            one(u8::from(g.healthy).to_string()),
        );
        metric(
            "minio_cluster_health_erasure_set_tolerance",
            "gauge",
            "Get erasure set tolerance status",
            one(g
                .parity_shards
                .saturating_sub(g.drives_total - g.drives_online.min(g.drives_total))
                .to_string()),
        );
        metric(
            "minio_cluster_bucket_total",
            "gauge",
            "Total number of buckets in the cluster",
            one(g.buckets.to_string()),
        );
        metric(
            "flashscribe_metadata_replicas_in_sync",
            "gauge",
            "Metadata replicas in sync",
            one(g.meta_in_sync.to_string()),
        );
        metric(
            "flashscribe_metadata_replicas_total",
            "gauge",
            "Metadata replicas configured",
            one(g.meta_replicas.to_string()),
        );
        let usage = self.usage();
        metric(
            "minio_cluster_usage_object_total",
            "gauge",
            "Total number of objects in the cluster",
            one(usage.values().map(|u| u.objects).sum::<u64>().to_string()),
        );
        metric(
            "minio_cluster_usage_version_total",
            "gauge",
            "Total number of versions (includes delete marker) in the cluster",
            one(usage.values().map(|u| u.versions).sum::<u64>().to_string()),
        );
        metric(
            "minio_cluster_usage_total_bytes",
            "gauge",
            "Total cluster usage in bytes",
            one(usage.values().map(|u| u.bytes).sum::<u64>().to_string()),
        );
        let per_bucket = |f: &dyn Fn(&BucketUsage) -> u64| -> Vec<(String, String)> {
            usage
                .iter()
                .map(|(b, u)| (format!("bucket=\"{}\"", escape(b)), f(u).to_string()))
                .collect()
        };
        metric(
            "minio_bucket_usage_object_total",
            "gauge",
            "Total number of objects",
            per_bucket(&|u| u.objects),
        );
        metric(
            "minio_bucket_usage_version_total",
            "gauge",
            "Total number of versions (includes delete marker)",
            per_bucket(&|u| u.versions),
        );
        metric(
            "minio_bucket_usage_total_bytes",
            "gauge",
            "Total bucket size in bytes",
            per_bucket(&|u| u.bytes),
        );
        metric(
            "minio_usage_last_activity_nano_seconds",
            "gauge",
            "Number of usage scans completed (Flashscribe counts scans)",
            one(self.usage_scans.load(Ordering::Relaxed).to_string()),
        );
        out
    }
}

/// One audit record (MinIO's audit log JSON shape).
#[derive(Debug, Clone, Default)]
pub struct AuditEntry {
    /// RFC 3339 time.
    pub time: String,
    /// S3 API name.
    pub api: String,
    /// Bucket.
    pub bucket: String,
    /// Object key.
    pub object: String,
    /// HTTP status code.
    pub status: u16,
    /// Bytes received.
    pub rx: u64,
    /// Bytes sent.
    pub tx: u64,
    /// Time to response.
    pub seconds: f64,
    /// Request id.
    pub request_id: String,
    /// Access key (empty: anonymous).
    pub access_key: String,
    /// Client address.
    pub remote_host: String,
    /// `User-Agent`.
    pub user_agent: String,
}

impl AuditEntry {
    /// The record as JSON.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "version": "1",
            "time": self.time,
            "trigger": "incoming",
            "api": {
                "name": self.api,
                "bucket": self.bucket,
                "object": self.object,
                "status": http::StatusCode::from_u16(self.status).ok()
                    .and_then(|s| s.canonical_reason()).unwrap_or(""),
                "statusCode": self.status,
                "rx": self.rx,
                "tx": self.tx,
                "timeToResponse": format!("{}ns", (self.seconds * 1e9) as u64),
            },
            "remotehost": self.remote_host,
            "requestID": self.request_id,
            "userAgent": self.user_agent,
            "accessKey": self.access_key,
        })
    }
}

/// Where audit records go (the server wires a webhook sink).
pub trait AuditSink: Send + Sync {
    /// Accepts one record; must not block the request path.
    fn record(&self, entry: AuditEntry);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_and_histograms() {
        let m = Metrics::default();
        m.begin();
        m.finish("getobject", 200, 10, 2000, 0.02);
        m.begin();
        m.finish("putobject", 503, 5, 0, 3.0);
        let text = m.render(&Gauges {
            drives_total: 4,
            drives_online: 3,
            parity_shards: 2,
            ..Gauges::default()
        });
        assert!(text.contains("minio_s3_requests_total{api=\"getobject\"} 1"));
        assert!(text.contains("minio_s3_requests_5xx_errors_total{api=\"putobject\"} 1"));
        assert!(text.contains("minio_s3_traffic_sent_bytes 2000"));
        assert!(text.contains("minio_cluster_drive_offline_total 1"));
        assert!(text.contains(
            "minio_s3_requests_ttfb_seconds_distribution_bucket{api=\"getobject\",le=\"0.05\"} 1"
        ));
        assert!(text.contains("minio_s3_requests_inflight_total 0"));
    }
}
