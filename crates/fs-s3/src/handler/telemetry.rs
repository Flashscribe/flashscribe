//! Anonymous usage telemetry: opt-in, off by default (§10.6 of the plan).
//!
//! Nothing is sent unless the operator sets `FLASHSCRIBE_TELEMETRY=on` and
//! names a collector with `FLASHSCRIBE_TELEMETRY_URL`. The report is exactly
//! what [`S3Service::telemetry_payload`] builds, and `fsc admin telemetry
//! show` prints it whether or not sending is on, so an operator sees every
//! field before deciding. It holds counts and flags only: no bucket or
//! object names, no addresses, no credentials, no user names.
//!
//! System records: `telemetry/id` (a random id for this deployment, so
//! reports from one cluster can be counted once), `telemetry/migrations`
//! (completed `fsc migrate` runs into this deployment) and
//! `telemetry/state` (`lastSent`, `lastError`).

use fs_core_io::Disk;
use serde_json::{Value, json};

use super::S3Service;
use crate::error::S3Error;

/// Version of the report's layout.
pub const SCHEMA: u64 = 1;

const ID: &str = "telemetry/id";
const MIGRATIONS: &str = "telemetry/migrations";
const STATE: &str = "telemetry/state";

/// Rounds a capacity to a coarse bucket, so a report never gives an exact
/// size.
pub fn capacity_bucket(bytes: u64) -> &'static str {
    const TIB: u64 = 1 << 40;
    match bytes {
        0 => "unknown",
        b if b < TIB => "<1TiB",
        b if b < 10 * TIB => "1-10TiB",
        b if b < 100 * TIB => "10-100TiB",
        b if b < 1000 * TIB => "100-1000TiB",
        _ => ">=1000TiB",
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// This deployment's random telemetry id, created on first use.
    fn telemetry_id(&self) -> Result<String, S3Error> {
        if let Some(id) = self.store.sys_get(ID)? {
            return Ok(id);
        }
        let b: [u8; 16] = self.random();
        let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
        self.store.sys_set(ID, Some(&id))?;
        Ok(id)
    }

    /// Features in use, by name only.
    async fn telemetry_features(&self) -> Vec<&'static str> {
        let mut f = Vec::new();
        let c = &self.cfg;
        let mut on = |cond: bool, name: &'static str| {
            if cond {
                f.push(name);
            }
        };
        on(self.cluster.is_some(), "distributed");
        on(self.store.pools().len() > 1, "pools");
        on(c.kms.is_some(), "kms");
        on(c.oidc.is_some(), "oidc");
        on(c.ldap.is_some(), "ldap");
        on(c.opa.is_some(), "opa");
        on(!c.lambdas.is_empty(), "objectLambda");
        on(!c.notify_arns.is_empty(), "notifications");
        on(self.audit.is_some(), "auditLog");
        on(self.spans.is_some(), "tracing");
        on(c.compression.is_some(), "compression");
        on(c.tls, "tls");
        on(c.llm_endpoint.is_some(), "llm");
        on(self.search_configs().is_ok_and(|m| !m.is_empty()), "search");
        on(
            self.index_configs().is_ok_and(|m| !m.is_empty()),
            "metadataTables",
        );
        on(
            self.store
                .sys_scan("aig/", None, 1)
                .is_ok_and(|v| !v.is_empty()),
            "llmGraph",
        );
        f
    }

    /// Nodes in the cluster (1 when it runs alone).
    async fn telemetry_nodes(&self) -> u64 {
        let Some(c) = &self.cluster else {
            return 1;
        };
        c.call("status".into(), Value::Null)
            .await
            .ok()
            .and_then(|v| v["nodes"].as_array().map(|a| a.len() as u64))
            .unwrap_or(1)
    }

    /// The report, exactly as it would be sent.
    pub async fn telemetry_payload(&self) -> Result<Value, S3Error> {
        let drives: usize = self.store.sets().iter().map(|s| s.drives.len()).sum();
        let mut total: u64 = self.store.pools().iter().map(|p| p.total).sum();
        if total == 0 {
            // Not measured yet (a server that just started).
            self.store.refresh_capacity().await;
            total = self.store.pools().iter().map(|p| p.total).sum();
        }
        let migrations = self
            .store
            .sys_get(MIGRATIONS)?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(json!({
            "schema": SCHEMA,
            "instance": self.telemetry_id()?,
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "nodes": self.telemetry_nodes().await,
            "drives": drives,
            "capacity": capacity_bucket(total),
            "features": self.telemetry_features().await,
            "migrations": migrations,
        }))
    }

    /// Records the outcome of a send (`fs-server` sends).
    pub fn telemetry_record(&self, result: Result<(), String>) {
        let mut st: Value = self
            .store
            .sys_get(STATE)
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_else(|| json!({}));
        match result {
            Ok(()) => {
                st["lastSent"] = json!(self.now_ms());
                st["lastError"] = Value::Null;
            }
            Err(e) => st["lastError"] = json!(e),
        }
        let _ = self.store.sys_set(STATE, Some(&st.to_string()));
    }

    /// `telemetry/show` and `telemetry/migrated`.
    pub(super) async fn telemetry_admin(&self, op: &str, post: bool) -> Result<Value, S3Error> {
        match (op, post) {
            ("telemetry/show", false) => {
                let st: Value = self
                    .store
                    .sys_get(STATE)?
                    .and_then(|v| serde_json::from_str(&v).ok())
                    .unwrap_or_else(|| json!({}));
                Ok(json!({
                    "enabled": self.cfg.telemetry_endpoint.is_some(),
                    "endpoint": self.cfg.telemetry_endpoint,
                    "intervalSeconds": self.cfg.telemetry_interval_s,
                    "lastSent": st["lastSent"],
                    "lastError": st["lastError"],
                    "payload": self.telemetry_payload().await?,
                }))
            }
            ("telemetry/migrated", true) => {
                let n = self
                    .store
                    .sys_get(MIGRATIONS)?
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0)
                    + 1;
                self.store.sys_set(MIGRATIONS, Some(&n.to_string()))?;
                Ok(json!({"migrations": n}))
            }
            _ => Err(S3Error::invalid_request("unknown telemetry operation")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::capacity_bucket;

    #[test]
    fn capacity_is_rounded_to_a_bucket() {
        assert_eq!(capacity_bucket(0), "unknown");
        assert_eq!(capacity_bucket(500 << 30), "<1TiB");
        assert_eq!(capacity_bucket(3 << 40), "1-10TiB");
        assert_eq!(capacity_bucket(99 << 40), "10-100TiB");
        assert_eq!(capacity_bucket(100 << 40), "100-1000TiB");
        assert_eq!(capacity_bucket(5000 << 40), ">=1000TiB");
    }
}
