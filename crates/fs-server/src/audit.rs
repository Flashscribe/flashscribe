//! Audit log delivery to an HTTP webhook (`FLASHSCRIBE_AUDIT_WEBHOOK_ENDPOINT`,
//! or MinIO's `MINIO_AUDIT_WEBHOOK_ENDPOINT`).
//!
//! Records are queued in memory (bounded) and posted one per request, as
//! JSON, by a background thread, so the request path never waits on the
//! webhook. When the queue is full, records are dropped and counted; the
//! count is reported in the log.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};

use fs_s3::metrics::{AuditEntry, AuditSink};

/// Posts audit records to a webhook.
#[derive(Debug)]
pub struct WebhookAudit {
    tx: SyncSender<AuditEntry>,
    dropped: Arc<AtomicU64>,
}

impl WebhookAudit {
    /// Starts the delivery thread.
    pub fn start(endpoint: String, token: Option<String>, queue: usize) -> Self {
        let (tx, rx) = sync_channel::<AuditEntry>(queue);
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_log = dropped.clone();
        std::thread::Builder::new()
            .name("audit-webhook".into())
            .spawn(move || {
                let agent = ureq::AgentBuilder::new()
                    .timeout(std::time::Duration::from_secs(10))
                    .build();
                let mut failures = 0u64;
                for entry in rx {
                    let mut req = agent
                        .post(&endpoint)
                        .set("content-type", "application/json");
                    if let Some(t) = &token {
                        req = req.set("authorization", t);
                    }
                    match req.send_string(&entry.to_json().to_string()) {
                        Ok(_) => failures = 0,
                        Err(e) => {
                            failures += 1;
                            // Log the first failure of a streak, then every 1000th.
                            if failures == 1 || failures.is_multiple_of(1000) {
                                eprintln!(
                                    "audit webhook {endpoint}: {e} ({failures} failures in a row)"
                                );
                            }
                        }
                    }
                    let d = dropped_log.swap(0, Ordering::Relaxed);
                    if d > 0 {
                        eprintln!("audit: queue full, dropped {d} record(s)");
                    }
                }
            })
            .expect("spawn audit thread");
        Self { tx, dropped }
    }
}

impl AuditSink for WebhookAudit {
    fn record(&self, entry: AuditEntry) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(entry) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
