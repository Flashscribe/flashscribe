//! Lifecycle expiration: applies each bucket's stored lifecycle rules.
//!
//! Run periodically by the server. Expiration of current versions deletes
//! them (adding a delete marker in a versioned bucket), noncurrent versions
//! are removed once noncurrent for long enough, expired delete markers (the
//! only remaining version of a key) are removed, and stale multipart uploads
//! are aborted. Transitions move versions' content to remote tiers (see
//! [`crate::tier`]), restored copies are dropped when their time is up, and
//! remote copies of removed versions are deleted.

use fs_core_io::Disk;
use fs_store::{ObjectRecord, ObjectStore, Result, VersionEntry, VersionQuery};

use crate::config::{LifecycleRule, When, parse_lifecycle};
use crate::tier::Backend;

const DAY_MS: u64 = 86_400_000;

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LifecycleReport {
    /// Current versions expired.
    pub expired: u64,
    /// Noncurrent versions removed.
    pub noncurrent_removed: u64,
    /// Expired delete markers removed.
    pub markers_removed: u64,
    /// Multipart uploads aborted.
    pub uploads_aborted: u64,
    /// Versions transitioned to a remote tier.
    pub transitioned: u64,
    /// Restored copies dropped.
    pub restores_expired: u64,
    /// Remote copies of removed versions deleted.
    pub remote_deleted: u64,
}

/// S3 rounds expiration up to the next midnight UTC after `since + days`.
/// Saturates: a rule may name any positive number of days.
pub(crate) fn due(since_ms: u64, days: u64, day_ms: u64) -> u64 {
    since_ms
        .saturating_add(days.saturating_mul(day_ms))
        .div_ceil(day_ms)
        .saturating_mul(day_ms)
}

fn applies(rule: &LifecycleRule, key: &str, rec: &ObjectRecord) -> bool {
    rule.enabled && key.starts_with(&rule.prefix) && rule.tags.iter().all(|t| rec.tags.contains(t))
}

/// Applies every bucket's lifecycle rules as of `now_ms`.
pub async fn run<D>(store: &ObjectStore<D>, now_ms: u64) -> Result<LifecycleReport>
where
    D: Disk + Clone + 'static,
    D::File: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    run_with_day(store, now_ms, DAY_MS).await
}

/// Like [`run`], with a day of `day_ms` (shortened only for tests, like
/// RGW's `rgw_lc_debug_interval`).
pub async fn run_with_day<D>(
    store: &ObjectStore<D>,
    now_ms: u64,
    day_ms: u64,
) -> Result<LifecycleReport>
where
    D: Disk + Clone + 'static,
    D::File: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    run_with_tiers(store, None, now_ms, day_ms).await
}

/// Like [`run_with_day`], with remote tiers for transitions (without,
/// transitions wait).
pub async fn run_with_tiers<D>(
    store: &ObjectStore<D>,
    tiers: Option<&Backend<D>>,
    now_ms: u64,
    day_ms: u64,
) -> Result<LifecycleReport>
where
    D: Disk + Clone + 'static,
    D::File: fs_core_io::DiskFile + std::fmt::Debug + Send + Sync + 'static,
{
    let day_ms = day_ms.max(1);
    let mut report = LifecycleReport::default();
    let mut salt = now_ms.rotate_left(20);
    for (bucket, b) in store.list_buckets()? {
        let Some(rules) = b.config("lifecycle").and_then(|d| parse_lifecycle(d).ok()) else {
            continue;
        };
        if !rules.iter().any(|r| r.enabled) {
            continue;
        }
        // Collect decisions from a full version listing, then act.
        let mut expire_current: Vec<String> = Vec::new();
        let mut remove_versions: Vec<(String, String)> = Vec::new();
        let mut remove_markers: Vec<(String, String)> = Vec::new();
        let mut transitions: Vec<(String, ObjectRecord, String)> = Vec::new();
        let mut restores_due: Vec<(String, String)> = Vec::new();
        let mut marker: Option<(String, String)> = None;
        // Per key: (key, newest-first versions).
        let mut current_key: Option<String> = None;
        let mut versions: Vec<ObjectRecord> = Vec::new();
        let mut flush = |key: &str, versions: &[ObjectRecord]| {
            for (i, v) in versions.iter().enumerate() {
                let rules_for = || rules.iter().filter(|r| applies(r, key, v));
                if v.sys(fs_store::RESTORE_UNTIL)
                    .and_then(|t| t.parse::<u64>().ok())
                    .is_some_and(|t| now_ms >= t)
                {
                    restores_due.push((key.to_string(), v.version_label().to_string()));
                }
                if i == 0 {
                    if v.delete_marker {
                        if versions.len() == 1 && rules_for().any(|r| r.expired_delete_marker) {
                            remove_markers.push((key.to_string(), v.version_label().to_string()));
                        }
                        continue;
                    }
                    let expired = rules_for().any(|r| {
                        r.expiration_days
                            .is_some_and(|d| now_ms >= due(v.last_modified_ms, d, day_ms))
                            || r.expiration_date_ms.is_some_and(|t| now_ms >= t)
                    });
                    if expired {
                        expire_current.push(key.to_string());
                    } else if v.tiered().is_none()
                        && let Some(class) = rules_for().find_map(|r| {
                            let (when, class) = r.transition.as_ref()?;
                            let is_due = match *when {
                                When::Days(d) => now_ms >= due(v.last_modified_ms, d, day_ms),
                                When::Date(t) => now_ms >= t,
                            };
                            is_due.then(|| class.clone())
                        })
                    {
                        transitions.push((key.to_string(), v.clone(), class));
                    }
                } else {
                    let became_noncurrent = versions[i - 1].last_modified_ms;
                    if rules_for().any(|r| {
                        r.noncurrent_days
                            .is_some_and(|d| now_ms >= due(became_noncurrent, d, day_ms))
                    }) {
                        remove_versions.push((key.to_string(), v.version_label().to_string()));
                    } else if !v.delete_marker
                        && v.tiered().is_none()
                        && let Some(class) = rules_for().find_map(|r| {
                            let (d, class) = r.noncurrent_transition.as_ref()?;
                            (now_ms >= due(became_noncurrent, *d, day_ms)).then(|| class.clone())
                        })
                    {
                        transitions.push((key.to_string(), v.clone(), class));
                    }
                }
            }
        };
        loop {
            let page = store.list_versions(
                &bucket,
                &VersionQuery {
                    key_marker: marker.as_ref().map(|m| m.0.clone()),
                    version_id_marker: marker.as_ref().map(|m| m.1.clone()),
                    max_keys: 1000,
                    ..VersionQuery::default()
                },
            )?;
            for e in &page.entries {
                let VersionEntry::Version(key, rec, _) = e else {
                    continue;
                };
                marker = Some((key.clone(), rec.version_label().to_string()));
                if current_key.as_deref() != Some(key.as_str()) {
                    if let Some(k) = current_key.take() {
                        flush(&k, &versions);
                    }
                    current_key = Some(key.clone());
                    versions.clear();
                }
                versions.push(rec.clone());
            }
            if !page.is_truncated {
                break;
            }
        }
        if let Some(k) = current_key.take() {
            flush(&k, &versions);
        }
        for key in expire_current {
            if store
                .delete_version(&bucket, &key, None, false)
                .await
                .is_ok()
            {
                report.expired += 1;
            }
        }
        for (key, vid) in remove_versions {
            if store
                .delete_version(&bucket, &key, Some(&vid), false)
                .await
                .is_ok_and(|d| d.existed)
            {
                report.noncurrent_removed += 1;
            }
        }
        for (key, vid) in remove_markers {
            if store
                .delete_version(&bucket, &key, Some(&vid), false)
                .await
                .is_ok_and(|d| d.existed)
            {
                report.markers_removed += 1;
            }
        }
        if let Some(tiers) = tiers {
            for (key, rec, class) in transitions {
                salt = salt.wrapping_add(0x9E37_79B9_7F4A_7C15);
                match crate::tier::transition(store, tiers, &bucket, &key, &rec, &class, salt).await
                {
                    Ok(true) => report.transitioned += 1,
                    Ok(false) => {}
                    Err(e) => eprintln!("lifecycle: transition of {bucket}/{key} to {class}: {e}"),
                }
            }
        }
        for (key, vid) in restores_due {
            if store
                .expire_restored(&bucket, &key, &vid, now_ms)
                .await
                .unwrap_or(false)
            {
                report.restores_expired += 1;
            }
        }
        for (id, up) in store.list_uploads(&bucket)? {
            let stale = rules.iter().any(|r| {
                r.enabled
                    && up.key.starts_with(&r.prefix)
                    && r.abort_mpu_days
                        .is_some_and(|d| now_ms >= due(up.initiated_ms, d, day_ms))
            });
            if stale && store.abort_multipart(&bucket, &up.key, &id).await.is_ok() {
                report.uploads_aborted += 1;
            }
        }
    }
    if let Some(tiers) = tiers {
        report.remote_deleted = crate::tier::gc_pass(store, tiers).await as u64;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fs_core_io::{Clock, block_on};
    use fs_sim::{FaultConfig, SimClock, SimDisk, SimRng};
    use fs_store::{ChunkedBody, PutOptions, StoreConfig, Versioning};

    use super::*;

    #[test]
    fn expires_current_noncurrent_and_markers() {
        let disks: Vec<SimDisk> = (0..4)
            .map(|i| SimDisk::new(SimRng::new(i), FaultConfig::CRASH_ONLY))
            .collect();
        let clock = Arc::new(SimClock::new());
        let store = block_on(ObjectStore::open(
            disks,
            clock.clone(),
            Arc::new(SimRng::new(9)),
            StoreConfig::default(),
        ))
        .expect("open")
        .0;
        store.create_bucket("bkt").expect("bucket");
        store
            .set_versioning("bkt", Versioning::Enabled)
            .expect("versioning");
        let put = |k: &str| {
            let mut b = ChunkedBody::whole(b"x".to_vec());
            block_on(store.put_object("bkt", k, &mut b, PutOptions::default())).expect("put")
        };
        put("logs/a");
        put("logs/a");
        put("keep/b");
        let doc = "<LifecycleConfiguration><Rule><ID>r</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule><Rule><ID>m</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>";
        store
            .update_bucket("bkt", |b| {
                b.set_config("lifecycle", Some(doc.to_string()));
                Ok(())
            })
            .expect("config");
        let now = u64::try_from(clock.wall_unix_nanos() / 1_000_000).expect("time");
        assert_eq!(
            block_on(run(&store, now)).expect("run"),
            LifecycleReport::default()
        );
        // Two days later: logs/a's current version expires (a marker is
        // added) and its noncurrent version is removed.
        let later = now + 2 * DAY_MS + 1;
        let r = block_on(run(&store, later)).expect("run");
        assert_eq!((r.expired, r.noncurrent_removed), (1, 1));
        // Later still: the remaining versions are noncurrent and go, then
        // the marker is the only version left and is removed.
        let r = block_on(run(&store, later + 3 * DAY_MS)).expect("run");
        assert_eq!(r.noncurrent_removed, 1);
        let r = block_on(run(&store, later + 3 * DAY_MS)).expect("run");
        assert_eq!(r.markers_removed, 1);
        assert!(store.head_object("bkt", "keep/b").is_ok());
        let left = store
            .list_versions(
                "bkt",
                &VersionQuery {
                    prefix: "logs/".into(),
                    max_keys: 10,
                    ..VersionQuery::default()
                },
            )
            .expect("list");
        assert!(left.entries.is_empty(), "{left:?}");
    }
}
