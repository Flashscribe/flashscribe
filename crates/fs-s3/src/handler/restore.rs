//! `POST /bucket/key?restore` (RestoreObject): brings a copy of a version
//! transitioned to a remote tier back for a number of days.
//!
//! The copy is written before the response (`202 Accepted` for a new
//! restore, `200 OK` when a copy was already there and only its expiry
//! moved). Reads never need a restore here: a transitioned version reads
//! through its tier; a restored copy makes reads local.

use http::HeaderMap;

use fs_core_io::Disk;

use super::{Resp, S3Service, empty, version_param};
use crate::auth::AuthContext;
use crate::body::Raw;
use crate::error::S3Error;

/// Longest restore accepted (days).
const MAX_DAYS: u64 = 36_500;

fn invalid_object_state() -> S3Error {
    S3Error {
        status: 403,
        code: "InvalidObjectState",
        message: "Restore is not allowed for the object's current storage class".into(),
        headers: Vec::new(),
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    pub(super) async fn restore_object(
        &self,
        bucket: &str,
        key: &str,
        q: &super::Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let vid = version_param(q)?;
        let raw = self.collect(body, headers, auth, 64 * 1024).await?;
        let days = if raw.is_empty() {
            1
        } else {
            let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
            let d = crate::config::parse(&doc)?;
            let root = d.root_element();
            if root.tag_name().name() != "RestoreRequest" {
                return Err(S3Error::malformed_xml());
            }
            match root
                .children()
                .find(|n| n.has_tag_name("Days"))
                .and_then(|n| n.text())
            {
                Some(t) => t
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|d| (1..=MAX_DAYS).contains(d))
                    .ok_or_else(|| S3Error::invalid_argument("Days must be a positive integer"))?,
                None => 1,
            }
        };
        let rec = self.store.head_version(bucket, key, vid.as_deref())?;
        if rec.delete_marker {
            return Err(S3Error::method_not_allowed());
        }
        if rec.tiered().is_none() {
            return Err(invalid_object_state());
        }
        let now = u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(0);
        let had = crate::tier::restore(
            &self.store,
            bucket,
            key,
            rec.version_label(),
            now,
            days,
            self.cfg.day_ms.max(1),
        )
        .await?;
        Ok(empty(if had { 200 } else { 202 }))
    }
}
