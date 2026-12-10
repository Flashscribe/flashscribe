//! Object lock: the bucket configuration (`?object-lock`), per-version
//! retention (`?retention`) and legal hold (`?legal-hold`), the lock request
//! headers on writes, and the lock response headers on reads.
//!
//! Enforcement of deletion is in the metadata delete transaction
//! (`fs_meta::lock_blocks_delete`), so a check cannot race a change.

use http::{HeaderMap, HeaderValue, Method};

use fs_core_io::Disk;
use fs_store::{BucketRecord, MetaError, ObjectRecord, Versioning};

use super::{Query, Resp, S3Service, empty, header, hv, version_param, xml_resp};
use crate::auth::AuthContext;
use crate::body::Raw;
use crate::config;
use crate::error::S3Error;
use crate::time::{iso8601, parse_iso8601};
use crate::xml::Xml;

const DAY_MS: u64 = 86_400_000;

fn invalid_retention() -> S3Error {
    S3Error {
        status: 400,
        code: "InvalidRetentionPeriod",
        message: "The retention period must be a positive integer.".into(),
        headers: Vec::new(),
    }
}

fn no_lock_config() -> S3Error {
    S3Error {
        status: 404,
        code: "ObjectLockConfigurationNotFoundError",
        message: "Object Lock configuration does not exist for this bucket".into(),
        headers: Vec::new(),
    }
}

fn no_object_lock() -> S3Error {
    S3Error {
        status: 404,
        code: "NoSuchObjectLockConfiguration",
        message: "The specified object does not have a ObjectLock configuration".into(),
        headers: Vec::new(),
    }
}

fn not_lock_bucket() -> S3Error {
    S3Error::invalid_request("Bucket is missing ObjectLockConfiguration")
}

/// `(mode, retention in ms)` of a bucket's default retention rule.
pub(crate) fn default_retention(b: &BucketRecord) -> Option<(String, u64)> {
    let doc = b.config("object-lock")?;
    let d = config::parse(doc).ok()?;
    let rule = config::children(d.root_element(), "Rule").next()?;
    let dr = config::children(rule, "DefaultRetention").next()?;
    let mode = config::child_text(dr, "Mode")?;
    let days: u64 = match (
        config::child_text(dr, "Days"),
        config::child_text(dr, "Years"),
    ) {
        (Some(d), None) => d.trim().parse().ok()?,
        (None, Some(y)) => y.trim().parse::<u64>().ok()?.saturating_mul(365),
        _ => return None,
    };
    // Saturates: the configuration accepts any positive number.
    Some((mode, days.saturating_mul(DAY_MS)))
}

/// Validates an `ObjectLockConfiguration` document.
fn parse_lock_config(doc: &str) -> Result<(), S3Error> {
    let d = config::parse(doc)?;
    let root = d.root_element();
    if root.tag_name().name() != "ObjectLockConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    if config::child_text(root, "ObjectLockEnabled").as_deref() != Some("Enabled") {
        return Err(S3Error::malformed_xml());
    }
    if let Some(rule) = config::children(root, "Rule").next() {
        let dr = config::children(rule, "DefaultRetention")
            .next()
            .ok_or_else(S3Error::malformed_xml)?;
        match config::child_text(dr, "Mode").as_deref() {
            Some("GOVERNANCE" | "COMPLIANCE") => {}
            _ => return Err(S3Error::malformed_xml()),
        }
        let n = match (
            config::child_text(dr, "Days"),
            config::child_text(dr, "Years"),
        ) {
            (Some(v), None) | (None, Some(v)) => v,
            _ => return Err(S3Error::malformed_xml()),
        };
        match n.trim().parse::<i64>() {
            Ok(v) if v > 0 => {}
            _ => return Err(invalid_retention()),
        }
    }
    Ok(())
}

/// Adds the object lock response headers for a version.
pub(crate) fn lock_headers(rec: &ObjectRecord, h: &mut HeaderMap) {
    if let Some(m) = rec.sys("lock-mode") {
        h.insert("x-amz-object-lock-mode", hv(m));
        if let Some(u) = rec.sys("lock-until").and_then(|u| u.parse::<u64>().ok()) {
            h.insert("x-amz-object-lock-retain-until-date", hv(&iso8601(u)));
        }
    }
    if let Some(l) = rec.sys("legal-hold") {
        h.insert(
            "x-amz-object-lock-legal-hold",
            HeaderValue::from_str(l).unwrap_or(HeaderValue::from_static("OFF")),
        );
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// The lock system metadata for a new object (request headers, else the
    /// bucket's default retention).
    pub(crate) fn new_object_lock(
        &self,
        b: &BucketRecord,
        headers: &HeaderMap,
    ) -> Result<Vec<(String, String)>, S3Error> {
        let mode = header(headers, "x-amz-object-lock-mode");
        let until = header(headers, "x-amz-object-lock-retain-until-date");
        let hold = header(headers, "x-amz-object-lock-legal-hold");
        if (mode.is_some() || until.is_some() || hold.is_some()) && !b.object_lock {
            return Err(not_lock_bucket());
        }
        let mut sys = Vec::new();
        match (mode, until) {
            (Some(m), Some(u)) => {
                if !matches!(m, "GOVERNANCE" | "COMPLIANCE") {
                    return Err(S3Error::invalid_argument("Unknown wormMode directive."));
                }
                let ms = parse_iso8601(u).ok_or_else(|| {
                    S3Error::invalid_argument("The retain until date must be in ISO 8601 format")
                })?;
                if ms <= self.now_ms() {
                    return Err(S3Error::invalid_argument(
                        "The retain until date must be in the future!",
                    ));
                }
                sys.push(("lock-mode".to_string(), m.to_string()));
                sys.push(("lock-until".to_string(), ms.to_string()));
            }
            (None, None) => {
                if b.object_lock
                    && let Some((m, period)) = default_retention(b)
                {
                    sys.push(("lock-mode".to_string(), m));
                    sys.push((
                        "lock-until".to_string(),
                        self.now_ms().saturating_add(period).to_string(),
                    ));
                }
            }
            _ => {
                return Err(S3Error::invalid_argument(
                    "x-amz-object-lock-retain-until-date and x-amz-object-lock-mode must both be supplied",
                ));
            }
        }
        if let Some(h) = hold {
            if !matches!(h, "ON" | "OFF") {
                return Err(S3Error::invalid_argument(
                    "Legal Hold must be either of 'ON' or 'OFF'",
                ));
            }
            sys.push(("legal-hold".to_string(), h.to_string()));
        }
        Ok(sys)
    }

    /// `?object-lock` on a bucket.
    pub(super) async fn bucket_lock_op(
        &self,
        method: &Method,
        bucket: &str,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let b = self.store.head_bucket(bucket)?;
        match *method {
            Method::GET => {
                if !b.object_lock {
                    return Err(no_lock_config());
                }
                Ok(xml_resp(b.config("object-lock").map_or_else(
                    || {
                        let mut x = Xml::root("ObjectLockConfiguration");
                        x.elem("ObjectLockEnabled", "Enabled");
                        x.finish("ObjectLockConfiguration")
                    },
                    str::to_string,
                )))
            }
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 64 * 1024).await?;
                let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                parse_lock_config(&doc)?;
                self.store.update_bucket(bucket, |b| {
                    if !b.object_lock {
                        if b.versioning != Versioning::Enabled {
                            return Err(MetaError::InvalidState(
                                "Versioning must be 'Enabled' on the bucket to apply a Object Lock configuration".into(),
                            ));
                        }
                        b.object_lock = true;
                    }
                    b.set_config("object-lock", Some(doc.clone()));
                    Ok(())
                })?;
                Ok(empty(200))
            }
            _ => Err(S3Error::method_not_allowed()),
        }
    }

    /// `?retention` on an object version.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn retention_op(
        &self,
        method: &Method,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let vid = version_param(q)?;
        let b = self.store.head_bucket(bucket)?;
        if !b.object_lock {
            return Err(not_lock_bucket());
        }
        let rec = match *method {
            Method::GET => {
                let rec = self.store.head_version(bucket, key, vid.as_deref())?;
                let (Some(mode), Some(until)) = (rec.sys("lock-mode"), rec.sys("lock-until"))
                else {
                    return Err(no_object_lock());
                };
                let mut x = Xml::root("Retention");
                x.elem("Mode", mode)
                    .elem("RetainUntilDate", iso8601(until.parse().unwrap_or(0)));
                let mut r = xml_resp(x.finish("Retention"));
                if !rec.version_id.is_empty() {
                    r.headers_mut()
                        .insert("x-amz-version-id", hv(&rec.version_id));
                }
                return Ok(r);
            }
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 64 * 1024).await?;
                let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                let d = config::parse(&doc)?;
                let root = d.root_element();
                if root.tag_name().name() != "Retention" {
                    return Err(S3Error::malformed_xml());
                }
                let mode = config::child_text(root, "Mode");
                let until = config::child_text(root, "RetainUntilDate");
                let (mode, until) = match (mode.as_deref(), until) {
                    (Some(m @ ("GOVERNANCE" | "COMPLIANCE")), Some(u)) => {
                        let ms = parse_iso8601(&u).ok_or_else(S3Error::malformed_xml)?;
                        (Some(m.to_string()), Some(ms))
                    }
                    (None, None) => (None, None),
                    _ => return Err(S3Error::malformed_xml()),
                };
                if until.is_some_and(|u| u <= self.now_ms()) {
                    return Err(S3Error {
                        message: "The retain until date must be in the future!".into(),
                        ..S3Error::malformed_xml()
                    });
                }
                let bypass = header(headers, "x-amz-bypass-governance-retention")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                let now = self.now_ms();
                self.store
                    .update_version(bucket, key, vid.as_deref(), |r| {
                        let old_mode = r.sys("lock-mode").map(str::to_string);
                        let old_until: u64 = r
                            .sys("lock-until")
                            .and_then(|u| u.parse().ok())
                            .unwrap_or(0);
                        if old_until > now {
                            let weaker = until.is_none_or(|u| u < old_until) || mode != old_mode;
                            match old_mode.as_deref() {
                                Some("COMPLIANCE") if weaker => {
                                    return Err(MetaError::ObjectLocked);
                                }
                                Some("GOVERNANCE") if weaker && !bypass => {
                                    return Err(MetaError::ObjectLocked);
                                }
                                _ => {}
                            }
                        }
                        r.set_sys("lock-mode", mode.clone());
                        r.set_sys("lock-until", until.map(|u| u.to_string()));
                        Ok(())
                    })
                    .map_err(|e| match e {
                        fs_store::StoreError::ObjectLocked => S3Error::access_denied(),
                        e => e.into(),
                    })?
            }
            _ => return Err(S3Error::method_not_allowed()),
        };
        let mut r = empty(200);
        if !rec.version_id.is_empty() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(&rec.version_id));
        }
        Ok(r)
    }

    /// `?legal-hold` on an object version.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn legal_hold_op(
        &self,
        method: &Method,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let vid = version_param(q)?;
        let b = self.store.head_bucket(bucket)?;
        if !b.object_lock {
            return Err(not_lock_bucket());
        }
        match *method {
            Method::GET => {
                let rec = self.store.head_version(bucket, key, vid.as_deref())?;
                let status = rec.sys("legal-hold").ok_or_else(no_object_lock)?;
                let mut x = Xml::root("LegalHold");
                x.elem("Status", status);
                Ok(xml_resp(x.finish("LegalHold")))
            }
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 64 * 1024).await?;
                let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                let d = config::parse(&doc)?;
                let status = match config::child_text(d.root_element(), "Status").as_deref() {
                    Some(s @ ("ON" | "OFF")) => s.to_string(),
                    _ => return Err(S3Error::malformed_xml()),
                };
                self.store
                    .update_version(bucket, key, vid.as_deref(), |r| {
                        r.set_sys("legal-hold", Some(status.clone()));
                        Ok(())
                    })?;
                Ok(empty(200))
            }
            _ => Err(S3Error::method_not_allowed()),
        }
    }
}
