//! Bucket and object sub-resources: tagging, CORS, lifecycle, and the
//! stored bucket configurations (encryption, ownership controls, public
//! access block, website, notification, ...).

use http::{HeaderMap, HeaderValue, Method};

use fs_core_io::Disk;

use super::{Query, Resp, S3Service, empty, header, hv, version_param, xml_resp};
use crate::auth::AuthContext;
use crate::body::Raw;
use crate::config;
use crate::error::S3Error;
use crate::xml::Xml;

/// Bucket sub-resources handled here, in routing order.
pub(super) const BUCKET_SUBRESOURCES: &[&str] = &[
    "tagging",
    "cors",
    "lifecycle",
    "encryption",
    "ownershipControls",
    "publicAccessBlock",
    "website",
    "notification",
    "logging",
    "accelerate",
    "requestPayment",
    "replication",
];

fn not_found(code: &'static str, message: &str) -> S3Error {
    S3Error {
        status: 404,
        code,
        message: message.into(),
        headers: Vec::new(),
    }
}

/// The 404 for a missing configuration of `name`.
fn missing(name: &str) -> S3Error {
    match name {
        "tagging" => not_found("NoSuchTagSet", "The TagSet does not exist"),
        "cors" => not_found(
            "NoSuchCORSConfiguration",
            "The CORS configuration does not exist",
        ),
        "lifecycle" => not_found(
            "NoSuchLifecycleConfiguration",
            "The lifecycle configuration does not exist",
        ),
        "encryption" => not_found(
            "ServerSideEncryptionConfigurationNotFoundError",
            "The server side encryption configuration was not found",
        ),
        "ownershipControls" => not_found(
            "OwnershipControlsNotFoundError",
            "The bucket ownership controls were not found",
        ),
        "publicAccessBlock" => not_found(
            "NoSuchPublicAccessBlockConfiguration",
            "The public access block configuration was not found",
        ),
        "website" => not_found(
            "NoSuchWebsiteConfiguration",
            "The specified bucket does not have a website configuration",
        ),
        "replication" => not_found(
            "ReplicationConfigurationNotFoundError",
            "The replication configuration was not found",
        ),
        "policy" => not_found("NoSuchBucketPolicy", "The bucket policy does not exist"),
        "object-lock" => not_found(
            "ObjectLockConfigurationNotFoundError",
            "Object Lock configuration does not exist for this bucket",
        ),
        _ => S3Error::no_such_key(),
    }
}

/// A stored configuration with no 404: what GET returns when none is set.
fn default_doc(name: &str) -> Option<String> {
    let root = match name {
        "notification" => "NotificationConfiguration",
        "logging" => "BucketLoggingStatus",
        "accelerate" => "AccelerateConfiguration",

        "requestPayment" => {
            let mut x = Xml::root("RequestPaymentConfiguration");
            x.elem("Payer", "BucketOwner");
            return Some(x.finish("RequestPaymentConfiguration"));
        }
        _ => return None,
    };
    Some(Xml::root(root).finish(root))
}

/// An `OwnershipControls` document.
pub(super) fn ownership_doc(ownership: &str) -> String {
    let mut x = Xml::root("OwnershipControls");
    x.open("Rule")
        .elem("ObjectOwnership", ownership)
        .close("Rule");
    x.finish("OwnershipControls")
}

/// Validates (and normalizes, where the stored form differs) a document.
fn validate(name: &str, doc: &str) -> Result<String, S3Error> {
    let root_of = |expected: &str| -> Result<(), S3Error> {
        let d = config::parse(doc)?;
        if d.root_element().tag_name().name() != expected {
            return Err(S3Error::malformed_xml());
        }
        Ok(())
    };
    match name {
        "tagging" => Ok(config::tagging_xml(&config::parse_tagging(doc, 50)?)),
        "cors" => Ok(config::cors_xml(&config::parse_cors(doc)?)),
        "lifecycle" => {
            config::parse_lifecycle(doc)?;
            let mut n = 0u32;
            config::lifecycle_with_ids(doc, || {
                n += 1;
                format!("rule-{n}")
            })
        }
        "encryption" => {
            let d = config::parse(doc)?;
            let root = d.root_element();
            if root.tag_name().name() != "ServerSideEncryptionConfiguration" {
                return Err(S3Error::malformed_xml());
            }
            let rule = config::children(root, "Rule")
                .next()
                .ok_or_else(S3Error::malformed_xml)?;
            let by_default = config::children(rule, "ApplyServerSideEncryptionByDefault")
                .next()
                .ok_or_else(S3Error::malformed_xml)?;
            match config::child_text(by_default, "SSEAlgorithm").as_deref() {
                Some("AES256" | "aws:kms" | "aws:kms:dsse") => Ok(doc.to_string()),
                _ => Err(S3Error::malformed_xml()),
            }
        }
        "ownershipControls" => {
            let d = config::parse(doc)?;
            let root = d.root_element();
            if root.tag_name().name() != "OwnershipControls" {
                return Err(S3Error::malformed_xml());
            }
            let rule = config::children(root, "Rule")
                .next()
                .ok_or_else(S3Error::malformed_xml)?;
            match config::child_text(rule, "ObjectOwnership").as_deref() {
                Some("BucketOwnerEnforced" | "BucketOwnerPreferred" | "ObjectWriter") => {
                    Ok(doc.to_string())
                }
                _ => Err(S3Error::malformed_xml()),
            }
        }
        "publicAccessBlock" => {
            root_of("PublicAccessBlockConfiguration")?;
            Ok(doc.to_string())
        }
        "website" => {
            root_of("WebsiteConfiguration")?;
            Ok(doc.to_string())
        }
        "notification" => {
            root_of("NotificationConfiguration")?;
            Ok(doc.to_string())
        }
        "logging" => {
            root_of("BucketLoggingStatus")?;
            Ok(doc.to_string())
        }
        "accelerate" => {
            root_of("AccelerateConfiguration")?;
            Ok(doc.to_string())
        }
        "requestPayment" => {
            let d = config::parse(doc)?;
            match config::child_text(d.root_element(), "Payer").as_deref() {
                Some("BucketOwner" | "Requester") => Ok(doc.to_string()),
                _ => Err(S3Error::malformed_xml()),
            }
        }
        "replication" => {
            root_of("ReplicationConfiguration")?;
            Ok(doc.to_string())
        }
        _ => Err(S3Error::malformed_xml()),
    }
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Stores (`Some`) or removes (`None`) a bucket configuration document.
    pub(super) fn set_bucket_config(
        &self,
        bucket: &str,
        name: &str,
        doc: Option<String>,
    ) -> Result<(), S3Error> {
        self.store.update_bucket(bucket, |b| {
            b.set_config(name, doc.clone());
            Ok(())
        })?;
        Ok(())
    }

    /// GET/PUT/DELETE of a stored bucket configuration.
    pub(super) async fn bucket_config(
        &self,
        name: &str,
        method: &Method,
        bucket: &str,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        match *method {
            Method::GET => {
                let b = self.store.head_bucket(bucket)?;
                match b.config(name) {
                    Some(doc) => Ok(xml_resp(doc.to_string())),
                    None => default_doc(name).map(xml_resp).ok_or_else(|| missing(name)),
                }
            }
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 256 * 1024).await?;
                let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                self.store.head_bucket(bucket)?;
                if name == "notification" {
                    super::notify::parse(&doc, &self.cfg.notify_arns)?;
                }
                let stored = validate(name, &doc)?;
                if name == "lifecycle" {
                    let tiers = crate::tier::load(&self.store)?;
                    for r in config::parse_lifecycle(&stored)? {
                        let classes = r.transition.iter().map(|t| &t.1);
                        for c in classes.chain(r.noncurrent_transition.iter().map(|t| &t.1)) {
                            if !tiers.iter().any(|t| t.name == *c) {
                                return Err(S3Error::invalid_argument(format!(
                                    "the storage class {c} is not a configured tier"
                                )));
                            }
                        }
                    }
                }
                if name == "ownershipControls"
                    && stored.contains("BucketOwnerEnforced")
                    && self
                        .bucket_acl(&self.store.head_bucket(bucket)?)
                        .grants
                        .len()
                        > 1
                {
                    return Err(S3Error::invalid_bucket_acl_with_ownership());
                }
                self.set_bucket_config(bucket, name, Some(stored))?;
                Ok(empty(200))
            }
            Method::DELETE => {
                self.store.head_bucket(bucket)?;
                self.set_bucket_config(bucket, name, None)?;
                Ok(empty(204))
            }
            _ => Err(S3Error::method_not_allowed()),
        }
    }

    /// GET/PUT/DELETE `?tagging` on an object (version).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn object_tagging(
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
        let rec = match *method {
            Method::GET => self.store.head_version(bucket, key, vid.as_deref())?,
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 64 * 1024).await?;
                let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                let tags = config::parse_tagging(&doc, 10)?;
                self.store
                    .update_version(bucket, key, vid.as_deref(), |r| {
                        r.tags = tags.clone();
                        Ok(())
                    })?
            }
            Method::DELETE => self
                .store
                .update_version(bucket, key, vid.as_deref(), |r| {
                    r.tags.clear();
                    Ok(())
                })?,
            _ => return Err(S3Error::method_not_allowed()),
        };
        let mut r = match *method {
            Method::GET => xml_resp(config::tagging_xml(&rec.tags)),
            Method::PUT => empty(200),
            _ => empty(204),
        };
        if !rec.version_id.is_empty() || vid.is_some() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(rec.version_label()));
        }
        Ok(r)
    }

    /// `x-amz-expiration` for an object under the bucket's lifecycle rules.
    pub(super) fn expiration(
        &self,
        bucket: &str,
        key: &str,
        rec: &fs_store::ObjectRecord,
    ) -> Option<HeaderValue> {
        let b = self.store.head_bucket(bucket).ok()?;
        let rules = config::parse_lifecycle(b.config("lifecycle")?).ok()?;
        config::expiration_header(&rules, key, &rec.tags, rec.last_modified_ms).map(|v| hv(&v))
    }

    /// CORS headers for a request carrying `Origin` (preflight or actual).
    /// Returns `None` when no rule allows it.
    pub(super) fn cors_headers(
        &self,
        bucket: &str,
        method: &str,
        headers: &HeaderMap,
    ) -> Option<HeaderMap> {
        let origin = header(headers, "origin")?;
        let b = self.store.head_bucket(bucket).ok()?;
        let rules = config::parse_cors(b.config("cors")?).ok()?;
        let method = header(headers, "access-control-request-method").unwrap_or(method);
        let requested: Vec<String> = header(headers, "access-control-request-headers")
            .map(|h| {
                h.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let rule = config::cors_match(&rules, origin, method, &requested)?;
        let mut h = HeaderMap::new();
        let allow_origin = if rule.origins.iter().any(|o| o == "*") {
            "*"
        } else {
            origin
        };
        h.insert("access-control-allow-origin", hv(allow_origin));
        h.insert("access-control-allow-methods", hv(&rule.methods.join(", ")));
        if !requested.is_empty() {
            h.insert("access-control-allow-headers", hv(&requested.join(", ")));
        }
        if !rule.expose.is_empty() {
            h.insert("access-control-expose-headers", hv(&rule.expose.join(", ")));
        }
        if let Some(age) = rule.max_age {
            h.insert("access-control-max-age", hv(&age.to_string()));
        }
        if allow_origin != "*" {
            h.insert("vary", HeaderValue::from_static("Origin"));
            h.insert(
                "access-control-allow-credentials",
                HeaderValue::from_static("true"),
            );
        }
        Some(h)
    }

    /// An `OPTIONS` preflight request (never authenticated).
    pub(super) fn preflight(&self, bucket: &str, headers: &HeaderMap) -> Result<Resp, S3Error> {
        let forbidden = |m: &str| S3Error {
            status: 403,
            code: "AccessForbidden",
            message: m.into(),
            headers: Vec::new(),
        };
        if header(headers, "origin").is_none()
            || header(headers, "access-control-request-method").is_none()
        {
            return Err(S3Error::invalid_request(
                "Insufficient information. Origin request header needed.",
            ));
        }
        let b = self.store.head_bucket(bucket)?;
        if b.config("cors").is_none() {
            return Err(forbidden(
                "CORSResponse: CORS is not enabled for this bucket.",
            ));
        }
        match self.cors_headers(bucket, "OPTIONS", headers) {
            Some(h) => {
                let mut r = empty(200);
                r.headers_mut().extend(h);
                Ok(r)
            }
            None => Err(forbidden(
                "CORSResponse: This CORS request is not allowed. This is usually because the evalution of Origin, request method / Access-Control-Request-Method or Access-Control-Request-Headers are not whitelisted by the resource's CORS spec.",
            )),
        }
    }
}
