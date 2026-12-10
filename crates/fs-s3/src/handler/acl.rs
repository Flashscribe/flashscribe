//! ACL and bucket policy sub-resources, and the ACL request headers
//! (`x-amz-acl`, `x-amz-grant-*`).

use http::{HeaderMap, Method};

use fs_core_io::Disk;
use fs_iam::acl::CANNED;
use fs_iam::{Acl, Grant, Grantee, Permission, Policy};
use fs_store::BucketRecord;

use super::authz::{Caller, acls_disabled, public_access_block};
use super::{Query, Resp, S3Service, empty, header, hv, version_param, xml_resp};
use crate::auth::AuthContext;
use crate::body::Raw;
use crate::config;
use crate::error::S3Error;
use crate::xml::Xml;

const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";

fn acl_not_supported() -> S3Error {
    S3Error {
        status: 400,
        code: "AccessControlListNotSupported",
        message: "The bucket does not allow ACLs".into(),
        headers: Vec::new(),
    }
}

/// Renders an `AccessControlPolicy`.
pub(crate) fn acl_xml(acl: &Acl) -> String {
    let mut x = Xml::root("AccessControlPolicy");
    x.open("Owner")
        .elem("ID", &acl.owner_id)
        .elem("DisplayName", &acl.owner_name)
        .close("Owner");
    x.open("AccessControlList");
    for g in &acl.grants {
        x.open("Grant");
        match &g.grantee {
            Grantee::User { id, display_name } => {
                x.raw(&format!(
                    "<Grantee xmlns:xsi=\"{XSI}\" xsi:type=\"CanonicalUser\">"
                ));
                x.elem("ID", id).elem("DisplayName", display_name);
            }
            Grantee::Group(uri) => {
                x.raw(&format!("<Grantee xmlns:xsi=\"{XSI}\" xsi:type=\"Group\">"));
                x.elem("URI", uri);
            }
        }
        x.raw("</Grantee>");
        x.elem("Permission", g.permission.as_str()).close("Grant");
    }
    x.close("AccessControlList");
    x.finish("AccessControlPolicy")
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    fn resolve_user(&self, id: &str) -> Result<(String, String), S3Error> {
        self.directory()
            .by_canonical_id(id)
            .ok_or_else(|| S3Error::invalid_argument("Invalid id"))
    }

    fn resolve_email(&self, email: &str) -> Result<(String, String), S3Error> {
        self.directory().by_email(email).ok_or_else(|| S3Error {
            status: 400,
            code: "UnresolvableGrantByEmailAddress",
            message: "The e-mail address you provided does not match any account on record.".into(),
            headers: Vec::new(),
        })
    }

    /// Parses an `AccessControlPolicy` body.
    fn parse_acl(&self, doc: &str, owner: &Acl) -> Result<Acl, S3Error> {
        let d = config::parse(doc)?;
        let root = d.root_element();
        if root.tag_name().name() != "AccessControlPolicy" {
            return Err(S3Error::malformed_xml());
        }
        let owner_id = config::children(root, "Owner")
            .next()
            .and_then(|o| config::child_text(o, "ID"));
        if let Some(id) = &owner_id
            && *id != owner.owner_id
        {
            return Err(S3Error::access_denied());
        }
        let list = config::children(root, "AccessControlList")
            .next()
            .ok_or_else(S3Error::malformed_xml)?;
        let mut acl = Acl {
            owner_id: owner.owner_id.clone(),
            owner_name: owner.owner_name.clone(),
            grants: Vec::new(),
        };
        for g in config::children(list, "Grant") {
            let perm = config::child_text(g, "Permission")
                .and_then(|p| Permission::parse(p.trim()))
                .ok_or_else(S3Error::malformed_xml)?;
            let grantee = config::children(g, "Grantee")
                .next()
                .ok_or_else(S3Error::malformed_xml)?;
            let kind = grantee
                .attributes()
                .find(|a| a.name() == "type")
                .map(|a| a.value().to_string())
                .unwrap_or_default();
            let grantee = match kind.as_str() {
                "CanonicalUser" => {
                    let id =
                        config::child_text(grantee, "ID").ok_or_else(S3Error::malformed_xml)?;
                    let (id, dn) = self.resolve_user(id.trim())?;
                    Grantee::User {
                        id,
                        display_name: dn,
                    }
                }
                "Group" => Grantee::Group(
                    config::child_text(grantee, "URI").ok_or_else(S3Error::malformed_xml)?,
                ),
                "AmazonCustomerByEmail" => {
                    let e = config::child_text(grantee, "EmailAddress")
                        .ok_or_else(S3Error::malformed_xml)?;
                    let (id, dn) = self.resolve_email(e.trim())?;
                    Grantee::User {
                        id,
                        display_name: dn,
                    }
                }
                _ => return Err(S3Error::malformed_xml()),
            };
            acl.grants.push(Grant {
                grantee,
                permission: perm,
            });
        }
        acl.grants
            .sort_by_key(|g| !matches!(g.grantee, Grantee::Group(_)));
        Ok(acl)
    }

    /// The ACL requested by headers (`x-amz-acl` or `x-amz-grant-*`), if any.
    pub(crate) fn acl_from_headers(
        &self,
        headers: &HeaderMap,
        owner_id: &str,
        owner_name: &str,
        bucket_owner: Option<(&str, &str)>,
    ) -> Result<Option<Acl>, S3Error> {
        let canned = header(headers, "x-amz-acl");
        let grant_headers = [
            ("x-amz-grant-read", Permission::Read),
            ("x-amz-grant-write", Permission::Write),
            ("x-amz-grant-read-acp", Permission::ReadAcp),
            ("x-amz-grant-write-acp", Permission::WriteAcp),
            ("x-amz-grant-full-control", Permission::FullControl),
        ];
        let any_grant = grant_headers.iter().any(|(h, _)| headers.contains_key(*h));
        if canned.is_some() && any_grant {
            return Err(S3Error::invalid_request(
                "Specifying both Canned ACLs and Header Grants is not allowed",
            ));
        }
        if let Some(c) = canned {
            if !CANNED.contains(&c) {
                return Err(S3Error::invalid_argument(format!("Invalid canned ACL {c}")));
            }
            return Ok(Acl::canned(c, owner_id, owner_name, bucket_owner));
        }
        if !any_grant {
            return Ok(None);
        }
        let mut acl = Acl {
            owner_id: owner_id.into(),
            owner_name: owner_name.into(),
            grants: Vec::new(),
        };
        for (h, perm) in grant_headers {
            let Some(v) = header(headers, h) else {
                continue;
            };
            for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (kind, val) = item
                    .split_once('=')
                    .ok_or_else(|| S3Error::invalid_argument("Invalid grant header"))?;
                let val = val.trim().trim_matches('"');
                let grantee = match kind.trim() {
                    "id" => {
                        let (id, dn) = self.resolve_user(val)?;
                        Grantee::User {
                            id,
                            display_name: dn,
                        }
                    }
                    "uri" => Grantee::Group(val.to_string()),
                    "emailAddress" => {
                        let (id, dn) = self.resolve_email(val)?;
                        Grantee::User {
                            id,
                            display_name: dn,
                        }
                    }
                    _ => return Err(S3Error::invalid_argument("Invalid grant header")),
                };
                acl.grants.push(Grant {
                    grantee,
                    permission: perm,
                });
            }
        }
        acl.grants
            .sort_by_key(|g| !matches!(g.grantee, Grantee::Group(_)));
        Ok(Some(acl))
    }

    /// Checks an ACL against the bucket's ownership controls and public access block.
    fn check_acl_allowed(
        &self,
        b: &BucketRecord,
        acl: &Acl,
        canned: Option<&str>,
    ) -> Result<(), S3Error> {
        if acls_disabled(b) && !matches!(canned, None | Some("bucket-owner-full-control")) {
            return Err(acl_not_supported());
        }
        if acls_disabled(b) && canned.is_none() && acl.grants.len() > 1 {
            return Err(acl_not_supported());
        }
        if public_access_block(b).block_public_acls && acl.is_public() {
            return Err(S3Error::access_denied());
        }
        Ok(())
    }

    /// The ACL for a new object written by `caller` into bucket `b`.
    pub(crate) fn new_object_acl(
        &self,
        caller: &Caller,
        b: &BucketRecord,
        headers: &HeaderMap,
    ) -> Result<Option<String>, S3Error> {
        let bucket_owner = self.bucket_acl(b);
        let (oid, oname) = match caller.canonical_id() {
            Some(id) => (id.to_string(), caller.display_name().to_string()),
            None => (
                bucket_owner.owner_id.clone(),
                bucket_owner.owner_name.clone(),
            ),
        };
        // Bucket-owner-enforced: the bucket owner owns every object.
        // Bucket-owner-preferred: it does when the writer grants it full control.
        let preferred = b
            .config("ownershipControls")
            .is_some_and(|d| d.contains("BucketOwnerPreferred"))
            && header(headers, "x-amz-acl") == Some("bucket-owner-full-control");
        let (oid, oname) = if acls_disabled(b) || preferred {
            (
                bucket_owner.owner_id.clone(),
                bucket_owner.owner_name.clone(),
            )
        } else {
            (oid, oname)
        };
        let acl = self.acl_from_headers(
            headers,
            &oid,
            &oname,
            Some((&bucket_owner.owner_id, &bucket_owner.owner_name)),
        )?;
        if let Some(a) = &acl {
            self.check_acl_allowed(b, a, header(headers, "x-amz-acl"))?;
        }
        let acl = acl.unwrap_or_else(|| Acl::private(&oid, &oname));
        // Objects owned by the bucket owner with the default ACL need no record.
        if acl == Acl::private(&bucket_owner.owner_id, &bucket_owner.owner_name) {
            return Ok(None);
        }
        Ok(Some(acl.to_json()))
    }

    /// The ACL for a new bucket.
    pub(crate) fn new_bucket_acl(
        &self,
        caller: &Caller,
        headers: &HeaderMap,
    ) -> Result<Acl, S3Error> {
        let root = self.directory().root().clone();
        let (oid, oname) = match caller.canonical_id() {
            Some(id) => (id.to_string(), caller.display_name().to_string()),
            None => (root.canonical_id, root.display_name),
        };
        Ok(self
            .acl_from_headers(headers, &oid, &oname, None)?
            .unwrap_or_else(|| Acl::private(&oid, &oname)))
    }

    /// `?acl` on a bucket.
    pub(super) async fn bucket_acl_op(
        &self,
        method: &Method,
        bucket: &str,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let b = self.store.head_bucket(bucket)?;
        let current = self.bucket_acl(&b);
        match *method {
            Method::GET => Ok(xml_resp(acl_xml(&current))),
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 64 * 1024).await?;
                let acl = match self.acl_from_headers(
                    headers,
                    &current.owner_id,
                    &current.owner_name,
                    None,
                )? {
                    Some(a) => a,
                    None => {
                        let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                        self.parse_acl(&doc, &current)?
                    }
                };
                self.check_acl_allowed(&b, &acl, header(headers, "x-amz-acl"))?;
                self.set_bucket_config(bucket, "acl", Some(acl.to_json()))?;
                Ok(empty(200))
            }
            _ => Err(S3Error::method_not_allowed()),
        }
    }

    /// `?acl` on an object (version).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn object_acl_op(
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
        let rec = self.store.head_version(bucket, key, vid.as_deref())?;
        let current = self.object_acl(&b, &rec);
        let mut r = match *method {
            Method::GET => xml_resp(acl_xml(&current)),
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 64 * 1024).await?;
                let bucket_owner = self.bucket_acl(&b);
                let acl = match self.acl_from_headers(
                    headers,
                    &current.owner_id,
                    &current.owner_name,
                    Some((&bucket_owner.owner_id, &bucket_owner.owner_name)),
                )? {
                    Some(a) => a,
                    None => {
                        let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                        self.parse_acl(&doc, &current)?
                    }
                };
                self.check_acl_allowed(&b, &acl, header(headers, "x-amz-acl"))?;
                let json = acl.to_json();
                self.store
                    .update_version(bucket, key, vid.as_deref(), |r| {
                        r.set_sys("acl", Some(json.clone()));
                        Ok(())
                    })?;
                empty(200)
            }
            _ => return Err(S3Error::method_not_allowed()),
        };
        if !rec.version_id.is_empty() || vid.is_some() {
            r.headers_mut()
                .insert("x-amz-version-id", hv(rec.version_label()));
        }
        Ok(r)
    }

    /// `?policy` and `?policyStatus` on a bucket.
    pub(super) async fn bucket_policy_op(
        &self,
        method: &Method,
        bucket: &str,
        status: bool,
        headers: &HeaderMap,
        body: Raw,
        auth: &AuthContext,
    ) -> Result<Resp, S3Error> {
        let b = self.store.head_bucket(bucket)?;
        let no_policy = || S3Error {
            status: 404,
            code: "NoSuchBucketPolicy",
            message: "The bucket policy does not exist".into(),
            headers: Vec::new(),
        };
        if status {
            let public = b
                .config("policy")
                .and_then(|p| Policy::parse(p, true).ok())
                .is_some_and(|p| p.is_public())
                || self.bucket_acl(&b).is_public();
            let mut x = Xml::root("PolicyStatus");
            x.elem("IsPublic", if public { "true" } else { "false" });
            return Ok(xml_resp(x.finish("PolicyStatus")));
        }
        match *method {
            Method::GET => match b.config("policy") {
                Some(p) => {
                    let mut r = empty(200);
                    *r.body_mut() = super::S3Body::Full(Some(bytes::Bytes::from(p.to_string())));
                    r.headers_mut()
                        .insert("content-type", hv("application/json"));
                    r.headers_mut()
                        .insert("content-length", hv(&p.len().to_string()));
                    Ok(r)
                }
                None => Err(no_policy()),
            },
            Method::PUT => {
                let raw = self.collect(body, headers, auth, 20 * 1024).await?;
                let doc = String::from_utf8(raw).map_err(|_| S3Error::malformed_xml())?;
                let malformed = |m: String| S3Error {
                    status: 400,
                    code: "MalformedPolicy",
                    message: m,
                    headers: Vec::new(),
                };
                let policy = Policy::parse(&doc, true).map_err(|e| malformed(e.0))?;
                for s in &policy.statements {
                    for r in &s.resources {
                        let ok = r == "*"
                            || r.strip_prefix("arn:aws:s3:::")
                                .map(|rest| rest.split('/').next().unwrap_or(""))
                                .is_some_and(|b| fs_iam::policy::glob(b, bucket, false));
                        if !ok {
                            return Err(malformed("Policy has invalid resource".into()));
                        }
                    }
                }
                if public_access_block(&b).block_public_policy && policy.is_public() {
                    return Err(S3Error::access_denied());
                }
                self.set_bucket_config(bucket, "policy", Some(doc))?;
                Ok(empty(204))
            }
            Method::DELETE => {
                self.set_bucket_config(bucket, "policy", None)?;
                Ok(empty(204))
            }
            _ => Err(S3Error::method_not_allowed()),
        }
    }
}
