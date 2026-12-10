//! Authorization: one decision per request from identity policies, the
//! bucket policy, ownership and ACLs (AWS evaluation order: an explicit
//! deny anywhere wins; otherwise any allow grants).

use std::collections::BTreeMap;
use std::sync::Arc;

use http::{HeaderMap, Method};

use fs_core_io::Disk;
use fs_iam::acl::{ALL_USERS, AUTHENTICATED_USERS};
use fs_iam::{
    Acl, Decision, Directory, Grantee, Identity, Kind, Permission, Policy, PrincipalInfo,
};
use fs_store::{BucketRecord, ObjectRecord};

use super::{Query, S3Service, header};
use crate::auth::{AuthContext, SecretStore};
use crate::config;
use crate::error::S3Error;

/// The resolved caller of a request.
#[derive(Debug, Clone)]
pub(crate) struct Caller {
    /// `None` for an anonymous request.
    pub id: Option<Identity>,
}

impl Caller {
    pub fn anonymous() -> Self {
        Self { id: None }
    }

    pub fn canonical_id(&self) -> Option<&str> {
        self.id.as_ref().map(|i| i.canonical_id.as_str())
    }

    pub fn is_root(&self) -> bool {
        self.id.as_ref().is_some_and(|i| i.kind == Kind::Root)
    }

    pub fn display_name(&self) -> &str {
        self.id.as_ref().map_or("", |i| i.display_name.as_str())
    }

    pub(crate) fn principal(&self) -> PrincipalInfo {
        match &self.id {
            Some(i) => i.principal(),
            None => PrincipalInfo {
                anonymous: true,
                names: Vec::new(),
            },
        }
    }
}

/// Secrets from a directory snapshot.
pub(crate) struct DirSecrets<'a> {
    pub dir: &'a Directory,
    pub now_ms: u64,
}

impl SecretStore for DirSecrets<'_> {
    fn secret(&self, access_key: &str) -> Option<String> {
        self.dir.secret(access_key, self.now_ms)
    }

    fn session_token(&self, access_key: &str) -> Option<String> {
        self.dir.session_token(access_key).map(str::to_string)
    }
}

/// The S3 action a request performs, and whether it targets an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Op {
    pub action: &'static str,
    pub object: bool,
}

pub(crate) const fn bop(action: &'static str) -> Op {
    Op {
        action,
        object: false,
    }
}

pub(crate) const fn oop(action: &'static str) -> Op {
    Op {
        action,
        object: true,
    }
}

/// Maps a request to its S3 action.
pub(crate) fn op_for(m: &Method, bucket: &str, key: &str, q: &Query, headers: &HeaderMap) -> Op {
    let versioned = q.has("versionId");
    if bucket.is_empty() {
        return bop("s3:ListAllMyBuckets");
    }
    if key.is_empty() {
        let get = *m == Method::GET || *m == Method::HEAD;
        let pairs: &[(&str, &str, &str)] = &[
            ("acl", "s3:GetBucketAcl", "s3:PutBucketAcl"),
            ("policy", "s3:GetBucketPolicy", "s3:PutBucketPolicy"),
            (
                "policyStatus",
                "s3:GetBucketPolicyStatus",
                "s3:GetBucketPolicyStatus",
            ),
            ("tagging", "s3:GetBucketTagging", "s3:PutBucketTagging"),
            ("cors", "s3:GetBucketCORS", "s3:PutBucketCORS"),
            (
                "lifecycle",
                "s3:GetLifecycleConfiguration",
                "s3:PutLifecycleConfiguration",
            ),
            (
                "encryption",
                "s3:GetEncryptionConfiguration",
                "s3:PutEncryptionConfiguration",
            ),
            (
                "ownershipControls",
                "s3:GetBucketOwnershipControls",
                "s3:PutBucketOwnershipControls",
            ),
            (
                "publicAccessBlock",
                "s3:GetBucketPublicAccessBlock",
                "s3:PutBucketPublicAccessBlock",
            ),
            (
                "object-lock",
                "s3:GetBucketObjectLockConfiguration",
                "s3:PutBucketObjectLockConfiguration",
            ),
            (
                "versioning",
                "s3:GetBucketVersioning",
                "s3:PutBucketVersioning",
            ),
            ("website", "s3:GetBucketWebsite", "s3:PutBucketWebsite"),
            (
                "notification",
                "s3:GetBucketNotification",
                "s3:PutBucketNotification",
            ),
            ("logging", "s3:GetBucketLogging", "s3:PutBucketLogging"),
            (
                "replication",
                "s3:GetReplicationConfiguration",
                "s3:PutReplicationConfiguration",
            ),
            (
                "requestPayment",
                "s3:GetBucketRequestPayment",
                "s3:PutBucketRequestPayment",
            ),
            (
                "accelerate",
                "s3:GetAccelerateConfiguration",
                "s3:PutAccelerateConfiguration",
            ),
            ("location", "s3:GetBucketLocation", "s3:GetBucketLocation"),
        ];
        for (sub, g, p) in pairs {
            if q.has(sub) {
                if *m == Method::DELETE && *sub == "policy" {
                    return bop("s3:DeleteBucketPolicy");
                }
                return bop(if get { g } else { p });
            }
        }
        return match *m {
            Method::GET if q.has("versions") => bop("s3:ListBucketVersions"),
            Method::GET if q.has("uploads") => bop("s3:ListBucketMultipartUploads"),
            Method::GET | Method::HEAD => bop("s3:ListBucket"),
            Method::PUT => bop("s3:CreateBucket"),
            Method::DELETE => bop("s3:DeleteBucket"),
            Method::POST if q.has("delete") => oop("s3:DeleteObject"),
            Method::POST => oop("s3:PutObject"),
            _ => bop("s3:ListBucket"),
        };
    }
    let pick = |plain, version| oop(if versioned { version } else { plain });
    let get = *m == Method::GET || *m == Method::HEAD;
    if q.has("acl") {
        return if get {
            pick("s3:GetObjectAcl", "s3:GetObjectVersionAcl")
        } else {
            pick("s3:PutObjectAcl", "s3:PutObjectVersionAcl")
        };
    }
    let replica = super::replicate::is_replica(headers);
    if replica && q.has("tagging") {
        return oop("s3:ReplicateTags");
    }
    if q.has("tagging") {
        return match *m {
            Method::GET => pick("s3:GetObjectTagging", "s3:GetObjectVersionTagging"),
            Method::DELETE => pick("s3:DeleteObjectTagging", "s3:DeleteObjectVersionTagging"),
            _ => pick("s3:PutObjectTagging", "s3:PutObjectVersionTagging"),
        };
    }
    if q.has("retention") {
        return oop(if get {
            "s3:GetObjectRetention"
        } else {
            "s3:PutObjectRetention"
        });
    }
    if q.has("legal-hold") {
        return oop(if get {
            "s3:GetObjectLegalHold"
        } else {
            "s3:PutObjectLegalHold"
        });
    }
    if q.has("restore") {
        return oop("s3:RestoreObject");
    }
    if q.has("select") {
        return pick("s3:GetObject", "s3:GetObjectVersion");
    }
    if q.has("torrent") {
        return pick("s3:GetObjectTorrent", "s3:GetObjectVersionTorrent");
    }
    if q.has("attributes") {
        return pick("s3:GetObjectAttributes", "s3:GetObjectVersionAttributes");
    }
    match *m {
        Method::GET if q.has("uploadId") => oop("s3:ListMultipartUploadParts"),
        Method::GET | Method::HEAD => pick("s3:GetObject", "s3:GetObjectVersion"),
        Method::DELETE if q.has("uploadId") => oop("s3:AbortMultipartUpload"),
        Method::DELETE if replica => oop("s3:ReplicateDelete"),
        Method::DELETE => pick("s3:DeleteObject", "s3:DeleteObjectVersion"),
        Method::PUT | Method::POST if replica => oop("s3:ReplicateObject"),
        _ => {
            let _ = headers;
            oop("s3:PutObject")
        }
    }
}

/// The ACL permission that grants an action (`None`: owner/policy only).
fn acl_permission(action: &str, object_acl: bool) -> Option<Permission> {
    Some(match (action, object_acl) {
        ("s3:ListBucket" | "s3:ListBucketVersions" | "s3:ListBucketMultipartUploads", false) => {
            Permission::Read
        }
        (
            "s3:PutObject"
            | "s3:DeleteObject"
            | "s3:DeleteObjectVersion"
            | "s3:AbortMultipartUpload"
            | "s3:ListMultipartUploadParts",
            false,
        ) => Permission::Write,
        ("s3:GetBucketAcl", false) => Permission::ReadAcp,
        ("s3:PutBucketAcl", false) => Permission::WriteAcp,
        (
            "s3:GetObject"
            | "s3:GetObjectVersion"
            | "s3:GetObjectAttributes"
            | "s3:GetObjectVersionAttributes",
            true,
        ) => Permission::Read,
        ("s3:GetObjectAcl" | "s3:GetObjectVersionAcl", true) => Permission::ReadAcp,
        ("s3:PutObjectAcl" | "s3:PutObjectVersionAcl", true) => Permission::WriteAcp,
        _ => return None,
    })
}

/// Public access block flags.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct PublicAccessBlock {
    pub block_public_acls: bool,
    pub ignore_public_acls: bool,
    pub block_public_policy: bool,
    pub restrict_public_buckets: bool,
}

pub(crate) fn public_access_block(b: &BucketRecord) -> PublicAccessBlock {
    let Some(doc) = b.config("publicAccessBlock") else {
        return PublicAccessBlock::default();
    };
    let Ok(d) = config::parse(doc) else {
        return PublicAccessBlock::default();
    };
    let flag = |n| {
        config::child_text(d.root_element(), n)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
    };
    PublicAccessBlock {
        block_public_acls: flag("BlockPublicAcls"),
        ignore_public_acls: flag("IgnorePublicAcls"),
        block_public_policy: flag("BlockPublicPolicy"),
        restrict_public_buckets: flag("RestrictPublicBuckets"),
    }
}

/// Whether the bucket's ownership controls disable ACLs.
pub(crate) fn acls_disabled(b: &BucketRecord) -> bool {
    b.config("ownershipControls")
        .is_some_and(|d| d.contains("BucketOwnerEnforced"))
}

impl<D> S3Service<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    pub(crate) fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.wall_unix_nanos() / 1_000_000).unwrap_or(u64::MAX)
    }

    /// The current IAM directory snapshot.
    pub(crate) fn directory(&self) -> Arc<Directory> {
        self.iam
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Resolves the caller of an authenticated (or anonymous) request.
    pub(crate) fn caller(&self, auth: &AuthContext) -> Result<Caller, S3Error> {
        if auth.access_key.is_empty() {
            return Ok(Caller::anonymous());
        }
        let id = self
            .directory()
            .resolve(&auth.access_key)
            .ok_or_else(S3Error::invalid_access_key)?;
        Ok(Caller { id: Some(id) })
    }

    /// The bucket's ACL (owned by the root user when none was recorded).
    pub(crate) fn bucket_acl(&self, b: &BucketRecord) -> Acl {
        b.config("acl").and_then(Acl::from_json).unwrap_or_else(|| {
            let root = self.directory().root().clone();
            Acl::private(&root.canonical_id, &root.display_name)
        })
    }

    /// An object's ACL (private to the bucket owner when none was recorded).
    pub(crate) fn object_acl(&self, b: &BucketRecord, rec: &ObjectRecord) -> Acl {
        rec.sys("acl").and_then(Acl::from_json).unwrap_or_else(|| {
            let owner = self.bucket_acl(b);
            Acl::private(&owner.owner_id, &owner.owner_name)
        })
    }

    /// Condition context for policy evaluation.
    pub(crate) fn context(
        &self,
        caller: &Caller,
        headers: &HeaderMap,
        q: &Query,
        peer: Option<std::net::IpAddr>,
        obj: Option<&ObjectRecord>,
    ) -> BTreeMap<String, Vec<String>> {
        let mut c: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut put = |k: &str, v: String| c.entry(k.to_string()).or_default().push(v);
        let now = self.now_ms();
        put("aws:currenttime", crate::time::iso8601(now));
        put("aws:epochtime", (now / 1000).to_string());
        put("aws:securetransport", "false".into());
        if let Some(ip) = peer {
            put("aws:sourceip", ip.to_string());
        }
        if let Some(r) = header(headers, "referer") {
            put("aws:referer", r.into());
        }
        if let Some(u) = header(headers, "user-agent") {
            put("aws:useragent", u.into());
        }
        match &caller.id {
            Some(i) => {
                put("aws:username", i.user.clone());
                put("aws:userid", i.canonical_id.clone());
                put(
                    "aws:principaltype",
                    if i.kind == Kind::Root {
                        "Account"
                    } else {
                        "User"
                    }
                    .into(),
                );
                for g in &i.groups {
                    put("aws:groups", g.clone());
                }
                // A federated identity's claims: `jwt:sub`, `ldap:username`...
                let prefix = match &i.kind {
                    Kind::Temporary { provider, .. } if provider == "ldap" => "ldap",
                    _ => "jwt",
                };
                for (k, v) in &i.claims {
                    let vals: Vec<String> = match v {
                        serde_json::Value::String(s) => vec![s.clone()],
                        serde_json::Value::Array(a) => a
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect(),
                        serde_json::Value::Number(n) => vec![n.to_string()],
                        serde_json::Value::Bool(b) => vec![b.to_string()],
                        _ => Vec::new(),
                    };
                    for x in vals {
                        put(&format!("{prefix}:{k}"), x);
                    }
                }
            }
            None => put("aws:principaltype", "Anonymous".into()),
        }
        for (k, ck) in [
            ("prefix", "s3:prefix"),
            ("delimiter", "s3:delimiter"),
            ("max-keys", "s3:max-keys"),
            ("versionId", "s3:versionid"),
        ] {
            if let Some(v) = q.get(k) {
                put(ck, v.into());
            }
        }
        for (name, value) in headers {
            let n = name.as_str();
            if n.starts_with("x-amz-")
                && !n.starts_with("x-amz-meta-")
                && let Ok(v) = value.to_str()
            {
                put(&format!("s3:{n}"), v.into());
            }
        }
        if let Some(t) = header(headers, "x-amz-tagging")
            && let Ok(tags) = config::parse_tag_header(t)
        {
            for (k, v) in tags {
                put(
                    &format!("s3:requestobjecttag/{}", k.to_ascii_lowercase()),
                    v,
                );
                put("s3:requestobjecttagkeys", k);
            }
        }
        if let Some(r) = obj {
            for (k, v) in &r.tags {
                put(
                    &format!("s3:existingobjecttag/{}", k.to_ascii_lowercase()),
                    v.clone(),
                );
            }
        }
        if header(headers, "authorization").is_some_and(|a| a.starts_with("AWS ")) {
            put("s3:signatureversion", "AWS".into());
        } else {
            put("s3:signatureversion", "AWS4-HMAC-SHA256".into());
        }
        c
    }

    /// Decides whether `caller` may perform `op` on `bucket`/`key`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn authorize(
        &self,
        caller: &Caller,
        op: Op,
        bucket: &str,
        key: &str,
        b: Option<&BucketRecord>,
        obj: Option<&ObjectRecord>,
        ctx: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), S3Error> {
        self.decide(caller, op.action, op.object, bucket, key, b, obj, ctx, None)
    }

    /// [`Self::authorize`], also recording why in `why` when asked (the
    /// MCP server's `explain_access`): one evaluator for both.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decide(
        &self,
        caller: &Caller,
        action: &str,
        object: bool,
        bucket: &str,
        key: &str,
        b: Option<&BucketRecord>,
        obj: Option<&ObjectRecord>,
        ctx: &BTreeMap<String, Vec<String>>,
        mut why: Option<&mut serde_json::Map<String, serde_json::Value>>,
    ) -> Result<(), S3Error> {
        use serde_json::{Value, json};
        let explaining = why.is_some();
        let mut note = |k: &str, v: Value| {
            if let Some(w) = why.as_deref_mut() {
                w.insert(k.to_string(), v);
            }
        };
        let dec = |d: Decision| match d {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::NotApplicable => "not applicable",
        };
        let matches = |m: Vec<(String, fs_iam::policy::Match)>| -> Value {
            m.into_iter()
                .map(|(p, m)| {
                    json!({
                        "policy": p,
                        "statement": m.statement,
                        "sid": m.sid,
                        "effect": format!("{:?}", m.effect),
                    })
                })
                .collect()
        };
        if caller.is_root() {
            note("reason", json!("the root user may do anything"));
            return Ok(());
        }
        let resource = if object && !key.is_empty() {
            format!("arn:aws:s3:::{bucket}/{key}")
        } else if bucket.is_empty() {
            "arn:aws:s3:::*".to_string()
        } else {
            format!("arn:aws:s3:::{bucket}")
        };
        note("resource", json!(resource));
        let principal = caller.principal();
        let req = fs_iam::Request {
            action,
            resource: &resource,
            principal: Some(&principal),
            context: ctx,
        };
        let identity = caller.id.as_ref().map_or(Decision::NotApplicable, |i| {
            self.identity_decision(i, &req, bucket, if object { key } else { "" })
        });
        if explaining {
            let detail = match &caller.id {
                None => json!({"decision": dec(identity), "anonymous": true}),
                Some(_) if self.cfg.opa.is_some() => {
                    json!({"decision": dec(identity), "decidedBy": "OPA"})
                }
                Some(i) => {
                    let (_, m) = i.explain(&req);
                    json!({"decision": dec(identity), "policies": i.policy_names,
                           "matched": matches(m)})
                }
            };
            note("identityPolicies", detail);
        }
        let Some(b) = b else {
            // No bucket involved (ListAllMyBuckets, CreateBucket) or it does
            // not exist (the handler reports that).
            return match identity {
                Decision::Allow => {
                    note("reason", json!("an identity policy allows it"));
                    Ok(())
                }
                _ if bucket.is_empty() || action == "s3:CreateBucket" => {
                    note("reason", json!("no identity policy allows it"));
                    Err(S3Error::access_denied())
                }
                _ => {
                    note("reason", json!("the bucket does not exist"));
                    Ok(())
                }
            };
        };
        let owner = self.bucket_acl(b);
        let pab = public_access_block(b);
        let parsed = b.config("policy").and_then(|p| Policy::parse(p, true).ok());
        let ignored_public = parsed
            .as_ref()
            .is_some_and(|p| pab.restrict_public_buckets && p.is_public());
        let policy = parsed.filter(|_| !ignored_public);
        let bucket_policy = policy
            .as_ref()
            .map_or(Decision::NotApplicable, |p| p.evaluate(&req));
        if explaining {
            let m = policy.as_ref().map(|p| {
                p.explain(&req)
                    .into_iter()
                    .map(|m| ("bucket policy".to_string(), m))
                    .collect()
            });
            note(
                "bucketPolicy",
                json!({
                    "present": b.config("policy").is_some(),
                    "ignoredAsPublic": ignored_public,
                    "decision": dec(bucket_policy),
                    "matched": m.map_or(json!([]), matches),
                }),
            );
        }
        if identity == Decision::Deny || bucket_policy == Decision::Deny {
            note(
                "reason",
                json!(if identity == Decision::Deny {
                    "an identity policy denies it explicitly"
                } else {
                    "the bucket policy denies it explicitly"
                }),
            );
            return Err(S3Error::access_denied());
        }
        // For object-ACL actions the object's owner decides (a bucket owner
        // cannot read objects others wrote unless granted, as on S3).
        let object_acl = match (acl_permission(action, true), obj) {
            (Some(_), Some(rec)) => Some(self.object_acl(b, rec)),
            _ => None,
        };
        let owner_id = object_acl
            .as_ref()
            .map_or(owner.owner_id.as_str(), |a| a.owner_id.as_str());
        let is_owner = caller.canonical_id() == Some(owner_id);
        note("owner", json!({"id": owner_id, "callerIsOwner": is_owner}));
        if is_owner || identity == Decision::Allow || bucket_policy == Decision::Allow {
            note(
                "reason",
                json!(if identity == Decision::Allow {
                    "an identity policy allows it"
                } else if bucket_policy == Decision::Allow {
                    "the bucket policy allows it"
                } else {
                    "the caller owns the resource"
                }),
            );
            return Ok(());
        }
        if acls_disabled(b) {
            note(
                "reason",
                json!("no policy allows it, and ACLs are disabled (BucketOwnerEnforced)"),
            );
            return Err(S3Error::access_denied());
        }
        let grants = |acl: &Acl, wanted: Permission| {
            if pab.ignore_public_acls {
                let mut a = acl.clone();
                a.grants.retain(|g| {
                    !matches!(&g.grantee, Grantee::Group(u) if u == ALL_USERS || u == AUTHENTICATED_USERS)
                });
                a.allows(caller.canonical_id(), wanted)
            } else {
                acl.allows(caller.canonical_id(), wanted)
            }
        };
        let on_bucket = acl_permission(action, false);
        let on_object = acl_permission(action, true);
        let allowed = match (on_bucket, on_object) {
            (Some(p), _) => grants(&owner, p),
            (None, Some(p)) => object_acl.as_ref().is_some_and(|a| grants(a, p)),
            (None, None) => false,
        };
        let consulted = if on_bucket.is_some() {
            "bucket"
        } else if on_object.is_some() {
            "object"
        } else {
            "none"
        };
        note("acl", json!({"consulted": consulted, "grants": allowed}));
        if allowed {
            note("reason", json!("an ACL grant allows it"));
            Ok(())
        } else {
            note("reason", json!("nothing allows it (implicit deny)"));
            Err(S3Error::access_denied())
        }
    }

    /// The one call each request makes before its handler runs.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_request(
        &self,
        caller: &Caller,
        m: &Method,
        bucket: &str,
        key: &str,
        q: &Query,
        headers: &HeaderMap,
        peer: Option<std::net::IpAddr>,
    ) -> Result<(), S3Error> {
        if bucket == super::index::SYSTEM_BUCKET {
            return self.check_system_bucket(caller, m, key, q);
        }
        if bucket == super::search::SEARCH_BUCKET {
            return self.check_search_bucket(caller, m);
        }
        if caller.is_root() && !headers.contains_key("x-amz-expected-bucket-owner") {
            return Ok(());
        }
        let op = op_for(m, bucket, key, q, headers);
        let b = if bucket.is_empty() || op.action == "s3:CreateBucket" {
            None
        } else {
            self.store.head_bucket(bucket).ok()
        };
        // Object-level ACLs, and policy conditions on existing tags, need
        // the object's record.
        let wants_obj = acl_permission(op.action, true).is_some()
            || (op.object && b.as_ref().is_some_and(|b| b.config("policy").is_some()))
            || caller.id.as_ref().is_some_and(|i| !i.policies.is_empty());
        let obj = match &b {
            Some(_) if wants_obj && !key.is_empty() => {
                let vid = q.get("versionId").map(super::canonical_version_id);
                self.store.head_version(bucket, key, vid.as_deref()).ok()
            }
            _ => None,
        };
        if let (Some(expected), Some(b)) = (header(headers, "x-amz-expected-bucket-owner"), &b)
            && self.bucket_acl(b).owner_id != expected
        {
            return Err(S3Error::access_denied());
        }
        let ctx = self.context(caller, headers, q, peer, obj.as_ref());
        // ListAllMyBuckets is filtered per bucket instead of refused.
        if op.action == "s3:ListAllMyBuckets" {
            return if caller.id.is_some() {
                Ok(())
            } else {
                Err(S3Error::access_denied())
            };
        }
        match self.authorize(caller, op, bucket, key, b.as_ref(), obj.as_ref(), &ctx) {
            Ok(()) => Ok(()),
            // A missing object the caller may list is reported as missing.
            Err(e) if b.is_some() && obj.is_none() && acl_permission(op.action, true).is_some() => {
                let list = bop("s3:ListBucket");
                let mut list_ctx = ctx.clone();
                list_ctx.insert("s3:prefix".into(), vec![key.to_string()]);
                if self
                    .authorize(caller, list, bucket, "", b.as_ref(), None, &list_ctx)
                    .is_ok()
                    && self
                        .store
                        .head_version(
                            bucket,
                            key,
                            q.get("versionId")
                                .map(super::canonical_version_id)
                                .as_deref(),
                        )
                        .is_err()
                {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Whether `caller` may see `bucket` in ListBuckets.
    pub(crate) fn lists_bucket(&self, caller: &Caller, name: &str, rec: &BucketRecord) -> bool {
        if caller.is_root() {
            return true;
        }
        if caller.canonical_id() == Some(self.bucket_acl(rec).owner_id.as_str()) {
            return true;
        }
        let Some(id) = &caller.id else { return false };
        let ctx = BTreeMap::new();
        let resource = format!("arn:aws:s3:::{name}");
        let req = fs_iam::Request {
            action: "s3:ListBucket",
            resource: &resource,
            principal: None,
            context: &ctx,
        };
        self.identity_decision(id, &req, name, "") == Decision::Allow
    }

    /// The decision of the caller's own policies: IAM policies, or the Open
    /// Policy Agent when one is configured (allow, or no decision).
    pub(crate) fn identity_decision(
        &self,
        id: &fs_iam::Identity,
        req: &fs_iam::Request<'_>,
        bucket: &str,
        key: &str,
    ) -> Decision {
        let Some(opa) = &self.cfg.opa else {
            return id.evaluate(req);
        };
        if id.kind == Kind::Root {
            return Decision::Allow;
        }
        let input = serde_json::json!({
            "account": id.user,
            "accessKey": id.access_key,
            "groups": id.groups,
            "action": req.action,
            "bucket": bucket,
            "object": key,
            "conditions": req.context,
            "owner": false,
            "claims": id.claims,
        });
        match opa.allows(&input) {
            Ok(true) => Decision::Allow,
            Ok(false) => Decision::NotApplicable,
            Err(e) => {
                eprintln!("opa: {e}");
                Decision::NotApplicable
            }
        }
    }
}
