//! Users, groups, service accounts and named policies.
//!
//! The [`Directory`] is the in-memory view. Every change returns the
//! records to persist as `(key, Some(json))` or `(key, None)` for a
//! removal; the caller stores them (replicated metadata) and then applies
//! the change in memory, so the directory never runs ahead of storage.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::policy::{Decision, Policy, PrincipalInfo, Request};

/// Key prefixes of persisted records.
pub const USER: &str = "user/";
/// Groups.
pub const GROUP: &str = "group/";
/// Named policies.
pub const POLICY: &str = "policy/";
/// Service accounts.
pub const SVC: &str = "svcacct/";
/// Temporary (STS) credentials.
pub const STS: &str = "sts/";
/// Policies mapped to LDAP users and groups (`ldap/user/DN`, `ldap/group/DN`).
pub const LDAP: &str = "ldap/";

/// An IAM error, with the HTTP status the admin API should answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamError {
    /// HTTP status.
    pub status: u16,
    /// Message.
    pub message: String,
}

impl std::fmt::Display for IamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IamError {}

fn bad(m: impl Into<String>) -> IamError {
    IamError {
        status: 400,
        message: m.into(),
    }
}

fn missing(m: impl Into<String>) -> IamError {
    IamError {
        status: 404,
        message: m.into(),
    }
}

/// `enabled` or `disabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Usable.
    #[default]
    Enabled,
    /// Credentials are refused.
    Disabled,
}

/// A user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// Access key (also the user name).
    pub access_key: String,
    /// Secret key.
    pub secret_key: String,
    /// Status.
    #[serde(default)]
    pub status: Status,
    /// Attached named policies.
    #[serde(default)]
    pub policies: Vec<String>,
    /// Canonical id (ACL grantee id and owner id).
    pub canonical_id: String,
    /// Display name shown as owner.
    #[serde(default)]
    pub display_name: String,
    /// E-mail (for `emailAddress` grants).
    #[serde(default)]
    pub email: String,
}

/// A group.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Group {
    /// Name.
    pub name: String,
    /// Member access keys.
    #[serde(default)]
    pub members: Vec<String>,
    /// Attached named policies.
    #[serde(default)]
    pub policies: Vec<String>,
    /// Status.
    #[serde(default)]
    pub status: Status,
}

/// A service account: credentials acting as (a subset of) its parent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccount {
    /// Access key.
    pub access_key: String,
    /// Secret key.
    pub secret_key: String,
    /// The parent user's access key (or the root user's).
    pub parent: String,
    /// Optional inline policy that further restricts the parent's rights.
    #[serde(default)]
    pub policy: Option<String>,
    /// Status.
    #[serde(default)]
    pub status: Status,
    /// Name.
    #[serde(default)]
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Expiry (ms since the epoch), if any.
    #[serde(default)]
    pub expires_ms: Option<u64>,
}

/// Built-in named policies (MinIO-compatible names).
pub fn builtin_policy(name: &str) -> Option<&'static str> {
    Some(match name {
        "readwrite" => {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::*"]}]}"#
        }
        "readonly" => {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:GetObject"],"Resource":["arn:aws:s3:::*"]}]}"#
        }
        "writeonly" => {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::*"]}]}"#
        }
        "diagnostics" => {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:ServerInfo","admin:Heal","admin:Prometheus","admin:ServerTrace","admin:Profiling","admin:OBDInfo"],"Resource":["arn:aws:s3:::*"]}]}"#
        }
        "consoleAdmin" => {
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::*"]}]}"#
        }
        _ => return None,
    })
}

const BUILTINS: &[&str] = &[
    "consoleAdmin",
    "diagnostics",
    "readonly",
    "readwrite",
    "writeonly",
];

/// Temporary credentials from the STS API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempCredential {
    /// Access key.
    pub access_key: String,
    /// Secret key.
    pub secret_key: String,
    /// The session token requests must carry.
    pub session_token: String,
    /// Expiry (ms since the epoch).
    pub expires_ms: u64,
    /// The IAM user (or root) whose rights these are (`AssumeRole`); empty
    /// for federated identities.
    #[serde(default)]
    pub parent: String,
    /// Who it was issued to (the federated subject, or the parent).
    #[serde(default)]
    pub subject: String,
    /// How it was issued: `assume-role`, `oidc`, `ldap`, `certificate`.
    #[serde(default)]
    pub provider: String,
    /// Named policies (federated identities).
    #[serde(default)]
    pub policies: Vec<String>,
    /// Groups (federated identities; LDAP group DNs).
    #[serde(default)]
    pub groups: Vec<String>,
    /// A session policy restricting the rights.
    #[serde(default)]
    pub session_policy: Option<String>,
    /// Claims of the federated identity (for OPA and conditions).
    #[serde(default)]
    pub claims: BTreeMap<String, serde_json::Value>,
}

/// Who is calling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// The root user: everything is allowed.
    Root,
    /// An IAM user.
    User,
    /// A service account of the named parent.
    ServiceAccount {
        /// Parent access key.
        parent: String,
    },
    /// Temporary credentials (STS).
    Temporary {
        /// The parent user (`AssumeRole`), or empty (federated).
        parent: String,
        /// `assume-role`, `oidc`, `ldap` or `certificate`.
        provider: String,
    },
}

/// A resolved caller.
#[derive(Debug, Clone)]
pub struct Identity {
    /// Kind.
    pub kind: Kind,
    /// The access key used.
    pub access_key: String,
    /// The user the rights come from (the parent for service accounts).
    pub user: String,
    /// Canonical id (owner of what it creates).
    pub canonical_id: String,
    /// Display name.
    pub display_name: String,
    /// Groups of `user`.
    pub groups: Vec<String>,
    /// Effective identity policies (user's and groups').
    pub policies: Vec<Policy>,
    /// The names of `policies`, in the same order.
    pub policy_names: Vec<String>,
    /// A service account's restricting policy.
    pub session_policy: Option<Policy>,
    /// A federated identity's claims.
    pub claims: BTreeMap<String, serde_json::Value>,
}

impl Identity {
    /// The names bucket-policy principals can match.
    pub fn principal(&self) -> PrincipalInfo {
        let mut names = vec![
            self.user.clone(),
            self.access_key.clone(),
            self.canonical_id.clone(),
            format!("arn:aws:iam:::user/{}", self.user),
            format!("arn:aws:iam::{}:root", self.canonical_id),
            format!("arn:aws:iam::{}:user/{}", self.canonical_id, self.user),
        ];
        if self.kind == Kind::Root {
            names.push("arn:aws:iam:::root".into());
        }
        names.dedup();
        PrincipalInfo {
            anonymous: false,
            names,
        }
    }

    /// The identity-policy statements that apply to `req`, as
    /// `(policy name, match)`; a service account's or session's restricting
    /// policy is named `(session policy)`. The decision is
    /// [`Identity::evaluate`]'s.
    pub fn explain(&self, req: &Request<'_>) -> (Decision, Vec<(String, crate::policy::Match)>) {
        let mut out = Vec::new();
        for (i, p) in self.policies.iter().enumerate() {
            let name = self.policy_names.get(i).cloned().unwrap_or_default();
            out.extend(p.explain(req).into_iter().map(|m| (name.clone(), m)));
        }
        if let Some(sp) = &self.session_policy {
            out.extend(
                sp.explain(req)
                    .into_iter()
                    .map(|m| ("(session policy)".to_string(), m)),
            );
        }
        (self.evaluate(req), out)
    }

    /// Evaluates the caller's identity policies (`Root` always allows).
    pub fn evaluate(&self, req: &Request<'_>) -> Decision {
        if self.kind == Kind::Root {
            return Decision::Allow;
        }
        let mut out = Decision::NotApplicable;
        for p in &self.policies {
            match p.evaluate(req) {
                Decision::Deny => return Decision::Deny,
                Decision::Allow => out = Decision::Allow,
                Decision::NotApplicable => {}
            }
        }
        if let Some(sp) = &self.session_policy {
            match sp.evaluate(req) {
                Decision::Deny => return Decision::Deny,
                Decision::Allow => {}
                // A session policy only restricts: outside it, nothing is allowed.
                Decision::NotApplicable => {
                    if out == Decision::Allow {
                        out = Decision::NotApplicable;
                    }
                }
            }
        }
        out
    }
}

/// A persisted change: `(key, Some(json))` stores, `(key, None)` removes.
pub type Change = (String, Option<String>);

/// The root user's identity.
#[derive(Debug, Clone)]
pub struct Root {
    /// Access key.
    pub access_key: String,
    /// Secret key.
    pub secret_key: String,
    /// Canonical id.
    pub canonical_id: String,
    /// Display name.
    pub display_name: String,
}

/// The in-memory IAM directory.
#[derive(Debug, Clone)]
pub struct Directory {
    root: Root,
    users: BTreeMap<String, User>,
    groups: BTreeMap<String, Group>,
    policies: BTreeMap<String, String>,
    svc: BTreeMap<String, ServiceAccount>,
    sts: BTreeMap<String, TempCredential>,
    /// Policies mapped to LDAP DNs (`user/DN` or `group/DN`, lower case).
    ldap: BTreeMap<String, Vec<String>>,
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_default()
}

fn valid_access_key(ak: &str) -> bool {
    (3..=128).contains(&ak.len())
        && ak
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@+=".contains(&b))
}

impl Directory {
    /// An empty directory with the given root user.
    pub fn new(root: Root) -> Self {
        Self {
            root,
            users: BTreeMap::new(),
            groups: BTreeMap::new(),
            policies: BTreeMap::new(),
            svc: BTreeMap::new(),
            sts: BTreeMap::new(),
            ldap: BTreeMap::new(),
        }
    }

    /// The root user.
    pub fn root(&self) -> &Root {
        &self.root
    }

    /// Loads persisted records (unknown or corrupt ones are skipped).
    pub fn load(&mut self, records: impl IntoIterator<Item = (String, String)>) {
        for (k, v) in records {
            self.apply(&(k, Some(v)));
        }
    }

    /// Applies a persisted change to memory.
    pub fn apply(&mut self, (k, v): &Change) {
        macro_rules! upd {
            ($map:expr, $prefix:expr, $ty:ty) => {
                if let Some(name) = k.strip_prefix($prefix) {
                    match v {
                        Some(j) => {
                            if let Ok(rec) = serde_json::from_str::<$ty>(j) {
                                $map.insert(name.to_string(), rec);
                            }
                        }
                        None => {
                            $map.remove(name);
                        }
                    }
                    return;
                }
            };
        }
        upd!(self.users, USER, User);
        upd!(self.groups, GROUP, Group);
        upd!(self.svc, SVC, ServiceAccount);
        upd!(self.sts, STS, TempCredential);
        upd!(self.ldap, LDAP, Vec<String>);
        if let Some(name) = k.strip_prefix(POLICY) {
            match v {
                Some(doc) => {
                    self.policies.insert(name.to_string(), doc.clone());
                }
                None => {
                    self.policies.remove(name);
                }
            }
        }
    }

    /// The secret for an access key, if it may sign requests.
    pub fn secret(&self, access_key: &str, now_ms: u64) -> Option<String> {
        if access_key == self.root.access_key {
            return Some(self.root.secret_key.clone());
        }
        if let Some(u) = self.users.get(access_key) {
            return (u.status == Status::Enabled).then(|| u.secret_key.clone());
        }
        if let Some(t) = self.sts.get(access_key) {
            let parent_ok = t.parent.is_empty()
                || t.parent == self.root.access_key
                || self
                    .users
                    .get(&t.parent)
                    .is_some_and(|u| u.status == Status::Enabled);
            return (parent_ok && now_ms < t.expires_ms).then(|| t.secret_key.clone());
        }
        let s = self.svc.get(access_key)?;
        let parent_ok = s.parent == self.root.access_key
            || self
                .users
                .get(&s.parent)
                .is_some_and(|u| u.status == Status::Enabled);
        (s.status == Status::Enabled && parent_ok && s.expires_ms.is_none_or(|e| now_ms < e))
            .then(|| s.secret_key.clone())
    }

    fn named_policy(&self, name: &str) -> Option<Policy> {
        let doc = self
            .policies
            .get(name)
            .map(String::as_str)
            .or_else(|| builtin_policy(name))?;
        Policy::parse(doc, false).ok()
    }

    /// The policies with these names (unknown or invalid ones skipped), and
    /// their names.
    fn named_policies<'a>(
        &self,
        names: impl Iterator<Item = &'a String>,
    ) -> (Vec<String>, Vec<Policy>) {
        names
            .filter_map(|n| self.named_policy(n).map(|p| (n.clone(), p)))
            .unzip()
    }

    fn user_identity(&self, user: &str, access_key: &str) -> Option<Identity> {
        if user == self.root.access_key {
            return Some(Identity {
                kind: Kind::Root,
                access_key: access_key.into(),
                user: user.into(),
                canonical_id: self.root.canonical_id.clone(),
                display_name: self.root.display_name.clone(),
                groups: Vec::new(),
                policies: Vec::new(),
                policy_names: Vec::new(),
                session_policy: None,
                claims: BTreeMap::new(),
            });
        }
        let u = self.users.get(user)?;
        let groups: Vec<&Group> = self
            .groups
            .values()
            .filter(|g| g.status == Status::Enabled && g.members.contains(&u.access_key))
            .collect();
        let (policy_names, policies) = self.named_policies(
            u.policies
                .iter()
                .chain(groups.iter().flat_map(|g| g.policies.iter())),
        );
        Some(Identity {
            kind: Kind::User,
            access_key: access_key.into(),
            user: user.into(),
            canonical_id: u.canonical_id.clone(),
            display_name: if u.display_name.is_empty() {
                u.access_key.clone()
            } else {
                u.display_name.clone()
            },
            groups: groups.iter().map(|g| g.name.clone()).collect(),
            policies,
            policy_names,
            session_policy: None,
            claims: BTreeMap::new(),
        })
    }

    /// The session token temporary credentials must be used with.
    pub fn session_token(&self, access_key: &str) -> Option<&str> {
        self.sts.get(access_key).map(|t| t.session_token.as_str())
    }

    fn temporary_identity(&self, t: &TempCredential) -> Option<Identity> {
        let session_policy = t
            .session_policy
            .as_deref()
            .and_then(|p| Policy::parse(p, false).ok());
        let kind = Kind::Temporary {
            parent: t.parent.clone(),
            provider: t.provider.clone(),
        };
        if !t.parent.is_empty() {
            let mut id = self.user_identity(&t.parent, &t.access_key)?;
            if id.kind == Kind::Root {
                if session_policy.is_none() {
                    return Some(id);
                }
                id.policies = vec![Policy::parse(builtin_policy("consoleAdmin")?, false).ok()?];
                id.policy_names = vec!["consoleAdmin".into()];
            }
            id.kind = kind;
            id.session_policy = session_policy;
            return Some(id);
        }
        // Federated: named policies, and those mapped to its LDAP DN and groups.
        let mut names: Vec<String> = t.policies.clone();
        if t.provider == "ldap" {
            names.extend(self.ldap_policies(&t.subject, &t.groups));
        }
        names.sort_unstable();
        names.dedup();
        let (policy_names, policies) = self.named_policies(names.iter());
        Some(Identity {
            kind,
            access_key: t.access_key.clone(),
            user: t.subject.clone(),
            canonical_id: format!("{}:{}", t.provider, t.subject),
            display_name: t.subject.clone(),
            groups: t.groups.clone(),
            policies,
            policy_names,
            session_policy,
            claims: t.claims.clone(),
        })
    }

    /// Adds temporary credentials.
    pub fn add_temporary(&self, t: &TempCredential) -> Result<Change, IamError> {
        if !valid_access_key(&t.access_key) || self.users.contains_key(&t.access_key) {
            return Err(bad("invalid access key"));
        }
        if let Some(p) = &t.session_policy {
            Policy::parse(p, false).map_err(|e| bad(format!("invalid policy: {e}")))?;
        }
        Ok((format!("{STS}{}", t.access_key), Some(json(t))))
    }

    /// Expired temporary credentials (to remove).
    pub fn expired_temporary(&self, now_ms: u64) -> Vec<Change> {
        self.sts
            .values()
            .filter(|t| t.expires_ms <= now_ms)
            .map(|t| (format!("{STS}{}", t.access_key), None))
            .collect()
    }

    /// Revokes temporary credentials.
    pub fn revoke_temporary(&self, access_key: &str) -> Result<Change, IamError> {
        if !self.sts.contains_key(access_key) {
            return Err(missing(format!("no temporary credentials {access_key}")));
        }
        Ok((format!("{STS}{access_key}"), None))
    }

    /// Temporary credentials, without their secrets.
    pub fn temporary(&self) -> impl Iterator<Item = &TempCredential> {
        self.sts.values()
    }

    /// Maps policies to an LDAP user or group DN (an empty list removes the
    /// mapping).
    pub fn ldap_map(&self, group: bool, dn: &str, policies: &[String]) -> Result<Change, IamError> {
        if dn.trim().is_empty() {
            return Err(bad("a DN is required"));
        }
        for p in policies {
            if self.named_policy(p).is_none() {
                return Err(missing(format!("policy {p} does not exist")));
            }
        }
        let k = format!(
            "{LDAP}{}/{}",
            if group { "group" } else { "user" },
            dn.trim().to_ascii_lowercase()
        );
        Ok((k, (!policies.is_empty()).then(|| json(&policies))))
    }

    /// The policies mapped to an LDAP user DN and its groups.
    pub fn ldap_policies(&self, dn: &str, groups: &[String]) -> Vec<String> {
        let mut out: Vec<String> = std::iter::once(format!("user/{}", dn.to_ascii_lowercase()))
            .chain(
                groups
                    .iter()
                    .map(|g| format!("group/{}", g.to_ascii_lowercase())),
            )
            .filter_map(|k| self.ldap.get(&k))
            .flatten()
            .cloned()
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Whether a policy (built-in or created) exists.
    pub fn policy_exists(&self, name: &str) -> bool {
        self.named_policy(name).is_some()
    }

    /// Policies mapped to LDAP DNs: `(user or group, DN, policies)`.
    pub fn ldap_mappings(&self) -> Vec<(&'static str, String, Vec<String>)> {
        self.ldap
            .iter()
            .filter_map(|(k, v)| {
                let (kind, dn) = k.split_once('/')?;
                let kind = if kind == "group" { "group" } else { "user" };
                Some((kind, dn.to_string(), v.clone()))
            })
            .collect()
    }

    /// Resolves the identity behind an access key.
    pub fn resolve(&self, access_key: &str) -> Option<Identity> {
        if let Some(t) = self.sts.get(access_key) {
            return self.temporary_identity(t);
        }
        if let Some(s) = self.svc.get(access_key) {
            let mut id = self.user_identity(&s.parent, access_key)?;
            if id.kind == Kind::Root && s.policy.is_none() {
                return Some(id);
            }
            id.kind = Kind::ServiceAccount {
                parent: s.parent.clone(),
            };
            if s.parent == self.root.access_key {
                // A restricted root service account: rights come only from its policy.
                id.policies = vec![Policy::parse(builtin_policy("consoleAdmin")?, false).ok()?];
                id.policy_names = vec!["consoleAdmin".into()];
            }
            id.session_policy = s
                .policy
                .as_deref()
                .and_then(|p| Policy::parse(p, false).ok());
            return Some(id);
        }
        self.user_identity(access_key, access_key)
    }

    /// The identity with this canonical id (owner lookups).
    pub fn by_canonical_id(&self, id: &str) -> Option<(String, String)> {
        if id == self.root.canonical_id {
            return Some((id.into(), self.root.display_name.clone()));
        }
        self.users
            .values()
            .find(|u| u.canonical_id == id)
            .map(|u| (u.canonical_id.clone(), u.display_name.clone()))
    }

    /// The canonical id and display name for an e-mail grant.
    pub fn by_email(&self, email: &str) -> Option<(String, String)> {
        self.users
            .values()
            .find(|u| !u.email.is_empty() && u.email.eq_ignore_ascii_case(email))
            .map(|u| (u.canonical_id.clone(), u.display_name.clone()))
    }

    // --- users ----------------------------------------------------------------

    /// Adds or updates a user. Existing policies are kept on update.
    pub fn add_user(&self, mut user: User) -> Result<Change, IamError> {
        if !valid_access_key(&user.access_key) {
            return Err(bad(
                "access key must be 3 to 128 characters of [A-Za-z0-9-_.@+=]",
            ));
        }
        if user.access_key == self.root.access_key {
            return Err(bad("the access key is the root user's"));
        }
        if self.svc.contains_key(&user.access_key) {
            return Err(bad("the access key belongs to a service account"));
        }
        if !(8..=256).contains(&user.secret_key.len()) {
            return Err(bad("secret key must be 8 to 256 characters"));
        }
        if let Some(old) = self.users.get(&user.access_key) {
            if user.policies.is_empty() {
                user.policies = old.policies.clone();
            }
            if user.canonical_id.is_empty() {
                user.canonical_id = old.canonical_id.clone();
            }
        }
        if user.canonical_id.is_empty() {
            return Err(bad("a canonical id is required"));
        }
        if self
            .users
            .values()
            .any(|u| u.canonical_id == user.canonical_id && u.access_key != user.access_key)
            || user.canonical_id == self.root.canonical_id
        {
            return Err(bad("the canonical id is already in use"));
        }
        Ok((format!("{USER}{}", user.access_key), Some(json(&user))))
    }

    /// Removes a user (and their service accounts and group memberships).
    pub fn remove_user(&self, access_key: &str) -> Result<Vec<Change>, IamError> {
        if !self.users.contains_key(access_key) {
            return Err(missing(format!("user {access_key} does not exist")));
        }
        let mut out: Vec<Change> = vec![(format!("{USER}{access_key}"), None)];
        for s in self.svc.values().filter(|s| s.parent == access_key) {
            out.push((format!("{SVC}{}", s.access_key), None));
        }
        for g in self
            .groups
            .values()
            .filter(|g| g.members.iter().any(|m| m == access_key))
        {
            let mut g = g.clone();
            g.members.retain(|m| m != access_key);
            out.push((format!("{GROUP}{}", g.name), Some(json(&g))));
        }
        Ok(out)
    }

    /// Enables or disables a user.
    pub fn set_user_status(&self, access_key: &str, status: Status) -> Result<Change, IamError> {
        let mut u = self
            .users
            .get(access_key)
            .cloned()
            .ok_or_else(|| missing(format!("user {access_key} does not exist")))?;
        u.status = status;
        Ok((format!("{USER}{access_key}"), Some(json(&u))))
    }

    /// A user.
    pub fn user(&self, access_key: &str) -> Option<&User> {
        self.users.get(access_key)
    }

    /// All users.
    pub fn users(&self) -> impl Iterator<Item = &User> {
        self.users.values()
    }

    // --- policies -------------------------------------------------------------

    /// Creates or replaces a named policy.
    pub fn set_policy(&self, name: &str, doc: &str) -> Result<Change, IamError> {
        if name.is_empty() || name.len() > 128 || name.contains('/') {
            return Err(bad("invalid policy name"));
        }
        if BUILTINS.contains(&name) {
            return Err(bad("built-in policies cannot be changed"));
        }
        Policy::parse(doc, false).map_err(|e| bad(format!("invalid policy: {e}")))?;
        Ok((format!("{POLICY}{name}"), Some(doc.to_string())))
    }

    /// Removes a named policy (refused while attached).
    pub fn remove_policy(&self, name: &str) -> Result<Change, IamError> {
        if !self.policies.contains_key(name) {
            return Err(missing(format!("policy {name} does not exist")));
        }
        if self
            .users
            .values()
            .any(|u| u.policies.iter().any(|p| p == name))
            || self
                .groups
                .values()
                .any(|g| g.policies.iter().any(|p| p == name))
        {
            return Err(bad(format!("policy {name} is attached; detach it first")));
        }
        Ok((format!("{POLICY}{name}"), None))
    }

    /// A named policy's document (built-ins included).
    pub fn policy(&self, name: &str) -> Option<String> {
        self.policies
            .get(name)
            .cloned()
            .or_else(|| builtin_policy(name).map(str::to_string))
    }

    /// All policy names (built-ins included).
    pub fn policy_names(&self) -> Vec<String> {
        let mut v: Vec<String> = BUILTINS.iter().map(|s| (*s).to_string()).collect();
        v.extend(self.policies.keys().cloned());
        v.sort();
        v.dedup();
        v
    }

    /// Attaches (`attach`) or detaches policies to a user or group.
    pub fn attach(
        &self,
        policies: &[String],
        user: Option<&str>,
        group: Option<&str>,
        attach: bool,
    ) -> Result<Change, IamError> {
        for p in policies {
            if attach && self.policy(p).is_none() {
                return Err(missing(format!("policy {p} does not exist")));
            }
        }
        let edit = |list: &mut Vec<String>| {
            for p in policies {
                list.retain(|x| x != p);
                if attach {
                    list.push(p.clone());
                }
            }
        };
        match (user, group) {
            (Some(u), None) => {
                let mut rec = self
                    .users
                    .get(u)
                    .cloned()
                    .ok_or_else(|| missing(format!("user {u} does not exist")))?;
                edit(&mut rec.policies);
                Ok((format!("{USER}{u}"), Some(json(&rec))))
            }
            (None, Some(g)) => {
                let mut rec = self
                    .groups
                    .get(g)
                    .cloned()
                    .ok_or_else(|| missing(format!("group {g} does not exist")))?;
                edit(&mut rec.policies);
                Ok((format!("{GROUP}{g}"), Some(json(&rec))))
            }
            _ => Err(bad("name exactly one of a user or a group")),
        }
    }

    // --- groups ---------------------------------------------------------------

    /// Adds members to a group (creating it).
    pub fn group_add(&self, name: &str, members: &[String]) -> Result<Change, IamError> {
        if name.is_empty() || name.contains('/') {
            return Err(bad("invalid group name"));
        }
        for m in members {
            if !self.users.contains_key(m) {
                return Err(missing(format!("user {m} does not exist")));
            }
        }
        let mut g = self.groups.get(name).cloned().unwrap_or_else(|| Group {
            name: name.into(),
            ..Group::default()
        });
        for m in members {
            if !g.members.contains(m) {
                g.members.push(m.clone());
            }
        }
        Ok((format!("{GROUP}{name}"), Some(json(&g))))
    }

    /// Removes members from a group, or (no members) the empty group itself.
    pub fn group_remove(&self, name: &str, members: &[String]) -> Result<Change, IamError> {
        let mut g = self
            .groups
            .get(name)
            .cloned()
            .ok_or_else(|| missing(format!("group {name} does not exist")))?;
        if members.is_empty() {
            if !g.members.is_empty() {
                return Err(bad("the group is not empty"));
            }
            return Ok((format!("{GROUP}{name}"), None));
        }
        g.members.retain(|m| !members.contains(m));
        Ok((format!("{GROUP}{name}"), Some(json(&g))))
    }

    /// Enables or disables a group.
    pub fn set_group_status(&self, name: &str, status: Status) -> Result<Change, IamError> {
        let mut g = self
            .groups
            .get(name)
            .cloned()
            .ok_or_else(|| missing(format!("group {name} does not exist")))?;
        g.status = status;
        Ok((format!("{GROUP}{name}"), Some(json(&g))))
    }

    /// A group.
    pub fn group(&self, name: &str) -> Option<&Group> {
        self.groups.get(name)
    }

    /// All groups.
    pub fn groups(&self) -> impl Iterator<Item = &Group> {
        self.groups.values()
    }

    // --- service accounts -----------------------------------------------------

    /// Adds a service account.
    pub fn add_service_account(&self, s: ServiceAccount) -> Result<Change, IamError> {
        if !valid_access_key(&s.access_key) {
            return Err(bad("invalid access key"));
        }
        if s.secret_key.len() < 8 {
            return Err(bad("secret key must be at least 8 characters"));
        }
        if self.users.contains_key(&s.access_key)
            || self.svc.contains_key(&s.access_key)
            || s.access_key == self.root.access_key
        {
            return Err(bad("the access key is already in use"));
        }
        if s.parent != self.root.access_key && !self.users.contains_key(&s.parent) {
            return Err(missing(format!("user {} does not exist", s.parent)));
        }
        if let Some(p) = &s.policy {
            Policy::parse(p, false).map_err(|e| bad(format!("invalid policy: {e}")))?;
        }
        Ok((format!("{SVC}{}", s.access_key), Some(json(&s))))
    }

    /// Removes a service account.
    pub fn remove_service_account(&self, access_key: &str) -> Result<Change, IamError> {
        if !self.svc.contains_key(access_key) {
            return Err(missing(format!(
                "service account {access_key} does not exist"
            )));
        }
        Ok((format!("{SVC}{access_key}"), None))
    }

    /// A service account.
    pub fn service_account(&self, access_key: &str) -> Option<&ServiceAccount> {
        self.svc.get(access_key)
    }

    /// Service accounts of a parent.
    pub fn service_accounts(&self, parent: &str) -> impl Iterator<Item = &ServiceAccount> {
        self.svc.values().filter(move |s| s.parent == parent)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn dir() -> Directory {
        Directory::new(Root {
            access_key: "root".into(),
            secret_key: "rootsecret".into(),
            canonical_id: "rootid".into(),
            display_name: "root".into(),
        })
    }

    fn user(ak: &str) -> User {
        User {
            access_key: ak.into(),
            secret_key: "secret123".into(),
            status: Status::Enabled,
            policies: vec![],
            canonical_id: format!("{ak}-id"),
            display_name: ak.into(),
            email: format!("{ak}@example.com"),
        }
    }

    #[test]
    fn users_groups_and_policies() {
        let mut d = dir();
        let c = d.add_user(user("alice")).expect("add");
        d.apply(&c);
        assert_eq!(d.secret("alice", 0).as_deref(), Some("secret123"));
        let ctx = BTreeMap::new();
        let req = Request {
            action: "s3:GetObject",
            resource: "arn:aws:s3:::b/k",
            principal: None,
            context: &ctx,
        };
        assert_eq!(
            d.resolve("alice").expect("id").evaluate(&req),
            Decision::NotApplicable
        );
        d.apply(&d.group_add("devs", &["alice".into()]).expect("group"));
        d.apply(
            &d.attach(&["readonly".into()], None, Some("devs"), true)
                .expect("attach"),
        );
        assert_eq!(
            d.resolve("alice").expect("id").evaluate(&req),
            Decision::Allow
        );
        assert!(d.remove_policy("readonly").is_err());
        d.apply(
            &d.set_user_status("alice", Status::Disabled)
                .expect("disable"),
        );
        assert_eq!(d.secret("alice", 0), None);
        for c in d.remove_user("alice").expect("remove") {
            d.apply(&c);
        }
        assert!(d.group("devs").expect("group").members.is_empty());
    }

    fn temp(ak: &str, parent: &str, provider: &str) -> TempCredential {
        TempCredential {
            access_key: ak.into(),
            secret_key: "tempsecret".into(),
            session_token: "token".into(),
            expires_ms: 1000,
            parent: parent.into(),
            subject: parent.into(),
            provider: provider.into(),
            policies: vec![],
            groups: vec![],
            session_policy: None,
            claims: BTreeMap::new(),
        }
    }

    #[test]
    fn builtin_policies_parse() {
        for name in BUILTINS {
            let doc = builtin_policy(name).expect("builtin");
            assert!(Policy::parse(doc, false).is_ok(), "{name}");
        }
    }

    #[test]
    fn root_temporary_credentials_with_a_session_policy() {
        let d0 = dir();
        let mut t = temp("TEMPR", "root", "iceberg");
        t.session_policy = Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucketVersions"],"Resource":["arn:aws:s3:::inv"]}]}"#.into(),
        );
        let mut d = d0;
        d.apply(&d.add_temporary(&t).expect("add temp"));
        let id = d.resolve("TEMPR").expect("resolves");
        let ctx = BTreeMap::new();
        let req = |action, resource| Request {
            action,
            resource,
            principal: None,
            context: &ctx,
        };
        assert_eq!(
            id.evaluate(&req("s3:ListBucketVersions", "arn:aws:s3:::inv")),
            Decision::Allow
        );
        assert_ne!(
            id.evaluate(&req("s3:ListBucketVersions", "arn:aws:s3:::other")),
            Decision::Allow
        );
    }

    #[test]
    fn temporary_credentials() {
        let mut d = dir();
        let mut u = user("alice");
        u.policies = vec!["readwrite".into()];
        d.apply(&d.add_user(u).expect("add"));
        let ctx = BTreeMap::new();
        let req = |action| Request {
            action,
            resource: "arn:aws:s3:::b/k",
            principal: None,
            context: &ctx,
        };
        // AssumeRole: the parent's rights, narrowed by a session policy.
        let mut t = temp("TEMP1", "alice", "assume-role");
        t.session_policy = Some(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into(),
        );
        d.apply(&d.add_temporary(&t).expect("add temp"));
        assert_eq!(d.session_token("TEMP1"), Some("token"));
        assert_eq!(d.secret("TEMP1", 999).as_deref(), Some("tempsecret"));
        assert_eq!(d.secret("TEMP1", 1000), None, "expired");
        let id = d.resolve("TEMP1").expect("id");
        assert_eq!(id.evaluate(&req("s3:GetObject")), Decision::Allow);
        assert_ne!(id.evaluate(&req("s3:PutObject")), Decision::Allow);
        d.apply(
            &d.set_user_status("alice", Status::Disabled)
                .expect("disable"),
        );
        assert_eq!(d.secret("TEMP1", 0), None, "a disabled parent");
        // Federated LDAP: policies mapped to the DN and groups.
        let mut l = temp("TEMP2", "", "ldap");
        l.subject = "uid=dillon,dc=example".into();
        l.groups = vec!["CN=Writers,dc=example".into()];
        d.apply(&d.add_temporary(&l).expect("add ldap"));
        assert_ne!(
            d.resolve("TEMP2")
                .expect("id")
                .evaluate(&req("s3:PutObject")),
            Decision::Allow
        );
        d.apply(
            &d.ldap_map(true, "cn=writers,dc=example", &["readwrite".into()])
                .expect("map"),
        );
        assert_eq!(
            d.resolve("TEMP2")
                .expect("id")
                .evaluate(&req("s3:PutObject")),
            Decision::Allow
        );
        assert!(d.ldap_map(false, "uid=x", &["no-such".into()]).is_err());
        assert_eq!(d.expired_temporary(1000).len(), 2);
        d.apply(&d.revoke_temporary("TEMP2").expect("revoke"));
        assert!(d.resolve("TEMP2").is_none());
        assert!(d.revoke_temporary("TEMP2").is_err());
    }

    #[test]
    fn service_accounts_restrict_their_parent() {
        let mut d = dir();
        let mut u = user("bob");
        u.policies = vec!["readwrite".into()];
        d.apply(&d.add_user(u).expect("add"));
        let sa = ServiceAccount {
            access_key: "bob-ci".into(),
            secret_key: "cisecret1".into(),
            parent: "bob".into(),
            policy: Some(
                r#"{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#
                    .into(),
            ),
            status: Status::Enabled,
            name: String::new(),
            description: String::new(),
            expires_ms: Some(100),
        };
        d.apply(&d.add_service_account(sa).expect("svc"));
        let ctx = BTreeMap::new();
        let id = d.resolve("bob-ci").expect("id");
        let get = Request {
            action: "s3:GetObject",
            resource: "arn:aws:s3:::b/k",
            principal: None,
            context: &ctx,
        };
        let put = Request {
            action: "s3:PutObject",
            ..get.clone()
        };
        assert_eq!(id.evaluate(&get), Decision::Allow);
        assert_eq!(id.evaluate(&put), Decision::NotApplicable);
        assert!(d.secret("bob-ci", 50).is_some());
        assert!(d.secret("bob-ci", 150).is_none(), "expired");
    }
}
