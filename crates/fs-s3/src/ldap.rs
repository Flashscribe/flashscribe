//! LDAP for `AssumeRoleWithLDAPIdentity` (Active Directory works too).
//!
//! A login: bind with the lookup account, find the user's DN with the user
//! search filter (`%s` is the username), bind as that DN with the given
//! password, then find the user's groups with the group search filter
//! (`%d` is the user's DN, `%s` the username). Policies come from mappings
//! (`fsc idp ldap policy attach`) of the user's DN and group DNs.

use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};

/// How the directory is reached and searched.
#[derive(Debug, Clone, Default)]
pub struct LdapConfig {
    /// `host:port`.
    pub server_addr: String,
    /// Plain LDAP (no TLS).
    pub insecure: bool,
    /// StartTLS on the plain port.
    pub starttls: bool,
    /// Accept any server certificate.
    pub tls_skip_verify: bool,
    /// The lookup account.
    pub lookup_bind_dn: String,
    /// Its password.
    pub lookup_bind_password: String,
    /// Where users are searched.
    pub user_base_dn: String,
    /// The user search filter, e.g. `(uid=%s)`.
    pub user_filter: String,
    /// Where groups are searched (empty: no groups).
    pub group_base_dn: String,
    /// The group search filter, e.g. `(&(objectclass=groupOfNames)(member=%d))`.
    pub group_filter: String,
}

/// A directory.
pub struct Ldap {
    cfg: LdapConfig,
}

impl std::fmt::Debug for Ldap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Ldap({})", self.cfg.server_addr)
    }
}

/// A successful login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapLogin {
    /// The user's DN.
    pub dn: String,
    /// The DNs of the user's groups.
    pub groups: Vec<String>,
}

/// Why a login failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdapError {
    /// Unknown user or wrong password.
    Denied(String),
    /// The directory is unreachable or misconfigured.
    Failed(String),
}

fn failed(e: impl std::fmt::Display) -> LdapError {
    LdapError::Failed(e.to_string())
}

impl Ldap {
    /// A directory.
    pub fn new(cfg: LdapConfig) -> Self {
        Self { cfg }
    }

    /// The configuration.
    pub fn config(&self) -> &LdapConfig {
        &self.cfg
    }

    fn url(&self) -> String {
        let a = &self.cfg.server_addr;
        if a.contains("://") {
            a.clone()
        } else if self.cfg.insecure || self.cfg.starttls {
            format!("ldap://{a}")
        } else {
            format!("ldaps://{a}")
        }
    }

    /// Checks a username and password; the user's DN and groups.
    pub async fn login(&self, username: &str, password: &str) -> Result<LdapLogin, LdapError> {
        if username.is_empty() || password.is_empty() {
            // An empty password would be an anonymous bind, which succeeds.
            return Err(LdapError::Denied(
                "a username and a password are required".into(),
            ));
        }
        let settings = LdapConnSettings::new()
            .set_conn_timeout(Duration::from_secs(10))
            .set_starttls(self.cfg.starttls)
            .set_no_tls_verify(self.cfg.tls_skip_verify);
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &self.url())
            .await
            .map_err(failed)?;
        ldap3::drive!(conn);
        let out = self.login_on(&mut ldap, username, password).await;
        let _ = ldap.unbind().await;
        out
    }

    async fn lookup_bind(&self, ldap: &mut ldap3::Ldap) -> Result<(), LdapError> {
        let (dn, pw) = (&self.cfg.lookup_bind_dn, &self.cfg.lookup_bind_password);
        if dn.is_empty() {
            return Ok(());
        }
        ldap.simple_bind(dn, pw)
            .await
            .and_then(ldap3::LdapResult::success)
            .map(|_| ())
            .map_err(|e| failed(format!("lookup bind as {dn}: {e}")))
    }

    async fn login_on(
        &self,
        ldap: &mut ldap3::Ldap,
        username: &str,
        password: &str,
    ) -> Result<LdapLogin, LdapError> {
        let c = &self.cfg;
        self.lookup_bind(ldap).await?;
        let filter = c.user_filter.replace("%s", &ldap_escape(username));
        let (found, _) = ldap
            .search(&c.user_base_dn, Scope::Subtree, &filter, vec!["dn"])
            .await
            .and_then(ldap3::SearchResult::success)
            .map_err(|e| failed(format!("user search: {e}")))?;
        let dn = match found.len() {
            0 => return Err(LdapError::Denied(format!("no user {username}"))),
            1 => SearchEntry::construct(found.into_iter().next().ok_or_else(|| failed("?"))?).dn,
            n => return Err(failed(format!("{n} users match {username}"))),
        };
        ldap.simple_bind(&dn, password)
            .await
            .map_err(failed)?
            .success()
            .map_err(|_| LdapError::Denied("wrong password".into()))?;
        let mut groups = Vec::new();
        if !c.group_base_dn.is_empty() && !c.group_filter.is_empty() {
            self.lookup_bind(ldap).await?;
            let filter = c
                .group_filter
                .replace("%d", &ldap_escape(dn.as_str()))
                .replace("%s", &ldap_escape(username));
            let (found, _) = ldap
                .search(&c.group_base_dn, Scope::Subtree, &filter, vec!["dn"])
                .await
                .and_then(ldap3::SearchResult::success)
                .map_err(|e| failed(format!("group search: {e}")))?;
            groups = found
                .into_iter()
                .map(|e| SearchEntry::construct(e).dn)
                .collect();
        }
        Ok(LdapLogin { dn, groups })
    }
}
