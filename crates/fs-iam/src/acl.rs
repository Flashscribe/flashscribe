//! S3 access control lists: grants, canned ACLs and permission checks.

use serde::{Deserialize, Serialize};

/// The global group URIs.
pub const ALL_USERS: &str = "http://acs.amazonaws.com/groups/global/AllUsers";
/// Any authenticated caller.
pub const AUTHENTICATED_USERS: &str = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";
/// Log delivery.
pub const LOG_DELIVERY: &str = "http://acs.amazonaws.com/groups/s3/LogDelivery";

/// An ACL permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Permission {
    /// `READ`.
    Read,
    /// `WRITE`.
    Write,
    /// `READ_ACP`.
    ReadAcp,
    /// `WRITE_ACP`.
    WriteAcp,
    /// `FULL_CONTROL`.
    FullControl,
}

impl Permission {
    /// The S3 name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "READ",
            Self::Write => "WRITE",
            Self::ReadAcp => "READ_ACP",
            Self::WriteAcp => "WRITE_ACP",
            Self::FullControl => "FULL_CONTROL",
        }
    }

    /// Parses an S3 name.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "READ" => Self::Read,
            "WRITE" => Self::Write,
            "READ_ACP" => Self::ReadAcp,
            "WRITE_ACP" => Self::WriteAcp,
            "FULL_CONTROL" => Self::FullControl,
            _ => return None,
        })
    }

    /// Whether a grant of `self` covers `wanted`.
    pub fn covers(self, wanted: Self) -> bool {
        self == Self::FullControl || self == wanted
    }
}

/// Who a grant is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grantee {
    /// A user by canonical id (with display name, as shown).
    User {
        /// Canonical id.
        id: String,
        /// Display name.
        display_name: String,
    },
    /// A predefined group, by URI.
    Group(String),
}

/// One grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Grant {
    /// Grantee.
    pub grantee: Grantee,
    /// Permission.
    pub permission: Permission,
}

/// An access control policy: owner plus grants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acl {
    /// Owner canonical id.
    pub owner_id: String,
    /// Owner display name.
    pub owner_name: String,
    /// Grants.
    pub grants: Vec<Grant>,
}

/// The canned ACL names S3 accepts.
pub const CANNED: &[&str] = &[
    "private",
    "public-read",
    "public-read-write",
    "authenticated-read",
    "aws-exec-read",
    "bucket-owner-read",
    "bucket-owner-full-control",
    "log-delivery-write",
];

impl Acl {
    /// `private`: the owner has full control.
    pub fn private(owner_id: &str, owner_name: &str) -> Self {
        Self {
            owner_id: owner_id.into(),
            owner_name: owner_name.into(),
            grants: vec![Grant {
                grantee: Grantee::User {
                    id: owner_id.into(),
                    display_name: owner_name.into(),
                },
                permission: Permission::FullControl,
            }],
        }
    }

    /// A canned ACL. `bucket_owner` is used by the `bucket-owner-*` ACLs on objects.
    pub fn canned(
        name: &str,
        owner_id: &str,
        owner_name: &str,
        bucket_owner: Option<(&str, &str)>,
    ) -> Option<Self> {
        let mut acl = Self::private(owner_id, owner_name);
        let group = |uri: &str, p| Grant {
            grantee: Grantee::Group(uri.into()),
            permission: p,
        };
        match name {
            "private" | "aws-exec-read" => {}
            "public-read" => acl.grants.push(group(ALL_USERS, Permission::Read)),
            "public-read-write" => {
                acl.grants.push(group(ALL_USERS, Permission::Read));
                acl.grants.push(group(ALL_USERS, Permission::Write));
            }
            "authenticated-read" => acl
                .grants
                .push(group(AUTHENTICATED_USERS, Permission::Read)),
            "log-delivery-write" => {
                acl.grants.push(group(LOG_DELIVERY, Permission::Write));
                acl.grants.push(group(LOG_DELIVERY, Permission::ReadAcp));
            }
            "bucket-owner-read" | "bucket-owner-full-control" => {
                if let Some((id, dn)) = bucket_owner
                    && id != owner_id
                {
                    acl.grants.push(Grant {
                        grantee: Grantee::User {
                            id: id.into(),
                            display_name: dn.into(),
                        },
                        permission: if name == "bucket-owner-read" {
                            Permission::Read
                        } else {
                            Permission::FullControl
                        },
                    });
                }
            }
            _ => return None,
        }
        // S3 lists group grants before the owner's.
        acl.grants
            .sort_by_key(|g| !matches!(g.grantee, Grantee::Group(_)));
        Some(acl)
    }

    /// Whether the ACL grants `wanted` to a caller (`None`: anonymous)
    /// identified by canonical id.
    pub fn allows(&self, caller: Option<&str>, wanted: Permission) -> bool {
        self.grants.iter().any(|g| {
            g.permission.covers(wanted)
                && match &g.grantee {
                    Grantee::User { id, .. } => caller == Some(id.as_str()),
                    Grantee::Group(uri) => {
                        uri == ALL_USERS || (uri == AUTHENTICATED_USERS && caller.is_some())
                    }
                }
        })
    }

    /// Whether any grant goes to everyone or every authenticated user.
    pub fn is_public(&self) -> bool {
        self.grants.iter().any(|g| {
            matches!(&g.grantee, Grantee::Group(u) if u == ALL_USERS || u == AUTHENTICATED_USERS)
        })
    }

    /// JSON for storage.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Parses stored JSON.
    pub fn from_json(s: &str) -> Option<Self> {
        serde_json::from_str(s).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canned_and_checks() {
        let a = Acl::canned("public-read", "o", "Owner", None).expect("canned");
        assert!(a.allows(None, Permission::Read));
        assert!(!a.allows(None, Permission::Write));
        assert!(a.allows(Some("o"), Permission::WriteAcp));
        assert!(a.is_public());
        let b = Acl::canned("authenticated-read", "o", "Owner", None).expect("canned");
        assert!(!b.allows(None, Permission::Read));
        assert!(b.allows(Some("x"), Permission::Read));
        let c =
            Acl::canned("bucket-owner-full-control", "w", "W", Some(("bo", "BO"))).expect("canned");
        assert!(c.allows(Some("bo"), Permission::WriteAcp));
        assert_eq!(Acl::from_json(&c.to_json()), Some(c));
        assert!(Acl::canned("nope", "o", "O", None).is_none());
    }
}
