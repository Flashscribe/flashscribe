//! Flashscribe identity and access management.
//!
//! * [`policy`]: AWS-style JSON policies (identity and bucket policies) and
//!   their evaluation, with explicit deny, principals and conditions.
//! * [`acl`]: S3 access control lists and canned ACLs.
//! * [`identity`]: users, groups, service accounts and named policies.
//!
//! The S3 front end combines these into one decision per request (see
//! `fs-s3`'s `authz` module), and the same evaluator is meant to serve every
//! other access path.

pub mod acl;
pub mod identity;
pub mod policy;

pub use acl::{Acl, Grant, Grantee, Permission};
pub use identity::{Directory, Identity, Kind, Root, ServiceAccount, Status, TempCredential, User};
pub use policy::{Decision, Policy, PrincipalInfo, Request};
