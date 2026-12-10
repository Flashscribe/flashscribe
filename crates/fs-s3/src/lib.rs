//! Flashscribe's S3 API front end.

pub mod auth;
pub mod body;
pub mod checksum;
pub mod config;
pub mod encode;
pub mod error;
pub mod handler;
pub mod kms;
pub mod lambda;
pub mod ldap;
pub mod lifecycle;
pub mod metrics;
pub mod oidc;
pub mod opa;
pub mod otel;
pub mod replication;
pub mod select;
pub mod site;
pub mod sse;
pub mod tier;
pub mod time;
pub mod trace;
pub mod xml;

pub use auth::Credentials;
pub use handler::compress::CompressionConfig;
pub use handler::{ClusterAdmin, S3Body, S3Config, S3Service};
