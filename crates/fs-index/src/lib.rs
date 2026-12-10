//! Metadata tables: a bucket's object versions as an Iceberg v2 table.
//!
//! - [`rows`]: the table's rows and their Parquet encoding;
//! - [`avro`]: Avro container files (Iceberg manifests);
//! - [`iceberg`]: manifests, manifest lists and table metadata;
//! - [`table`]: the table's state and its copy-on-write updates by key range.

pub mod avro;
pub mod iceberg;
pub mod rows;
pub mod table;
