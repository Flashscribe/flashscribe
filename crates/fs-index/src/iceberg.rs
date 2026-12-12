//! Iceberg v2 table files: manifests, manifest lists and table metadata.
//!
//! The table is unpartitioned. Every snapshot has one manifest that lists
//! every live data file (`ADDED` for the snapshot's own files, `EXISTING`
//! for the others) and the files the snapshot removed (`DELETED`), and a
//! manifest list naming that manifest. Data files carry lower and upper
//! bounds of the `key` column, so readers can skip files by key.

use std::collections::BTreeMap;

use serde_json::{Value as Json, json};

use crate::avro::{self, Value};
use crate::rows::{self, KEY_FIELD, LAST_COLUMN_ID};

/// A data file as manifests describe it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DataFile {
    /// Full location (`s3://bucket/path`).
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Rows.
    pub records: u64,
    /// Smallest key.
    pub min_key: String,
    /// Largest key.
    pub max_key: String,
    /// The snapshot that added it.
    pub snapshot_id: i64,
    /// Its data (and file) sequence number.
    pub sequence_number: i64,
}

/// A manifest entry's status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Carried over from an earlier snapshot.
    Existing = 0,
    /// Added by this snapshot.
    Added = 1,
    /// Removed by this snapshot.
    Deleted = 2,
}

const MANIFEST_SCHEMA: &str = r#"{"type":"record","name":"manifest_entry","fields":[
{"name":"status","type":"int","field-id":0},
{"name":"snapshot_id","type":["null","long"],"default":null,"field-id":1},
{"name":"sequence_number","type":["null","long"],"default":null,"field-id":3},
{"name":"file_sequence_number","type":["null","long"],"default":null,"field-id":4},
{"name":"data_file","type":{"type":"record","name":"r2","fields":[
{"name":"content","type":"int","doc":"Contents of the file: 0=data, 1=position deletes, 2=equality deletes","field-id":134},
{"name":"file_path","type":"string","doc":"Location URI with FS scheme","field-id":100},
{"name":"file_format","type":"string","doc":"File format name: avro, orc, or parquet","field-id":101},
{"name":"partition","type":{"type":"record","name":"r102","fields":[]},"doc":"Partition data tuple, schema based on the partition spec","field-id":102},
{"name":"record_count","type":"long","doc":"Number of records in the file","field-id":103},
{"name":"file_size_in_bytes","type":"long","doc":"Total file size in bytes","field-id":104},
{"name":"lower_bounds","type":["null",{"type":"array","items":{"type":"record","name":"k126_v127","fields":[{"name":"key","type":"int","field-id":126},{"name":"value","type":"bytes","field-id":127}]},"logicalType":"map"}],"default":null,"doc":"Map of column id to lower bound","field-id":125},
{"name":"upper_bounds","type":["null",{"type":"array","items":{"type":"record","name":"k129_v130","fields":[{"name":"key","type":"int","field-id":129},{"name":"value","type":"bytes","field-id":130}]},"logicalType":"map"}],"default":null,"doc":"Map of column id to upper bound","field-id":128},
{"name":"sort_order_id","type":["null","int"],"default":null,"doc":"Sort order ID","field-id":140}
]},"field-id":2}]}"#;

const MANIFEST_LIST_SCHEMA: &str = r#"{"type":"record","name":"manifest_file","fields":[
{"name":"manifest_path","type":"string","doc":"Location URI with FS scheme","field-id":500},
{"name":"manifest_length","type":"long","doc":"Total file size in bytes","field-id":501},
{"name":"partition_spec_id","type":"int","doc":"Spec ID used to write","field-id":502},
{"name":"content","type":"int","doc":"Contents of the manifest: 0=data, 1=deletes","field-id":517},
{"name":"sequence_number","type":"long","doc":"Sequence number when the manifest was added","field-id":515},
{"name":"min_sequence_number","type":"long","doc":"Lowest sequence number in the manifest","field-id":516},
{"name":"added_snapshot_id","type":"long","doc":"Snapshot ID that added the manifest","field-id":503},
{"name":"added_files_count","type":"int","doc":"Added entry count","field-id":504},
{"name":"existing_files_count","type":"int","doc":"Existing entry count","field-id":505},
{"name":"deleted_files_count","type":"int","doc":"Deleted entry count","field-id":506},
{"name":"added_rows_count","type":"long","doc":"Added rows count","field-id":512},
{"name":"existing_rows_count","type":"long","doc":"Existing rows count","field-id":513},
{"name":"deleted_rows_count","type":"long","doc":"Deleted rows count","field-id":514}
]}"#;

fn bounds(v: &str) -> Value {
    Value::some(Value::Array(vec![Value::Record(vec![
        Value::Int(KEY_FIELD),
        Value::Bytes(v.as_bytes().to_vec()),
    ])]))
}

fn entry(status: Status, snapshot_id: i64, f: &DataFile) -> Value {
    Value::Record(vec![
        Value::Int(status as i32),
        Value::some(Value::Long(match status {
            Status::Added => snapshot_id,
            // The snapshot that added it, or (deleted) the one removing it.
            Status::Existing => f.snapshot_id,
            Status::Deleted => snapshot_id,
        })),
        Value::some(Value::Long(f.sequence_number)),
        Value::some(Value::Long(f.sequence_number)),
        Value::Record(vec![
            Value::Int(0),
            Value::Str(f.path.clone()),
            Value::Str("PARQUET".into()),
            Value::Record(vec![]),
            Value::Long(f.records as i64),
            Value::Long(f.size as i64),
            bounds(&f.min_key),
            bounds(&f.max_key),
            Value::opt(Some(Value::Int(0))),
        ]),
    ])
}

/// Totals of a manifest, for the manifest list and the snapshot summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Files added.
    pub added_files: u64,
    /// Files carried over.
    pub existing_files: u64,
    /// Files removed.
    pub deleted_files: u64,
    /// Rows added.
    pub added_rows: u64,
    /// Rows carried over.
    pub existing_rows: u64,
    /// Rows removed.
    pub deleted_rows: u64,
}

/// A snapshot's manifest: `live` files (those with `snapshot_id` equal to
/// this snapshot's are added) and the `removed` ones.
pub fn manifest(
    snapshot_id: i64,
    live: &[&DataFile],
    removed: &[DataFile],
    sync: [u8; 16],
) -> (Vec<u8>, Counts) {
    let mut c = Counts::default();
    let mut records = Vec::with_capacity(live.len() + removed.len());
    for f in live {
        let status = if f.snapshot_id == snapshot_id {
            c.added_files += 1;
            c.added_rows += f.records;
            Status::Added
        } else {
            c.existing_files += 1;
            c.existing_rows += f.records;
            Status::Existing
        };
        records.push(entry(status, snapshot_id, f));
    }
    for f in removed {
        c.deleted_files += 1;
        c.deleted_rows += f.records;
        records.push(entry(Status::Deleted, snapshot_id, f));
    }
    let schema = rows::iceberg_schema(0).to_string();
    let bytes = avro::container(
        MANIFEST_SCHEMA,
        &[
            ("schema", &schema),
            ("schema-id", "0"),
            ("partition-spec", "[]"),
            ("partition-spec-id", "0"),
            ("format-version", "2"),
            ("content", "data"),
        ],
        &records,
        sync,
    );
    (bytes, c)
}

/// A snapshot's manifest list, naming its one manifest.
#[allow(clippy::too_many_arguments)]
pub fn manifest_list(
    snapshot_id: i64,
    parent: Option<i64>,
    sequence_number: i64,
    manifest_path: &str,
    manifest_len: u64,
    min_sequence_number: i64,
    c: Counts,
    sync: [u8; 16],
) -> Vec<u8> {
    let record = Value::Record(vec![
        Value::Str(manifest_path.into()),
        Value::Long(manifest_len as i64),
        Value::Int(0),
        Value::Int(0),
        Value::Long(sequence_number),
        Value::Long(min_sequence_number),
        Value::Long(snapshot_id),
        Value::Int(c.added_files as i32),
        Value::Int(c.existing_files as i32),
        Value::Int(c.deleted_files as i32),
        Value::Long(c.added_rows as i64),
        Value::Long(c.existing_rows as i64),
        Value::Long(c.deleted_rows as i64),
    ]);
    let (sid, seq) = (snapshot_id.to_string(), sequence_number.to_string());
    let parent = parent.map_or_else(|| "null".to_string(), |p| p.to_string());
    avro::container(
        MANIFEST_LIST_SCHEMA,
        &[
            ("snapshot-id", &sid),
            ("parent-snapshot-id", &parent),
            ("sequence-number", &seq),
            ("format-version", "2"),
        ],
        &[record],
        sync,
    )
}

/// A snapshot in table metadata.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Snapshot {
    /// Id.
    pub id: i64,
    /// The previous snapshot.
    pub parent: Option<i64>,
    /// Sequence number.
    pub sequence_number: i64,
    /// Commit time, ms since the epoch.
    pub timestamp_ms: u64,
    /// Manifest list location.
    pub manifest_list: String,
    /// `append` or `overwrite`.
    pub operation: String,
    /// Summary counts (Iceberg's `added-data-files` and so on).
    pub summary: BTreeMap<String, String>,
}

/// What table metadata is made of.
#[derive(Debug)]
pub struct Metadata<'a> {
    /// Table UUID.
    pub uuid: &'a str,
    /// Table location.
    pub location: &'a str,
    /// Highest sequence number assigned.
    pub last_sequence_number: i64,
    /// Last update, ms since the epoch.
    pub last_updated_ms: u64,
    /// Retained snapshots, oldest first; the last is current.
    pub snapshots: &'a [Snapshot],
    /// Earlier metadata files: `(timestamp ms, location)`, oldest first.
    pub metadata_log: &'a [(u64, String)],
    /// Table properties.
    pub properties: &'a BTreeMap<String, String>,
}

/// Table metadata (format v2) as JSON.
pub fn metadata_json(m: &Metadata<'_>) -> Json {
    let snapshots: Vec<Json> = m
        .snapshots
        .iter()
        .map(|s| {
            let mut summary: serde_json::Map<String, Json> = s
                .summary
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            summary.insert("operation".into(), json!(s.operation));
            let mut j = json!({
                "snapshot-id": s.id,
                "sequence-number": s.sequence_number,
                "timestamp-ms": s.timestamp_ms,
                "manifest-list": s.manifest_list,
                "summary": summary,
                "schema-id": 0,
            });
            if let Some(p) = s.parent {
                j["parent-snapshot-id"] = json!(p);
            }
            j
        })
        .collect();
    let current = m.snapshots.last().map(|s| s.id);
    let mut j = json!({
        "format-version": 2,
        "table-uuid": m.uuid,
        "location": m.location,
        "last-sequence-number": m.last_sequence_number,
        "last-updated-ms": m.last_updated_ms,
        "last-column-id": LAST_COLUMN_ID,
        "current-schema-id": 0,
        "schemas": [rows::iceberg_schema(0)],
        "default-spec-id": 0,
        "partition-specs": [{"spec-id": 0, "fields": []}],
        "last-partition-id": 999,
        "default-sort-order-id": 0,
        "sort-orders": [{"order-id": 0, "fields": []}],
        "properties": m.properties,
        "snapshots": snapshots,
        "snapshot-log": m.snapshots.iter().map(|s| json!({"snapshot-id": s.id, "timestamp-ms": s.timestamp_ms})).collect::<Vec<_>>(),
        "metadata-log": m.metadata_log.iter().map(|(t, f)| json!({"timestamp-ms": t, "metadata-file": f})).collect::<Vec<_>>(),
        "refs": {},
    });
    match current {
        Some(id) => {
            j["current-snapshot-id"] = json!(id);
            j["refs"] = json!({"main": {"snapshot-id": id, "type": "branch"}});
        }
        None => j["current-snapshot-id"] = json!(-1),
    }
    j
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(n: i64, snap: i64) -> DataFile {
        DataFile {
            path: format!("s3://t/b/data/{n}.parquet"),
            size: 100,
            records: 10,
            min_key: format!("k{n}"),
            max_key: format!("k{n}z"),
            snapshot_id: snap,
            sequence_number: snap,
        }
    }

    #[test]
    fn a_manifest_counts_added_existing_and_deleted_files() {
        let (a, b, gone) = (file(1, 1), file(2, 2), file(3, 1));
        let (bytes, c) = manifest(2, &[&a, &b], &[gone], [1; 16]);
        assert!(bytes.starts_with(b"Obj\x01"));
        assert_eq!(
            c,
            Counts {
                added_files: 1,
                existing_files: 1,
                deleted_files: 1,
                added_rows: 10,
                existing_rows: 10,
                deleted_rows: 10,
            }
        );
        // The schemas are valid JSON.
        serde_json::from_str::<Json>(MANIFEST_SCHEMA).expect("manifest schema");
        serde_json::from_str::<Json>(MANIFEST_LIST_SCHEMA).expect("list schema");
    }

    #[test]
    fn metadata_points_at_the_last_snapshot() {
        let props = BTreeMap::new();
        let snaps = vec![
            Snapshot {
                id: 5,
                parent: None,
                sequence_number: 1,
                timestamp_ms: 10,
                manifest_list: "s3://t/b/metadata/snap-5.avro".into(),
                operation: "append".into(),
                summary: BTreeMap::new(),
            },
            Snapshot {
                id: 6,
                parent: Some(5),
                sequence_number: 2,
                timestamp_ms: 20,
                manifest_list: "s3://t/b/metadata/snap-6.avro".into(),
                operation: "overwrite".into(),
                summary: BTreeMap::from([("added-data-files".into(), "1".into())]),
            },
        ];
        let j = metadata_json(&Metadata {
            uuid: "u",
            location: "s3://t/b",
            last_sequence_number: 2,
            last_updated_ms: 20,
            snapshots: &snaps,
            metadata_log: &[(10, "s3://t/b/metadata/v1.metadata.json".into())],
            properties: &props,
        });
        assert_eq!(j["current-snapshot-id"], 6);
        assert_eq!(j["refs"]["main"]["snapshot-id"], 6);
        assert_eq!(j["snapshots"][1]["parent-snapshot-id"], 5);
        assert_eq!(j["snapshots"][1]["summary"]["operation"], "overwrite");
        assert_eq!(j["snapshots"][0].get("parent-snapshot-id"), None);
        let empty = metadata_json(&Metadata {
            snapshots: &[],
            metadata_log: &[],
            ..Metadata {
                uuid: "u",
                location: "s3://t/b",
                last_sequence_number: 0,
                last_updated_ms: 0,
                snapshots: &[],
                metadata_log: &[],
                properties: &props,
            }
        });
        assert_eq!(empty["current-snapshot-id"], -1);
    }
}
