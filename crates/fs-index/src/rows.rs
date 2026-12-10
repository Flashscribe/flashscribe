//! The metadata table's rows and their Parquet encoding.
//!
//! One row per object version (delete markers included), with the columns
//! of [`COLUMNS`]. The Iceberg schema and the Parquet schema both come
//! from that list, so their field ids always agree: Iceberg readers map
//! Parquet columns to table columns by those ids.

use std::sync::Arc;

use parquet::basic::Compression;
use parquet::data_type::{BoolType, ByteArray, ByteArrayType, Int64Type};
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use serde_json::{Value as Json, json};

/// One object version.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Row {
    /// Bucket.
    pub bucket: String,
    /// Object key.
    pub key: String,
    /// Version id; `None` for the `null` version.
    pub version_id: Option<String>,
    /// Commit order among the key's versions (newer is larger).
    pub sequence_number: i64,
    /// Whether this is the key's current version.
    pub is_latest: bool,
    /// Whether this version is a delete marker.
    pub is_delete_marker: bool,
    /// Size in bytes (`None` for delete markers).
    pub size: Option<i64>,
    /// Last modified, µs since the epoch.
    pub last_modified_us: i64,
    /// ETag, without quotes.
    pub e_tag: Option<String>,
    /// `Content-Type`.
    pub content_type: Option<String>,
    /// Storage class (`STANDARD` or a tier's name).
    pub storage_class: Option<String>,
    /// `SSE-S3`, `SSE-KMS`, `SSE-C`, or `None`.
    pub encryption_status: Option<String>,
    /// KMS key id for `SSE-KMS`.
    pub kms_key_arn: Option<String>,
    /// `GOVERNANCE` or `COMPLIANCE`.
    pub object_lock_mode: Option<String>,
    /// Retention date, µs since the epoch.
    pub object_lock_retain_until_us: Option<i64>,
    /// `ON` or `OFF`.
    pub object_lock_legal_hold_status: Option<String>,
    /// `PENDING`, `COMPLETED`, `FAILED` or `REPLICA`.
    pub replication_status: Option<String>,
    /// User metadata (`x-amz-meta-*`, names without the prefix).
    pub user_metadata: Vec<(String, String)>,
    /// Object tags.
    pub object_tags: Vec<(String, String)>,
}

/// A column's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// UTF-8 string.
    Str,
    /// 64-bit integer.
    Long,
    /// Boolean.
    Bool,
    /// Timestamp with time zone, µs.
    Time,
    /// Map of string to string; its key and value field ids.
    Map(i32, i32),
}

/// A column: field id, name, required, type.
pub type Column = (i32, &'static str, bool, Kind);

/// The table's columns, in order.
pub const COLUMNS: &[Column] = &[
    (1, "bucket", true, Kind::Str),
    (2, "key", true, Kind::Str),
    (3, "version_id", false, Kind::Str),
    (4, "sequence_number", true, Kind::Long),
    (5, "is_latest", true, Kind::Bool),
    (6, "is_delete_marker", true, Kind::Bool),
    (7, "size", false, Kind::Long),
    (8, "last_modified_date", true, Kind::Time),
    (9, "e_tag", false, Kind::Str),
    (10, "content_type", false, Kind::Str),
    (11, "storage_class", false, Kind::Str),
    (12, "encryption_status", false, Kind::Str),
    (13, "kms_key_arn", false, Kind::Str),
    (14, "object_lock_mode", false, Kind::Str),
    (15, "object_lock_retain_until_date", false, Kind::Time),
    (16, "object_lock_legal_hold_status", false, Kind::Str),
    (17, "replication_status", false, Kind::Str),
    (18, "user_metadata", false, Kind::Map(19, 20)),
    (21, "object_tags", false, Kind::Map(22, 23)),
];

/// The highest field id.
pub const LAST_COLUMN_ID: i32 = 23;
/// The `key` column's field id.
pub const KEY_FIELD: i32 = 2;

/// The Iceberg schema (format v2 JSON), with id `schema_id`.
pub fn iceberg_schema(schema_id: i32) -> Json {
    let fields: Vec<Json> = COLUMNS
        .iter()
        .map(|(id, name, required, kind)| {
            let ty = match kind {
                Kind::Str => json!("string"),
                Kind::Long => json!("long"),
                Kind::Bool => json!("boolean"),
                Kind::Time => json!("timestamptz"),
                Kind::Map(k, v) => json!({
                    "type": "map",
                    "key-id": k,
                    "key": "string",
                    "value-id": v,
                    "value": "string",
                    "value-required": false,
                }),
            };
            json!({"id": id, "name": name, "required": required, "type": ty})
        })
        .collect();
    json!({
        "type": "struct",
        "schema-id": schema_id,
        "identifier-field-ids": [],
        "fields": fields,
    })
}

/// The Parquet message type, with field ids.
fn parquet_schema() -> String {
    let mut s = String::from("message table {\n");
    for (id, name, required, kind) in COLUMNS {
        let rep = if *required { "required" } else { "optional" };
        match kind {
            Kind::Str => s.push_str(&format!("  {rep} binary {name} (STRING) = {id};\n")),
            Kind::Long => s.push_str(&format!("  {rep} int64 {name} = {id};\n")),
            Kind::Bool => s.push_str(&format!("  {rep} boolean {name} = {id};\n")),
            Kind::Time => {
                s.push_str(&format!("  {rep} int64 {name} (TIMESTAMP(MICROS,true)) = {id};\n"));
            }
            Kind::Map(k, v) => s.push_str(&format!(
                "  {rep} group {name} (MAP) = {id} {{\n    repeated group key_value {{\n      required binary key (STRING) = {k};\n      optional binary value (STRING) = {v};\n    }}\n  }}\n"
            )),
        }
    }
    s.push('}');
    s
}

/// Values of one leaf column, with definition and repetition levels.
#[derive(Default)]
struct Leaf<T> {
    values: Vec<T>,
    def: Vec<i16>,
    rep: Vec<i16>,
}

impl<T> Leaf<T> {
    /// A top-level column: `max_def` is 0 (required) or 1 (optional).
    fn push(&mut self, v: Option<T>, required: bool) {
        match v {
            Some(v) => {
                self.values.push(v);
                self.def.push(i16::from(!required));
            }
            None => self.def.push(0),
        }
        self.rep.push(0);
    }
}

fn s(v: &Option<String>) -> Option<ByteArray> {
    v.as_deref().map(ByteArray::from)
}

/// Encodes rows as a Parquet file (one row group, Snappy).
pub fn parquet(rows: &[Row]) -> Result<Vec<u8>, String> {
    let schema = Arc::new(
        parquet::schema::parser::parse_message_type(&parquet_schema())
            .map_err(|e| format!("parquet schema: {e}"))?,
    );
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_created_by("flashscribe".into())
            .build(),
    );
    let mut w = SerializedFileWriter::new(Vec::new(), schema, props)
        .map_err(|e| format!("parquet: {e}"))?;
    let err = |e: parquet::errors::ParquetError| format!("parquet: {e}");
    let mut rg = w.next_row_group().map_err(err)?;
    // Leaves in schema order: a map has two (its key, then its value).
    let mut col = 0usize;
    while let Some(mut c) = rg.next_column().map_err(err)? {
        let (_, name, required, kind) = column_of_leaf(col);
        match kind {
            Kind::Str => {
                let mut l = Leaf::<ByteArray>::default();
                for r in rows {
                    l.push(str_value(r, name), required);
                }
                c.typed::<ByteArrayType>()
                    .write_batch(&l.values, Some(&l.def), Some(&l.rep))
                    .map_err(err)?;
            }
            Kind::Long | Kind::Time => {
                let mut l = Leaf::<i64>::default();
                for r in rows {
                    l.push(long_value(r, name), required);
                }
                c.typed::<Int64Type>()
                    .write_batch(&l.values, Some(&l.def), Some(&l.rep))
                    .map_err(err)?;
            }
            Kind::Bool => {
                let mut l = Leaf::<bool>::default();
                for r in rows {
                    l.push(bool_value(r, name), required);
                }
                c.typed::<BoolType>()
                    .write_batch(&l.values, Some(&l.def), Some(&l.rep))
                    .map_err(err)?;
            }
            Kind::Map(..) => {
                // Two leaves per map: the key (col even) then the value.
                let is_value = map_leaf_is_value(col);
                let mut l = Leaf::<ByteArray>::default();
                for r in rows {
                    let m = map_value(r, name);
                    if m.is_empty() {
                        // An empty map: defined to the map level only.
                        l.def.push(1);
                        l.rep.push(0);
                        continue;
                    }
                    for (i, (k, v)) in m.iter().enumerate() {
                        l.rep.push(i16::from(i > 0));
                        if is_value {
                            l.values.push(ByteArray::from(v.as_str()));
                            l.def.push(3);
                        } else {
                            l.values.push(ByteArray::from(k.as_str()));
                            l.def.push(2);
                        }
                    }
                }
                c.typed::<ByteArrayType>()
                    .write_batch(&l.values, Some(&l.def), Some(&l.rep))
                    .map_err(err)?;
            }
        }
        c.close().map_err(err)?;
        col += 1;
    }
    rg.close().map_err(err)?;
    w.into_inner().map_err(err)
}

/// The column a leaf (in schema order) belongs to.
fn column_of_leaf(leaf: usize) -> Column {
    let mut i = 0;
    for c in COLUMNS {
        let n = if matches!(c.3, Kind::Map(..)) { 2 } else { 1 };
        if leaf < i + n {
            return *c;
        }
        i += n;
    }
    // Callers never ask beyond the schema's leaves.
    COLUMNS[0]
}

/// Whether a map leaf is the value (else the key).
fn map_leaf_is_value(leaf: usize) -> bool {
    let mut i = 0;
    for c in COLUMNS {
        let n = if matches!(c.3, Kind::Map(..)) { 2 } else { 1 };
        if leaf < i + n {
            return leaf == i + 1;
        }
        i += n;
    }
    false
}

fn str_value(r: &Row, name: &str) -> Option<ByteArray> {
    match name {
        "bucket" => Some(ByteArray::from(r.bucket.as_str())),
        "key" => Some(ByteArray::from(r.key.as_str())),
        "version_id" => s(&r.version_id),
        "e_tag" => s(&r.e_tag),
        "content_type" => s(&r.content_type),
        "storage_class" => s(&r.storage_class),
        "encryption_status" => s(&r.encryption_status),
        "kms_key_arn" => s(&r.kms_key_arn),
        "object_lock_mode" => s(&r.object_lock_mode),
        "object_lock_legal_hold_status" => s(&r.object_lock_legal_hold_status),
        "replication_status" => s(&r.replication_status),
        _ => None,
    }
}

fn long_value(r: &Row, name: &str) -> Option<i64> {
    match name {
        "sequence_number" => Some(r.sequence_number),
        "size" => r.size,
        "last_modified_date" => Some(r.last_modified_us),
        "object_lock_retain_until_date" => r.object_lock_retain_until_us,
        _ => None,
    }
}

fn bool_value(r: &Row, name: &str) -> Option<bool> {
    match name {
        "is_latest" => Some(r.is_latest),
        "is_delete_marker" => Some(r.is_delete_marker),
        _ => None,
    }
}

fn map_value<'a>(r: &'a Row, name: &str) -> &'a [(String, String)] {
    match name {
        "user_metadata" => &r.user_metadata,
        "object_tags" => &r.object_tags,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parquet::file::reader::{FileReader, SerializedFileReader};

    fn row(key: &str, n: i64) -> Row {
        Row {
            bucket: "b".into(),
            key: key.into(),
            version_id: (n % 2 == 0).then(|| format!("v{n}")),
            sequence_number: n,
            is_latest: n == 0,
            size: Some(n * 10),
            last_modified_us: 1_700_000_000_000_000 + n,
            user_metadata: (0..n).map(|i| (format!("k{i}"), format!("v{i}"))).collect(),
            object_tags: if n == 1 {
                vec![("t".into(), "x".into())]
            } else {
                vec![]
            },
            ..Row::default()
        }
    }

    #[test]
    fn schemas_agree_on_field_ids() {
        let ice = iceberg_schema(0);
        let ids: Vec<i64> = ice["fields"]
            .as_array()
            .expect("fields")
            .iter()
            .map(|f| f["id"].as_i64().expect("id"))
            .collect();
        assert_eq!(ids.len(), COLUMNS.len());
        let max = COLUMNS
            .iter()
            .flat_map(|c| match c.3 {
                Kind::Map(k, v) => vec![c.0, k, v],
                _ => vec![c.0],
            })
            .max();
        assert_eq!(max, Some(LAST_COLUMN_ID));
        let p = parquet::schema::parser::parse_message_type(&parquet_schema()).expect("parse");
        assert_eq!(p.get_fields().len(), COLUMNS.len());
        for (f, c) in p.get_fields().iter().zip(COLUMNS) {
            assert_eq!(f.get_basic_info().id(), c.0, "{}", c.1);
        }
    }

    #[test]
    fn rows_round_trip_through_parquet() {
        let rows = vec![row("a", 0), row("a", 1), row("b", 2), row("c", 3)];
        let bytes = parquet(&rows).expect("write");
        let r = SerializedFileReader::new(bytes::Bytes::from(bytes)).expect("read");
        assert_eq!(r.metadata().file_metadata().num_rows(), 4);
        let got: Vec<String> = r
            .get_row_iter(None)
            .expect("rows")
            .map(|x| x.expect("row").to_string())
            .collect();
        assert!(got[0].contains("key: \"a\""), "{}", got[0]);
        assert!(got[0].contains("user_metadata: {}"), "{}", got[0]);
        assert!(got[1].contains("version_id: null"), "{}", got[1]);
        assert!(
            got[1].contains("object_tags: {\"t\" -> \"x\"}"),
            "{}",
            got[1]
        );
        assert!(
            got[3]
                .contains("user_metadata: {\"k0\" -> \"v0\", \"k1\" -> \"v1\", \"k2\" -> \"v2\"}"),
            "{}",
            got[3]
        );
        assert!(got[2].contains("size: 20"), "{}", got[2]);
        // An empty file is still a valid file.
        let empty = parquet(&[]).expect("empty");
        let r = SerializedFileReader::new(bytes::Bytes::from(empty)).expect("read");
        assert_eq!(r.metadata().file_metadata().num_rows(), 0);
    }
}
