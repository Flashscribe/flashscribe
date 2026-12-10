//! Search segments: the chunks and vectors of a set of objects, as a
//! Parquet file.
//!
//! The indexer writes one segment per pass, holding the objects that
//! changed: for each key, its current version's chunks (text, byte range,
//! vector), or one row with chunk `-1` when the key has nothing to index
//! any more (deleted, a delete marker, or no text). A later segment's rows
//! for a key replace every earlier one's. Being Parquet, a bucket's search
//! data can be read with DuckDB or Spark like its metadata table.

use std::sync::Arc;

use parquet::basic::Compression;
use parquet::data_type::{ByteArray, ByteArrayType, FloatType, Int32Type, Int64Type};
use parquet::file::properties::WriterProperties;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::file::writer::SerializedFileWriter;
use parquet::record::{Field, RowAccessor};

use crate::graph::Edge;

/// One indexed object: its current version's chunks (none: the key has
/// nothing to index).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Doc {
    /// Object key.
    pub key: String,
    /// Version indexed (empty when there is none).
    pub version_id: String,
    /// The version's ETag.
    pub etag: String,
    /// The format the text came from ([`crate::extract::Kind::name`]).
    pub kind: String,
    /// Chunks, in order.
    pub chunks: Vec<DocChunk>,
    /// The graph edges this version produced ([`crate::graph`]), stored in
    /// the segment's companion edge file.
    pub edges: Vec<Edge>,
}

/// A chunk of an indexed object.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DocChunk {
    /// First byte of the chunk in the extracted text.
    pub start: u64,
    /// End (exclusive).
    pub end: u64,
    /// The chunk's text.
    pub text: String,
    /// Its embedding.
    pub vector: Vec<f32>,
}

const SCHEMA: &str = "message segment {
  required binary key (STRING) = 1;
  required binary version_id (STRING) = 2;
  required binary etag (STRING) = 3;
  required binary kind (STRING) = 4;
  required int32 chunk = 5;
  required int64 start = 6;
  required int64 end = 7;
  optional binary text (STRING) = 8;
  optional group vector (LIST) = 9 {
    repeated group list {
      required float element = 10;
    }
  }
}";

/// The Iceberg schema of segment files (for the catalog).
pub fn iceberg_schema(schema_id: i32) -> serde_json::Value {
    let f = |id: i32, name: &str, required: bool, ty: serde_json::Value| serde_json::json!({"id": id, "name": name, "required": required, "type": ty});
    serde_json::json!({
        "type": "struct",
        "schema-id": schema_id,
        "fields": [
            f(1, "key", true, "string".into()),
            f(2, "version_id", true, "string".into()),
            f(3, "etag", true, "string".into()),
            f(4, "kind", true, "string".into()),
            f(5, "chunk", true, "int".into()),
            f(6, "start", true, "long".into()),
            f(7, "end", true, "long".into()),
            f(8, "text", false, "string".into()),
            f(9, "vector", false, serde_json::json!({
                "type": "list", "element-id": 10, "element": "float", "element-required": true
            })),
        ],
    })
}

/// One Parquet row.
struct Row<'a> {
    doc: &'a Doc,
    chunk: Option<(i32, &'a DocChunk)>,
}

fn rows(docs: &[Doc]) -> Vec<Row<'_>> {
    let mut out = Vec::new();
    for d in docs {
        if d.chunks.is_empty() {
            out.push(Row {
                doc: d,
                chunk: None,
            });
        }
        for (i, c) in d.chunks.iter().enumerate() {
            out.push(Row {
                doc: d,
                chunk: Some((i as i32, c)),
            });
        }
    }
    out
}

/// Encodes documents as a segment (one row group, Snappy).
pub fn encode(docs: &[Doc]) -> Result<Vec<u8>, String> {
    let err = |e: parquet::errors::ParquetError| format!("parquet: {e}");
    let schema = Arc::new(parquet::schema::parser::parse_message_type(SCHEMA).map_err(err)?);
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_created_by("flashscribe".into())
            .build(),
    );
    let mut w = SerializedFileWriter::new(Vec::new(), schema, props).map_err(err)?;
    let rows = rows(docs);
    let mut rg = w.next_row_group().map_err(err)?;
    let mut col = 0;
    while let Some(mut c) = rg.next_column().map_err(err)? {
        match col {
            0..=3 => {
                let v: Vec<ByteArray> = rows
                    .iter()
                    .map(|r| {
                        ByteArray::from(match col {
                            0 => r.doc.key.as_str(),
                            1 => r.doc.version_id.as_str(),
                            2 => r.doc.etag.as_str(),
                            _ => r.doc.kind.as_str(),
                        })
                    })
                    .collect();
                c.typed::<ByteArrayType>()
                    .write_batch(&v, None, None)
                    .map_err(err)?;
            }
            4 => {
                let v: Vec<i32> = rows.iter().map(|r| r.chunk.map_or(-1, |c| c.0)).collect();
                c.typed::<Int32Type>()
                    .write_batch(&v, None, None)
                    .map_err(err)?;
            }
            5 | 6 => {
                let v: Vec<i64> = rows
                    .iter()
                    .map(|r| {
                        r.chunk
                            .map_or(0, |(_, c)| (if col == 5 { c.start } else { c.end }) as i64)
                    })
                    .collect();
                c.typed::<Int64Type>()
                    .write_batch(&v, None, None)
                    .map_err(err)?;
            }
            7 => {
                let mut values = Vec::new();
                let mut def = Vec::new();
                for r in &rows {
                    match r.chunk {
                        Some((_, c)) => {
                            values.push(ByteArray::from(c.text.as_str()));
                            def.push(1);
                        }
                        None => def.push(0),
                    }
                }
                c.typed::<ByteArrayType>()
                    .write_batch(&values, Some(&def), None)
                    .map_err(err)?;
            }
            _ => {
                let (mut values, mut def, mut rep) = (Vec::new(), Vec::new(), Vec::new());
                for r in &rows {
                    match r.chunk {
                        None => {
                            def.push(0);
                            rep.push(0);
                        }
                        Some((_, c)) if c.vector.is_empty() => {
                            def.push(1);
                            rep.push(0);
                        }
                        Some((_, c)) => {
                            for (i, x) in c.vector.iter().enumerate() {
                                values.push(*x);
                                def.push(2);
                                rep.push(i16::from(i > 0));
                            }
                        }
                    }
                }
                c.typed::<FloatType>()
                    .write_batch(&values, Some(&def), Some(&rep))
                    .map_err(err)?;
            }
        }
        c.close().map_err(err)?;
        col += 1;
    }
    rg.close().map_err(err)?;
    w.into_inner().map_err(err)
}

/// Decodes a segment into its documents, in file order.
pub fn decode(data: Vec<u8>) -> Result<Vec<Doc>, String> {
    let err = |e: parquet::errors::ParquetError| format!("parquet: {e}");
    let reader = SerializedFileReader::new(bytes::Bytes::from(data)).map_err(err)?;
    let mut docs: Vec<Doc> = Vec::new();
    for row in reader.get_row_iter(None).map_err(err)? {
        let row = row.map_err(err)?;
        let key = row.get_string(0).map_err(err)?;
        let chunk = row.get_int(4).map_err(err)?;
        let same = docs.last().is_some_and(|d| &d.key == key) && chunk > 0;
        if !same {
            docs.push(Doc {
                key: key.clone(),
                version_id: row.get_string(1).map_err(err)?.clone(),
                etag: row.get_string(2).map_err(err)?.clone(),
                kind: row.get_string(3).map_err(err)?.clone(),
                chunks: Vec::new(),
                edges: Vec::new(),
            });
        }
        if chunk < 0 {
            continue;
        }
        let text = row.get_string(7).cloned().unwrap_or_default();
        let mut vector = Vec::new();
        if let Ok(list) = row.get_list(8) {
            for f in list.elements() {
                if let Field::Float(x) = f {
                    vector.push(*x);
                }
            }
        }
        let d = docs.last_mut().ok_or("segment row without a document")?;
        d.chunks.push(DocChunk {
            start: row.get_long(5).map_err(err)? as u64,
            end: row.get_long(6).map_err(err)? as u64,
            text,
            vector,
        });
    }
    Ok(docs)
}

const EDGE_SCHEMA: &str = "message edges {
  required binary owner (STRING) = 1;
  required binary src (STRING) = 2;
  required binary dst (STRING) = 3;
  required binary kind (STRING) = 4;
  required float weight = 5;
  required binary provenance (STRING) = 6;
}";

/// The companion edge file of a segment (`seg-N.parquet` →
/// `seg-N.edges.parquet`).
pub fn edges_name(segment: &str) -> String {
    match segment.strip_suffix(".parquet") {
        Some(s) => format!("{s}.edges.parquet"),
        None => format!("{segment}.edges"),
    }
}

/// The Iceberg schema of edge files.
pub fn edges_iceberg_schema(schema_id: i32) -> serde_json::Value {
    let f = |id: i32, name: &str, ty: &str| serde_json::json!({"id": id, "name": name, "required": true, "type": ty});
    serde_json::json!({
        "type": "struct",
        "schema-id": schema_id,
        "fields": [
            f(1, "owner", "string"), f(2, "src", "string"), f(3, "dst", "string"),
            f(4, "kind", "string"), f(5, "weight", "float"), f(6, "provenance", "string"),
        ],
    })
}

/// Encodes the documents' edges as an edge file: one row per edge, owned
/// by the document's key, and a row with an empty `src` for a document
/// with none (so that it replaces the key's earlier edges when read alone).
pub fn encode_edges(docs: &[Doc]) -> Result<Vec<u8>, String> {
    let err = |e: parquet::errors::ParquetError| format!("parquet: {e}");
    let schema = Arc::new(parquet::schema::parser::parse_message_type(EDGE_SCHEMA).map_err(err)?);
    let props = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_created_by("flashscribe".into())
            .build(),
    );
    let empty = Edge::default();
    let rows: Vec<(&str, &Edge)> = docs
        .iter()
        .flat_map(|d| {
            let list: Vec<(&str, &Edge)> = if d.edges.is_empty() {
                vec![(d.key.as_str(), &empty)]
            } else {
                d.edges.iter().map(|e| (d.key.as_str(), e)).collect()
            };
            list
        })
        .collect();
    let mut w = SerializedFileWriter::new(Vec::new(), schema, props).map_err(err)?;
    let mut rg = w.next_row_group().map_err(err)?;
    let mut col = 0;
    while let Some(mut c) = rg.next_column().map_err(err)? {
        if col == 4 {
            let v: Vec<f32> = rows.iter().map(|(_, e)| e.weight).collect();
            c.typed::<FloatType>()
                .write_batch(&v, None, None)
                .map_err(err)?;
        } else {
            let v: Vec<ByteArray> = rows
                .iter()
                .map(|(o, e)| {
                    ByteArray::from(match col {
                        0 => *o,
                        1 => e.src.as_str(),
                        2 => e.dst.as_str(),
                        3 => e.kind.as_str(),
                        _ => e.provenance.as_str(),
                    })
                })
                .collect();
            c.typed::<ByteArrayType>()
                .write_batch(&v, None, None)
                .map_err(err)?;
        }
        c.close().map_err(err)?;
        col += 1;
    }
    rg.close().map_err(err)?;
    w.into_inner().map_err(err)
}

/// Decodes an edge file and gives each document its edges.
pub fn attach_edges(docs: &mut [Doc], data: Vec<u8>) -> Result<(), String> {
    let err = |e: parquet::errors::ParquetError| format!("parquet: {e}");
    let reader = SerializedFileReader::new(bytes::Bytes::from(data)).map_err(err)?;
    let mut by_key: std::collections::HashMap<String, Vec<Edge>> = std::collections::HashMap::new();
    for row in reader.get_row_iter(None).map_err(err)? {
        let row = row.map_err(err)?;
        let owner = row.get_string(0).map_err(err)?.clone();
        let list = by_key.entry(owner).or_default();
        let src = row.get_string(1).map_err(err)?;
        if src.is_empty() {
            continue;
        }
        list.push(Edge {
            src: src.clone(),
            dst: row.get_string(2).map_err(err)?.clone(),
            kind: row.get_string(3).map_err(err)?.clone(),
            weight: row.get_float(4).map_err(err)?,
            provenance: row.get_string(5).map_err(err)?.clone(),
        });
    }
    for d in docs {
        if let Some(e) = by_key.remove(&d.key) {
            d.edges = e;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_round_trip() {
        let docs = vec![
            Doc {
                key: "a.txt".into(),
                version_id: "v1".into(),
                etag: "e1".into(),
                kind: "text".into(),
                chunks: vec![
                    DocChunk {
                        start: 0,
                        end: 5,
                        text: "hello".into(),
                        vector: vec![0.5, -0.25, 1.0],
                    },
                    DocChunk {
                        start: 3,
                        end: 9,
                        text: "lo you".into(),
                        vector: vec![],
                    },
                ],
                edges: vec![Edge {
                    src: "o:a.txt".into(),
                    dst: "o:b".into(),
                    kind: "references".into(),
                    weight: 1.0,
                    provenance: "content".into(),
                }],
            },
            Doc {
                key: "gone".into(),
                ..Doc::default()
            },
            Doc {
                key: "b".into(),
                version_id: "v2".into(),
                etag: "e2".into(),
                kind: "pdf".into(),
                chunks: vec![DocChunk {
                    start: 0,
                    end: 2,
                    text: "hi".into(),
                    vector: vec![1.0; 3],
                }],
                edges: vec![],
            },
        ];
        let bytes = encode(&docs).expect("encode");
        let mut back = decode(bytes).expect("decode");
        attach_edges(&mut back, encode_edges(&docs).expect("edges")).expect("attach");
        assert_eq!(back, docs);
        assert!(
            decode(encode(&[]).expect("empty"))
                .expect("decode")
                .is_empty()
        );
    }
}
