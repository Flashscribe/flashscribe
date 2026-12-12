//! Avro object container files (Avro 1.11 specification), write only: the
//! format of Iceberg manifests and manifest lists.
//!
//! A file is the magic `Obj\x01`, a metadata map (the schema as JSON, the
//! codec, and any extra keys), a 16-byte sync marker, then blocks of
//! records, each followed by the marker. Values are written in the binary
//! encoding: zig-zag varints for `int` and `long`, length-prefixed `bytes`
//! and `string`, one byte for `boolean`, the branch index before a union's
//! value, record fields in order, and arrays and maps in counted blocks
//! ending with a zero count.

/// A value to encode, shaped like its schema.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `boolean`.
    Bool(bool),
    /// `int`.
    Int(i32),
    /// `long`.
    Long(i64),
    /// `string`.
    Str(String),
    /// `bytes` (or `fixed`, written without a length when `Fixed`).
    Bytes(Vec<u8>),
    /// A record's fields, in schema order.
    Record(Vec<Value>),
    /// A union: the index of the branch, then its value.
    Union(u32, Box<Value>),
    /// An array.
    Array(Vec<Value>),
    /// A map with string keys.
    Map(Vec<(String, Value)>),
}

impl Value {
    /// `["null", T]` with `Some`.
    pub fn some(v: Value) -> Self {
        Self::Union(1, Box::new(v))
    }

    /// `["null", T]` with `None`.
    pub fn none() -> Self {
        Self::Union(0, Box::new(Value::Null))
    }

    /// `["null", T]` from an option.
    pub fn opt(v: Option<Value>) -> Self {
        v.map_or_else(Self::none, Self::some)
    }
}

/// Appends a `long`.
pub fn put_long(out: &mut Vec<u8>, v: i64) {
    let mut z = ((v << 1) ^ (v >> 63)) as u64;
    loop {
        let b = (z & 0x7f) as u8;
        z >>= 7;
        if z == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_long(out, b.len() as i64);
    out.extend_from_slice(b);
}

/// Appends a value in the binary encoding.
pub fn encode(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => {}
        Value::Bool(b) => out.push(u8::from(*b)),
        Value::Int(i) => put_long(out, i64::from(*i)),
        Value::Long(l) => put_long(out, *l),
        Value::Str(s) => put_bytes(out, s.as_bytes()),
        Value::Bytes(b) => put_bytes(out, b),
        Value::Record(fields) => fields.iter().for_each(|f| encode(out, f)),
        Value::Union(i, v) => {
            put_long(out, i64::from(*i));
            encode(out, v);
        }
        Value::Array(items) => {
            if !items.is_empty() {
                put_long(out, items.len() as i64);
                items.iter().for_each(|i| encode(out, i));
            }
            put_long(out, 0);
        }
        Value::Map(entries) => {
            if !entries.is_empty() {
                put_long(out, entries.len() as i64);
                for (k, v) in entries {
                    put_bytes(out, k.as_bytes());
                    encode(out, v);
                }
            }
            put_long(out, 0);
        }
    }
}

/// An object container file holding `records` of `schema` (JSON), with
/// extra metadata keys, in one uncompressed block. `sync` is the 16-byte
/// marker (any value unlikely to occur in the data).
pub fn container(
    schema: &str,
    meta: &[(&str, &str)],
    records: &[Value],
    sync: [u8; 16],
) -> Vec<u8> {
    let mut out = b"Obj\x01".to_vec();
    let mut entries: Vec<(String, Value)> = vec![
        (
            "avro.schema".into(),
            Value::Bytes(schema.as_bytes().to_vec()),
        ),
        ("avro.codec".into(), Value::Bytes(b"null".to_vec())),
    ];
    entries.extend(
        meta.iter()
            .map(|(k, v)| ((*k).to_string(), Value::Bytes(v.as_bytes().to_vec()))),
    );
    encode(&mut out, &Value::Map(entries));
    out.extend_from_slice(&sync);
    if !records.is_empty() {
        let mut block = Vec::new();
        records.iter().for_each(|r| encode(&mut block, r));
        put_long(&mut out, records.len() as i64);
        put_long(&mut out, block.len() as i64);
        out.extend_from_slice(&block);
        out.extend_from_slice(&sync);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longs_are_zigzag_varints() {
        // The specification's examples.
        for (v, want) in [
            (0i64, vec![0x00u8]),
            (-1, vec![0x01]),
            (1, vec![0x02]),
            (-2, vec![0x03]),
            (2, vec![0x04]),
            (-64, vec![0x7f]),
            (64, vec![0x80, 0x01]),
        ] {
            let mut out = Vec::new();
            put_long(&mut out, v);
            assert_eq!(out, want, "{v}");
        }
        let mut out = Vec::new();
        put_long(&mut out, i64::MIN);
        assert_eq!(out.len(), 10);
    }

    #[test]
    fn values_encode_as_the_specification_says() {
        let mut out = Vec::new();
        encode(
            &mut out,
            &Value::Record(vec![
                Value::Str("foo".into()),
                Value::some(Value::Long(2)),
                Value::none(),
                Value::Array(vec![Value::Int(3), Value::Int(27)]),
                Value::Map(vec![]),
                Value::Bool(true),
            ]),
        );
        assert_eq!(out, vec![6, b'f', b'o', b'o', 2, 4, 0, 4, 6, 54, 0, 0, 1]);
    }

    #[test]
    fn a_container_has_header_marker_and_one_block() {
        let sync = [7u8; 16];
        let f = container(
            r#""long""#,
            &[("k", "v")],
            &[Value::Long(1), Value::Long(2)],
            sync,
        );
        assert!(f.starts_with(b"Obj\x01"));
        // Ends with: count 2, size 2, the two longs, the marker.
        let tail = &f[f.len() - 20..];
        assert_eq!(&tail[..4], &[4, 4, 2, 4]);
        assert_eq!(&tail[4..], &sync);
        // An empty file is the header alone.
        let e = container(r#""long""#, &[], &[], sync);
        assert_eq!(&e[e.len() - 16..], &sync);
    }
}
