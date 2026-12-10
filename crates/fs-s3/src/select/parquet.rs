//! Parquet input for S3 Select.
//!
//! A Parquet file is read from its end (the footer holds the schema and
//! where each column chunk is), so the object is collected first and
//! decoded once complete. Each record becomes an object of its columns, the
//! shape JSON records have, so paths (`s.a.b`), WHERE, projections and
//! aggregates work as they do for JSON.

use bytes::Bytes;
use parquet::errors::ParquetError;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::record::{Field, Row};

use super::SelectError;
use super::value::{Ts, Value};

/// The largest Parquet object a select reads (it is held in memory).
pub const MAX_BYTES: usize = 256 << 20;

fn parse_error(e: ParquetError) -> SelectError {
    SelectError::new(
        "ParquetParsingError",
        format!("Error parsing Parquet input: {e}"),
    )
}

/// The error for an object over [`MAX_BYTES`].
pub fn too_large() -> SelectError {
    SelectError::new(
        "ObjectTooLarge",
        format!(
            "Parquet objects over {} MiB are not supported by S3 Select.",
            MAX_BYTES >> 20
        ),
    )
}

/// Decodes `data` and calls `each` with every record, in order, until it
/// returns `true`.
pub fn for_each_record(
    data: Vec<u8>,
    mut each: impl FnMut(Value) -> Result<bool, SelectError>,
) -> Result<(), SelectError> {
    let reader = SerializedFileReader::new(Bytes::from(data)).map_err(parse_error)?;
    for row in reader.get_row_iter(None).map_err(parse_error)? {
        if each(group(&row.map_err(parse_error)?))? {
            break;
        }
    }
    Ok(())
}

fn group(row: &Row) -> Value {
    Value::Obj(
        row.get_column_iter()
            .map(|(name, f)| (name.clone(), field(f)))
            .collect(),
    )
}

/// UTC, at the precision the value has (whole seconds or a fraction).
fn instant(secs: i64, nanos: u32) -> Value {
    Value::Ts(Ts::from_instant(
        secs,
        nanos,
        0,
        if nanos == 0 { 4 } else { 5 },
    ))
}

fn field(f: &Field) -> Value {
    match f {
        Field::Null => Value::Null,
        Field::Bool(b) => Value::Bool(*b),
        Field::Byte(v) => Value::Int(i64::from(*v)),
        Field::Short(v) => Value::Int(i64::from(*v)),
        Field::Int(v) => Value::Int(i64::from(*v)),
        Field::Long(v) => Value::Int(*v),
        Field::UByte(v) => Value::Int(i64::from(*v)),
        Field::UShort(v) => Value::Int(i64::from(*v)),
        Field::UInt(v) => Value::Int(i64::from(*v)),
        Field::ULong(v) => i64::try_from(*v).map_or(Value::Float(*v as f64), Value::Int),
        Field::Float16(v) => Value::Float(f64::from(v.to_f32())),
        Field::Float(v) => Value::Float(f64::from(*v)),
        Field::Double(v) => Value::Float(*v),
        Field::Decimal(d) => {
            // Big-endian two's complement, then scaled.
            let bytes = d.data();
            let mut n: i128 = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                -1
            } else {
                0
            };
            for &b in bytes {
                n = (n << 8) | i128::from(b);
            }
            Value::Float(n as f64 / 10f64.powi(d.scale()))
        }
        Field::Str(s) => Value::Str(s.clone()),
        Field::Bytes(b) => Value::Str(String::from_utf8_lossy(b.data()).into_owned()),
        Field::Date(days) => Value::Ts(Ts::from_instant(i64::from(*days) * 86_400, 0, 0, 2)),
        // A time of day has no date: its count, as the file stores it.
        Field::TimeMillis(v) => Value::Int(i64::from(*v)),
        Field::TimeMicros(v) => Value::Int(*v),
        Field::TimestampMillis(ms) => instant(
            ms.div_euclid(1_000),
            (ms.rem_euclid(1_000) * 1_000_000) as u32,
        ),
        Field::TimestampMicros(us) => instant(
            us.div_euclid(1_000_000),
            (us.rem_euclid(1_000_000) * 1_000) as u32,
        ),
        Field::Group(row) => group(row),
        Field::ListInternal(list) => Value::List(list.elements().iter().map(field).collect()),
        Field::MapInternal(map) => Value::Obj(
            map.entries()
                .iter()
                .map(|(k, v)| {
                    let key = match k {
                        Field::Str(s) => s.clone(),
                        other => other.to_string(),
                    };
                    (key, field(v))
                })
                .collect(),
        ),
    }
}
