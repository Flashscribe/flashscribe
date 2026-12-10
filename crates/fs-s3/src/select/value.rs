//! SQL values, a small order-preserving JSON reader/writer, and timestamps.

use std::cmp::Ordering;
use std::fmt::Write as _;

use super::SelectError;

/// A value during evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// An absent attribute (JSON) or column.
    Missing,
    /// SQL NULL.
    Null,
    /// Boolean.
    Bool(bool),
    /// Integer.
    Int(i64),
    /// Floating point (also DECIMAL).
    Float(f64),
    /// Text.
    Str(String),
    /// Timestamp.
    Ts(Ts),
    /// JSON array.
    List(Vec<Value>),
    /// JSON object, in document order.
    Obj(Vec<(String, Value)>),
}

/// A number extracted from a value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Num {
    Int(i64),
    Float(f64),
}

impl Num {
    pub fn f(self) -> f64 {
        match self {
            #[allow(clippy::cast_precision_loss)]
            Num::Int(i) => i as f64,
            Num::Float(f) => f,
        }
    }
    pub fn value(self) -> Value {
        match self {
            Num::Int(i) => Value::Int(i),
            Num::Float(f) => Value::Float(f),
        }
    }
}

/// Parses text as a number (CSV fields are text; S3 Select coerces them).
pub fn parse_num(s: &str) -> Option<Num> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(i) = t.parse::<i64>() {
        return Some(Num::Int(i));
    }
    let lower = t.to_ascii_lowercase();
    if lower.contains("inf") || lower.contains("nan") {
        return None;
    }
    t.parse::<f64>().ok().map(Num::Float)
}

impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null | Value::Missing)
    }

    /// The value as a number, coercing numeric text.
    pub fn num(&self) -> Option<Num> {
        match self {
            Value::Int(i) => Some(Num::Int(*i)),
            Value::Float(f) => Some(Num::Float(*f)),
            Value::Str(s) => parse_num(s),
            _ => None,
        }
    }

    /// Whether the value is a number type (not text).
    pub fn is_number(&self) -> bool {
        matches!(self, Value::Int(_) | Value::Float(_))
    }

    /// Text form (CSV output, string functions).
    pub fn text(&self) -> String {
        match self {
            Value::Missing | Value::Null => String::new(),
            Value::Bool(b) => b.to_string(),
            Value::Int(i) => i.to_string(),
            Value::Float(f) => fmt_float(*f),
            Value::Str(s) => s.clone(),
            Value::Ts(t) => t.iso(),
            Value::List(_) | Value::Obj(_) => {
                let mut s = String::new();
                write_json(self, &mut s);
                s
            }
        }
    }

    /// Value as a boolean, for WHERE and logic (`None`: NULL/unknown).
    pub fn truth(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Str(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Value::Str(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Missing => "MISSING",
            Value::Null => "NULL",
            Value::Bool(_) => "BOOL",
            Value::Int(_) => "INT",
            Value::Float(_) => "FLOAT",
            Value::Str(_) => "STRING",
            Value::Ts(_) => "TIMESTAMP",
            Value::List(_) => "LIST",
            Value::Obj(_) => "STRUCT",
        }
    }
}

pub fn fmt_float(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e15 {
        format!("{f:.0}")
    } else {
        format!("{f}")
    }
}

/// Compares two values: numbers numerically (numeric text included when
/// the other side is a number), text as text, timestamps as instants.
/// `None` when either side is NULL/MISSING or they are not comparable.
pub fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    if a.is_null() || b.is_null() {
        return None;
    }
    match (a, b) {
        (Value::Str(x), Value::Str(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Some(x.cmp(y)),
        (Value::Bool(x), Value::Str(_)) => b.truth().map(|y| x.cmp(&y)),
        (Value::Str(_), Value::Bool(y)) => a.truth().map(|x| x.cmp(y)),
        (Value::Ts(x), Value::Ts(y)) => Some(x.instant().cmp(&y.instant())),
        (Value::Ts(x), Value::Str(s)) => Ts::parse(s).map(|y| x.instant().cmp(&y.instant())),
        (Value::Str(s), Value::Ts(y)) => Ts::parse(s).map(|x| x.instant().cmp(&y.instant())),
        _ if a.is_number() || b.is_number() => {
            let (x, y) = (a.num()?, b.num()?);
            match (x, y) {
                (Num::Int(i), Num::Int(j)) => Some(i.cmp(&j)),
                _ => x.f().partial_cmp(&y.f()),
            }
        }
        (Value::List(x), Value::List(y)) => {
            if x.len() != y.len() {
                return None;
            }
            for (p, q) in x.iter().zip(y) {
                match compare(p, q)? {
                    Ordering::Equal => {}
                    o => return Some(o),
                }
            }
            Some(Ordering::Equal)
        }
        _ => None,
    }
}

// --- JSON -----------------------------------------------------------------

/// Parses one JSON value (objects keep their key order).
pub fn parse_json(text: &str) -> Result<Value, SelectError> {
    let mut p = JsonParser {
        s: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.err());
    }
    Ok(v)
}

struct JsonParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl JsonParser<'_> {
    fn err(&self) -> SelectError {
        SelectError::new(
            "InvalidJsonType",
            format!("The JSON input is not valid near byte {}.", self.i),
        )
    }
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }
    fn value(&mut self) -> Result<Value, SelectError> {
        self.depth += 1;
        if self.depth > 256 {
            return Err(self.err());
        }
        let v = match self.s.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut fields = Vec::new();
                self.ws();
                if !self.eat(b"}") {
                    loop {
                        self.ws();
                        let k = self.string()?;
                        self.ws();
                        if !self.eat(b":") {
                            return Err(self.err());
                        }
                        self.ws();
                        let v = self.value()?;
                        fields.push((k, v));
                        self.ws();
                        if self.eat(b",") {
                            continue;
                        }
                        if self.eat(b"}") {
                            break;
                        }
                        return Err(self.err());
                    }
                }
                Value::Obj(fields)
            }
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                self.ws();
                if !self.eat(b"]") {
                    loop {
                        self.ws();
                        items.push(self.value()?);
                        self.ws();
                        if self.eat(b",") {
                            continue;
                        }
                        if self.eat(b"]") {
                            break;
                        }
                        return Err(self.err());
                    }
                }
                Value::List(items)
            }
            Some(b'"') => Value::Str(self.string()?),
            Some(b't') if self.eat(b"true") => Value::Bool(true),
            Some(b'f') if self.eat(b"false") => Value::Bool(false),
            Some(b'n') if self.eat(b"null") => Value::Null,
            Some(c) if *c == b'-' || c.is_ascii_digit() => {
                let start = self.i;
                self.i += 1;
                while self.i < self.s.len()
                    && matches!(
                        self.s[self.i],
                        b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
                    )
                {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| self.err())?;
                if t.contains(['.', 'e', 'E']) {
                    Value::Float(t.parse().map_err(|_| self.err())?)
                } else {
                    match t.parse::<i64>() {
                        Ok(i) => Value::Int(i),
                        Err(_) => Value::Float(t.parse().map_err(|_| self.err())?),
                    }
                }
            }
            _ => return Err(self.err()),
        };
        self.depth -= 1;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, SelectError> {
        if !self.eat(b"\"") {
            return Err(self.err());
        }
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(&c) = self.s.get(self.i) else {
                return Err(self.err());
            };
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let Some(&e) = self.s.get(self.i) else {
                        return Err(self.err());
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) && self.eat(b"\\u") {
                                let lo = self.hex4()?;
                                cp = 0x10000
                                    + ((cp - 0xD800) << 10)
                                    + (lo.wrapping_sub(0xDC00) & 0x3FF);
                            }
                            let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                            let mut b = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                        }
                        _ => return Err(self.err()),
                    }
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out)
            .map_err(|_| SelectError::new("InvalidTextEncoding", "The input is not valid UTF-8."))
    }
    fn hex4(&mut self) -> Result<u32, SelectError> {
        let h = self.s.get(self.i..self.i + 4).ok_or_else(|| self.err())?;
        let v = std::str::from_utf8(h)
            .ok()
            .and_then(|t| u32::from_str_radix(t, 16).ok())
            .ok_or_else(|| self.err())?;
        self.i += 4;
        Ok(v)
    }
}

/// Writes a value as JSON.
pub fn write_json(v: &Value, out: &mut String) {
    match v {
        Value::Missing | Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(i) => {
            let _ = write!(out, "{i}");
        }
        Value::Float(f) if f.is_finite() => out.push_str(&fmt_float(*f)),
        Value::Float(_) => out.push_str("null"),
        Value::Str(s) => json_str(s, out),
        Value::Ts(t) => json_str(&t.iso(), out),
        Value::List(items) => {
            out.push('[');
            for (i, x) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(x, out);
            }
            out.push(']');
        }
        Value::Obj(fields) => {
            out.push('{');
            let mut first = true;
            for (k, x) in fields {
                if matches!(x, Value::Missing) {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                json_str(k, out);
                out.push(':');
                write_json(x, out);
            }
            out.push('}');
        }
    }
}

fn json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// --- Timestamps -------------------------------------------------------------

/// A timestamp: a local date-time with its UTC offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ts {
    /// Local date.
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub nanos: u32,
    /// Offset from UTC, in minutes.
    pub offset: i32,
    /// How precise the literal was (for output): 0 year, 1 month, 2 day,
    /// 3 minute, 4 second, 5 fraction.
    pub precision: u8,
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day count since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

impl Ts {
    /// Seconds since the epoch (UTC) and nanoseconds.
    pub fn instant(&self) -> (i64, u32) {
        let days = days_from_civil(self.year, self.month, self.day);
        let local = days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second);
        (local - i64::from(self.offset) * 60, self.nanos)
    }

    /// The same instant at `offset`.
    pub fn from_instant(secs: i64, nanos: u32, offset: i32, precision: u8) -> Self {
        let local = secs + i64::from(offset) * 60;
        let days = local.div_euclid(86_400);
        let rem = local.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let rem = u32::try_from(rem).unwrap_or(0);
        Ts {
            year,
            month,
            day,
            hour: rem / 3600,
            minute: rem / 60 % 60,
            second: rem % 60,
            nanos,
            offset,
            precision,
        }
    }

    /// The current time (UTC).
    pub fn now(unix_nanos: u128) -> Self {
        let secs = i64::try_from(unix_nanos / 1_000_000_000).unwrap_or(0);
        let nanos = u32::try_from(unix_nanos % 1_000_000_000).unwrap_or(0);
        Self::from_instant(secs, nanos, 0, 5)
    }

    /// Parses the S3 Select timestamp forms: `YYYY[T]`, `YYYY-MM[T]`,
    /// `YYYY-MM-DD[T]`, `YYYY-MM-DDThh:mm[:ss[.f]]TZD` (TZD `Z` or
    /// `±hh:mm`; omitted means UTC). A space may replace the `T`.
    pub fn parse(s: &str) -> Option<Ts> {
        let s = s.trim();
        let b = s.as_bytes();
        let mut i = 0;
        let num = |i: &mut usize, n: usize| -> Option<u32> {
            let t = s.get(*i..*i + n)?;
            if !t.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            *i += n;
            t.parse().ok()
        };
        let year = i64::from(num(&mut i, 4)?);
        let mut ts = Ts {
            year,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            nanos: 0,
            offset: 0,
            precision: 0,
        };
        let end = |i: usize| i == b.len() || (i + 1 == b.len() && matches!(b[i], b'T' | b't'));
        if end(i) {
            return Some(ts);
        }
        if b.get(i) != Some(&b'-') {
            return None;
        }
        i += 1;
        ts.month = num(&mut i, 2)?;
        ts.precision = 1;
        if !(1..=12).contains(&ts.month) {
            return None;
        }
        if end(i) {
            return Some(ts);
        }
        if b.get(i) != Some(&b'-') {
            return None;
        }
        i += 1;
        ts.day = num(&mut i, 2)?;
        ts.precision = 2;
        if ts.day < 1 || ts.day > days_in_month(ts.year, ts.month) {
            return None;
        }
        if end(i) {
            return Some(ts);
        }
        if !matches!(b.get(i), Some(b'T' | b't' | b' ')) {
            return None;
        }
        i += 1;
        ts.hour = num(&mut i, 2)?;
        if b.get(i) != Some(&b':') {
            return None;
        }
        i += 1;
        ts.minute = num(&mut i, 2)?;
        ts.precision = 3;
        if b.get(i) == Some(&b':') {
            i += 1;
            ts.second = num(&mut i, 2)?;
            ts.precision = 4;
            if b.get(i) == Some(&b'.') {
                i += 1;
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let frac = &s[start..i];
                if frac.is_empty() || frac.len() > 9 {
                    return None;
                }
                ts.nanos = format!("{frac:0<9}").parse().ok()?;
                ts.precision = 5;
            }
        }
        if ts.hour > 23 || ts.minute > 59 || ts.second > 59 {
            return None;
        }
        match b.get(i) {
            None => {}
            Some(b'Z' | b'z') => i += 1,
            Some(&c @ (b'+' | b'-')) => {
                i += 1;
                let h = num(&mut i, 2)?;
                if b.get(i) == Some(&b':') {
                    i += 1;
                }
                let m = if i < b.len() { num(&mut i, 2)? } else { 0 };
                let off = i32::try_from(h * 60 + m).ok()?;
                ts.offset = if c == b'-' { -off } else { off };
            }
            _ => return None,
        }
        if i != b.len() {
            return None;
        }
        Some(ts)
    }

    /// ISO 8601 output, as precise as the value.
    pub fn iso(&self) -> String {
        let mut s = format!("{:04}", self.year);
        if self.precision == 0 {
            s.push('T');
            return s;
        }
        let _ = write!(s, "-{:02}", self.month);
        if self.precision == 1 {
            s.push('T');
            return s;
        }
        let _ = write!(s, "-{:02}", self.day);
        if self.precision == 2 {
            s.push('T');
            return s;
        }
        let _ = write!(s, "T{:02}:{:02}", self.hour, self.minute);
        if self.precision >= 4 {
            let _ = write!(s, ":{:02}", self.second);
        }
        if self.precision >= 5 && self.nanos > 0 {
            let f = format!("{:09}", self.nanos);
            let _ = write!(s, ".{}", f.trim_end_matches('0'));
        }
        s.push_str(&offset_text(self.offset, true, true));
        s
    }
}

/// `Z` (if `z` and zero) or `±hh:mm` / `±hhmm`.
pub fn offset_text(offset: i32, z: bool, colon: bool) -> String {
    if offset == 0 && z {
        return "Z".into();
    }
    let sign = if offset < 0 { '-' } else { '+' };
    let a = offset.unsigned_abs();
    if colon {
        format!("{sign}{:02}:{:02}", a / 60, a % 60)
    } else {
        format!("{sign}{:02}{:02}", a / 60, a % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip_keeps_order() {
        let v = parse_json(r#"{"b": 1, "a": [true, null, 2.5, "x\"yé"], "c": {}}"#).expect("json");
        let mut s = String::new();
        write_json(&v, &mut s);
        assert_eq!(s, r#"{"b":1,"a":[true,null,2.5,"x\"yé"],"c":{}}"#);
        assert!(parse_json("{").is_err());
        assert!(parse_json("[1,]").is_err());
    }

    #[test]
    fn timestamps() {
        let t = Ts::parse("2007-04-05T14:30:20.5-05:30").expect("ts");
        assert_eq!(
            (t.year, t.month, t.day, t.hour, t.offset),
            (2007, 4, 5, 14, -330)
        );
        assert_eq!(t.iso(), "2007-04-05T14:30:20.5-05:30");
        let u = Ts::from_instant(t.instant().0, t.instant().1, 0, 5);
        assert_eq!((u.hour, u.minute, u.day), (20, 0, 5));
        assert_eq!(Ts::parse("2010T").expect("y").iso(), "2010T");
        assert_eq!(Ts::parse("2010-02-03").expect("d").iso(), "2010-02-03T");
        assert!(Ts::parse("2010-02-30").is_none());
        assert!(Ts::parse("nope").is_none());
        for d in [-1_000_000i64, -1, 0, 59, 10_957, 2_932_896] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
    }

    #[test]
    fn comparisons_coerce_numeric_text() {
        assert_eq!(
            compare(&Value::Str("10".into()), &Value::Int(9)),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare(&Value::Str("10".into()), &Value::Str("9".into())),
            Some(Ordering::Less)
        );
        assert_eq!(compare(&Value::Null, &Value::Int(1)), None);
        assert_eq!(fmt_float(3.0), "3");
        assert_eq!(fmt_float(2.5), "2.5");
    }
}
