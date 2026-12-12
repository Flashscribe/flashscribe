//! S3 Select (`SelectObjectContent`): SQL over CSV, JSON and Parquet objects.
//!
//! The request names an input format (CSV or JSON, optionally GZIP, or
//! Parquet), an
//! output format (CSV or JSON) and a query in the S3 Select SQL dialect.
//! [`Runner`] is fed the object's plaintext as it streams and produces the
//! binary event stream of the response (`Records`, `Progress`, `Stats`,
//! `End`, or an error message).
//!
//! Parquet input is collected and decoded once complete (see [`parquet`]).

pub mod eval;
pub mod event;
pub mod input;
pub mod parquet;
pub mod sql;
pub mod value;

use std::io::Write as _;
use std::sync::Arc;

use crate::config;
use crate::error::S3Error;

use eval::{AggState, Ctx, Row, navigate};
use input::{CsvIn, CsvReader, Header, JsonReader};
use sql::{Query, Step};
use value::{Ts, Value, write_json};

/// An S3 Select failure (a code from the S3 Select error list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectError {
    pub code: &'static str,
    pub message: String,
}

impl SelectError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
    pub fn parse(message: impl Into<String>) -> Self {
        Self::new("ParseInvalidQuery", message)
    }
    pub fn s3(&self) -> S3Error {
        S3Error {
            status: 400,
            code: self.code,
            message: self.message.clone(),
            headers: Vec::new(),
        }
    }
}

impl std::fmt::Display for SelectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// The input format.
#[derive(Debug, Clone)]
pub enum InputFormat {
    Csv(CsvIn),
    /// `true` for `LINES`, `false` for `DOCUMENT`.
    Json(bool),
    Parquet,
}

/// The output format.
#[derive(Debug, Clone)]
pub enum OutputFormat {
    Csv {
        field_delim: String,
        record_delim: String,
        quote: char,
        escape: char,
        always: bool,
    },
    Json {
        record_delim: String,
    },
}

/// A parsed `SelectObjectContentRequest`.
#[derive(Debug, Clone)]
pub struct Request {
    pub query: Query,
    pub input: InputFormat,
    pub gzip: bool,
    pub output: OutputFormat,
    pub progress: bool,
    /// `ScanRange` `[start, end)` (bytes of the object).
    pub scan_range: Option<(u64, Option<u64>)>,
}

fn invalid(code: &'static str, msg: impl Into<String>) -> S3Error {
    S3Error {
        status: 400,
        code,
        message: msg.into(),
        headers: Vec::new(),
    }
}

/// A single character setting (`None` when empty).
fn one_char(v: Option<String>, name: &str, default: Option<char>) -> Result<Option<char>, S3Error> {
    match v {
        None => Ok(default),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) => {
            let mut c = s.chars();
            match (c.next(), c.next()) {
                (Some(ch), None) => Ok(Some(ch)),
                _ => Err(invalid(
                    "InvalidArgument",
                    format!("{name} must be a single character."),
                )),
            }
        }
    }
}

fn byte_of(c: Option<char>, name: &str) -> Result<Option<u8>, S3Error> {
    match c {
        None => Ok(None),
        Some(c) if c.is_ascii() => Ok(Some(c as u8)),
        Some(_) => Err(invalid(
            "InvalidArgument",
            format!("{name} must be an ASCII character."),
        )),
    }
}

/// Parses the request body.
pub fn parse_request(xml: &str) -> Result<Request, S3Error> {
    let doc = config::parse(xml)?;
    let root = doc.root_element();
    let text = |n: roxmltree::Node<'_, '_>, k: &str| config::child_text(n, k);
    let expr_type = text(root, "ExpressionType").unwrap_or_default();
    if !expr_type.eq_ignore_ascii_case("SQL") {
        return Err(invalid(
            "InvalidExpressionType",
            "The ExpressionType must be SQL.",
        ));
    }
    let expression = text(root, "Expression")
        .filter(|e| !e.trim().is_empty())
        .ok_or_else(|| invalid("MissingRequiredParameter", "The Expression is missing."))?;
    let query = sql::parse(&expression).map_err(|e| e.s3())?;

    let input_node = config::children(root, "InputSerialization")
        .next()
        .ok_or_else(|| invalid("MissingRequiredParameter", "InputSerialization is missing."))?;
    let gzip = match text(input_node, "CompressionType")
        .unwrap_or_else(|| "NONE".into())
        .to_ascii_uppercase()
        .as_str()
    {
        "NONE" | "" => false,
        "GZIP" => true,
        "BZIP2" => {
            return Err(invalid(
                "UnsupportedSyntax",
                "BZIP2 input is not supported (use NONE or GZIP).",
            ));
        }
        _ => {
            return Err(invalid(
                "InvalidCompressionFormat",
                "CompressionType must be NONE, GZIP or BZIP2.",
            ));
        }
    };
    let input = if let Some(csv) = config::children(input_node, "CSV").next() {
        let header = match text(csv, "FileHeaderInfo")
            .unwrap_or_else(|| "NONE".into())
            .to_ascii_uppercase()
            .as_str()
        {
            "NONE" | "" => Header::None,
            "USE" => Header::Use,
            "IGNORE" => Header::Ignore,
            _ => {
                return Err(invalid(
                    "InvalidFileHeaderInfo",
                    "FileHeaderInfo must be NONE, USE or IGNORE.",
                ));
            }
        };
        let delim = |k: &str, d: &str| -> Result<Vec<u8>, S3Error> {
            let v = text(csv, k).unwrap_or_else(|| d.into());
            if v.is_empty() || v.len() > 2 {
                return Err(invalid(
                    "InvalidArgument",
                    format!("{k} must be one or two characters."),
                ));
            }
            Ok(v.into_bytes())
        };
        let quote = one_char(text(csv, "QuoteCharacter"), "QuoteCharacter", Some('"'))?;
        InputFormat::Csv(CsvIn {
            field_delim: delim("FieldDelimiter", ",")?,
            record_delim: delim("RecordDelimiter", "\n")?,
            quote: byte_of(quote, "QuoteCharacter")?,
            escape: byte_of(
                one_char(
                    text(csv, "QuoteEscapeCharacter"),
                    "QuoteEscapeCharacter",
                    quote,
                )?,
                "QuoteEscapeCharacter",
            )?,
            comments: byte_of(
                one_char(text(csv, "Comments"), "Comments", None)?,
                "Comments",
            )?,
            header,
        })
    } else if let Some(json) = config::children(input_node, "JSON").next() {
        match text(json, "Type")
            .unwrap_or_else(|| "DOCUMENT".into())
            .to_ascii_uppercase()
            .as_str()
        {
            "DOCUMENT" | "" => InputFormat::Json(false),
            "LINES" => InputFormat::Json(true),
            _ => {
                return Err(invalid(
                    "InvalidJsonType",
                    "The JSON Type must be DOCUMENT or LINES.",
                ));
            }
        }
    } else if config::children(input_node, "Parquet").next().is_some() {
        // Parquet compresses inside the file; AWS refuses an outer codec.
        if gzip {
            return Err(invalid(
                "InvalidCompressionFormat",
                "Parquet input must have CompressionType NONE.",
            ));
        }
        InputFormat::Parquet
    } else {
        return Err(invalid(
            "MissingRequiredParameter",
            "InputSerialization needs CSV, JSON or Parquet.",
        ));
    };

    let output_node = config::children(root, "OutputSerialization")
        .next()
        .ok_or_else(|| {
            invalid(
                "MissingRequiredParameter",
                "OutputSerialization is missing.",
            )
        })?;
    let output = if let Some(csv) = config::children(output_node, "CSV").next() {
        let quote =
            one_char(text(csv, "QuoteCharacter"), "QuoteCharacter", Some('"'))?.unwrap_or('"');
        OutputFormat::Csv {
            field_delim: text(csv, "FieldDelimiter")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| ",".into()),
            record_delim: text(csv, "RecordDelimiter")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "\n".into()),
            quote,
            escape: one_char(
                text(csv, "QuoteEscapeCharacter"),
                "QuoteEscapeCharacter",
                Some(quote),
            )?
            .unwrap_or(quote),
            always: match text(csv, "QuoteFields")
                .unwrap_or_else(|| "ASNEEDED".into())
                .to_ascii_uppercase()
                .as_str()
            {
                "ALWAYS" => true,
                "ASNEEDED" | "" => false,
                _ => {
                    return Err(invalid(
                        "InvalidQuoteFields",
                        "QuoteFields must be ALWAYS or ASNEEDED.",
                    ));
                }
            },
        }
    } else if let Some(json) = config::children(output_node, "JSON").next() {
        OutputFormat::Json {
            record_delim: text(json, "RecordDelimiter")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "\n".into()),
        }
    } else {
        return Err(invalid(
            "MissingRequiredParameter",
            "OutputSerialization needs CSV or JSON.",
        ));
    };
    let progress = config::children(root, "RequestProgress")
        .next()
        .and_then(|n| text(n, "Enabled"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let scan_range = match config::children(root, "ScanRange").next() {
        None => None,
        Some(n) => {
            let num = |k: &str| -> Result<Option<u64>, S3Error> {
                text(n, k)
                    .map(|v| {
                        v.trim()
                            .parse()
                            .map_err(|_| invalid("InvalidScanRange", format!("Bad ScanRange {k}.")))
                    })
                    .transpose()
            };
            let (start, end) = (num("Start")?, num("End")?);
            match (start, end) {
                (None, None) => None,
                // `End` alone means the last `End` bytes.
                (None, Some(e)) => Some((u64::MAX - e, None)),
                (Some(s), e) => {
                    if e.is_some_and(|e| e < s) {
                        return Err(invalid("InvalidScanRange", "ScanRange End precedes Start."));
                    }
                    Some((s, e.map(|e| e + 1)))
                }
            }
        }
    };
    if scan_range.is_some() {
        if gzip {
            return Err(invalid(
                "UnsupportedScanRangeInput",
                "ScanRange is not supported with compressed input.",
            ));
        }
        if matches!(input, InputFormat::Json(false) | InputFormat::Parquet) {
            return Err(invalid(
                "UnsupportedScanRangeInput",
                "ScanRange needs CSV or JSON LINES input.",
            ));
        }
    }
    Ok(Request {
        query,
        input,
        gzip,
        output,
        progress,
        scan_range,
    })
}

impl Request {
    /// Turns a suffix scan range (`End` alone) into offsets for a
    /// `size`-byte object.
    pub fn resolve_range(&mut self, size: u64) {
        if let Some((s, None)) = self.scan_range
            && s > u64::MAX / 2
        {
            self.scan_range = Some((size.saturating_sub(u64::MAX - s), None));
        }
    }
}

/// Bytes of Records payload buffered before an event is sent.
const FLUSH: usize = 256 * 1024;

enum Reader {
    Csv(CsvReader),
    Json(JsonReader),
    /// The object so far (decoded once complete).
    Parquet(Vec<u8>),
}

/// Runs a select over streamed input.
pub struct Runner {
    req: Request,
    reader: Reader,
    gunzip: Option<flate2::write::MultiGzDecoder<Vec<u8>>>,
    names: Option<Arc<Vec<String>>>,
    header_pending: bool,
    aggs: Vec<AggState>,
    now: Ts,
    out: Vec<u8>,
    scanned: u64,
    processed: u64,
    returned: u64,
    emitted: u64,
    done: bool,
    /// Scan range bookkeeping (bytes of plaintext, record boundaries).
    range: Option<RangeState>,
}

struct RangeState {
    /// Object offset of the first byte fed.
    pos: u64,
    end: Option<u64>,
    /// Still skipping the partial record before `start`.
    skipping: bool,
    /// Bytes of the current (unfinished) record fed so far.
    pending: Vec<u8>,
}

impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("emitted", &self.emitted)
            .finish_non_exhaustive()
    }
}

impl Runner {
    /// `now_unix_nanos` is `UTCNOW()`.
    pub fn new(req: Request, now_unix_nanos: u128) -> Self {
        let reader = match &req.input {
            InputFormat::Csv(c) => Reader::Csv(CsvReader::new(c.clone())),
            InputFormat::Json(_) => Reader::Json(JsonReader::default()),
            InputFormat::Parquet => Reader::Parquet(Vec::new()),
        };
        let header_pending = matches!(
            &req.input,
            InputFormat::Csv(CsvIn {
                header: Header::Use | Header::Ignore,
                ..
            })
        );
        let aggs = req
            .query
            .aggs
            .iter()
            .map(|a| AggState::new(a.kind))
            .collect();
        let gunzip = req
            .gzip
            .then(|| flate2::write::MultiGzDecoder::new(Vec::new()));
        let range = req.scan_range.map(|(start, end)| RangeState {
            pos: start.saturating_sub(1),
            end,
            skipping: start > 0,
            pending: Vec::new(),
        });
        Self {
            req,
            reader,
            gunzip,
            names: None,
            header_pending,
            aggs,
            now: Ts::now(now_unix_nanos),
            out: Vec::new(),
            scanned: 0,
            processed: 0,
            returned: 0,
            emitted: 0,
            done: false,
            range,
        }
    }

    /// The object byte range to read for a `size`-byte object (records
    /// starting in the scan range may run past its end).
    pub fn read_range(req: &Request, size: u64) -> (u64, u64) {
        match req.scan_range {
            None => (0, size),
            Some((s, _)) => (s.saturating_sub(1).min(size), size),
        }
    }

    /// Whether no more input is needed (LIMIT reached or range done).
    pub fn done(&self) -> bool {
        self.done
    }

    /// Feeds object bytes; returns event-stream bytes to send.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, SelectError> {
        self.scanned += data.len() as u64;
        if self.done {
            return Ok(Vec::new());
        }
        let plain = match &mut self.gunzip {
            Some(g) => {
                g.write_all(data).map_err(|e| {
                    SelectError::new("InvalidCompressionFormat", format!("Bad GZIP input: {e}"))
                })?;
                std::mem::take(g.get_mut())
            }
            None => data.to_vec(),
        };
        self.process(&plain, false)?;
        Ok(self.flush(false))
    }

    /// Ends the input; returns the final events (through `End`).
    pub fn finish(&mut self) -> Result<Vec<u8>, SelectError> {
        let rest = match self.gunzip.take() {
            Some(g) => g.finish().map_err(|e| {
                SelectError::new("InvalidCompressionFormat", format!("Bad GZIP input: {e}"))
            })?,
            None => Vec::new(),
        };
        if !self.done {
            self.process(&rest, true)?;
        }
        if self.req.query.is_aggregate() {
            let vals: Vec<Value> = self.aggs.iter().map(AggState::result).collect();
            let row = Row::Json(Value::Obj(Vec::new()));
            let ctx = Ctx {
                row: &row,
                query: &self.req.query,
                aggs: Some(&vals),
                now: self.now,
            };
            let items = self.req.query.items.clone().unwrap_or_default();
            let mut out = Vec::with_capacity(items.len());
            for (e, alias) in &items {
                out.push((alias.clone(), e.clone(), ctx.eval(e)?));
            }
            self.write_items(out);
        }
        let mut events = self.flush(true);
        if self.req.progress {
            events.extend(event::progress(self.scanned, self.processed, self.returned));
        }
        events.extend(event::stats(self.scanned, self.processed, self.returned));
        events.extend(event::end());
        Ok(events)
    }

    fn flush(&mut self, force: bool) -> Vec<u8> {
        let mut ev = Vec::new();
        if !self.out.is_empty() && (force || self.out.len() >= FLUSH) {
            self.returned += self.out.len() as u64;
            ev.extend(event::records(&self.out));
            self.out.clear();
            if self.req.progress && !force {
                ev.extend(event::progress(self.scanned, self.processed, self.returned));
            }
        }
        ev
    }

    /// Applies the scan range to plaintext: drops the partial record before
    /// `start` and stops after the record that spans `end`.
    fn ranged<'a>(&mut self, data: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        let Some(r) = &mut self.range else {
            return std::borrow::Cow::Borrowed(data);
        };
        let delim: &[u8] = match &self.req.input {
            InputFormat::Csv(c) => &c.record_delim,
            // No scan range with Parquet (refused when parsing the request).
            InputFormat::Json(_) | InputFormat::Parquet => b"\n",
        };
        let mut keep = Vec::new();
        for &b in data {
            let at = r.pos;
            r.pos += 1;
            if r.skipping {
                r.pending.push(b);
                // Reading starts one byte early: a delimiter there means a
                // record starts exactly at `start`.
                if r.pending.ends_with(delim) {
                    r.skipping = false;
                    r.pending.clear();
                }
                continue;
            }
            if r.pending.is_empty() && r.end.is_some_and(|e| at >= e) {
                self.done = true;
                break;
            }
            r.pending.push(b);
            keep.push(b);
            if r.pending.ends_with(delim) {
                r.pending.clear();
            }
        }
        std::borrow::Cow::Owned(keep)
    }

    fn process(&mut self, data: &[u8], last: bool) -> Result<(), SelectError> {
        let data = self.ranged(data).into_owned();
        self.processed += data.len() as u64;
        let last = last || self.done;
        if let Reader::Parquet(buf) = &mut self.reader {
            if buf.len() + data.len() > parquet::MAX_BYTES {
                return Err(parquet::too_large());
            }
            buf.extend_from_slice(&data);
            if !last {
                return Ok(());
            }
            let file = std::mem::take(buf);
            let steps = self.req.query.from.steps.clone();
            return parquet::for_each_record(file, |rec| {
                for row in from_rows(rec, &steps) {
                    if self.row(&Row::Json(row))? {
                        self.done = true;
                        return Ok(true);
                    }
                }
                Ok(false)
            });
        }
        match &mut self.reader {
            Reader::Csv(r) => {
                let records = r.feed(&data, last)?;
                for fields in records {
                    if self.header_pending {
                        self.header_pending = false;
                        if let InputFormat::Csv(CsvIn {
                            header: Header::Use,
                            ..
                        }) = &self.req.input
                        {
                            self.names = Some(Arc::new(fields));
                        }
                        continue;
                    }
                    let row = Row::Csv {
                        fields,
                        names: self.names.clone(),
                    };
                    if self.row(&row)? {
                        self.done = true;
                        break;
                    }
                }
            }
            Reader::Parquet(_) => unreachable!("handled above"),
            Reader::Json(r) => {
                let docs = r.feed(&data, last)?;
                'docs: for doc in docs {
                    for row in from_rows(doc, &self.req.query.from.steps) {
                        if self.row(&Row::Json(row))? {
                            self.done = true;
                            break 'docs;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Handles one record; `true` when the LIMIT is reached.
    fn row(&mut self, row: &Row) -> Result<bool, SelectError> {
        if self.req.query.limit.is_some_and(|l| self.emitted >= l) {
            return Ok(true);
        }
        let ctx = Ctx {
            row,
            query: &self.req.query,
            aggs: None,
            now: self.now,
        };
        if let Some(w) = &self.req.query.filter
            && ctx.eval(w)?.truth() != Some(true)
        {
            return Ok(false);
        }
        if self.req.query.is_aggregate() {
            for (i, a) in self.req.query.aggs.iter().enumerate() {
                let v = match &a.arg {
                    Some(e) => Some(ctx.eval(e)?),
                    None => None,
                };
                self.aggs[i].add(v)?;
            }
            return Ok(false);
        }
        match &self.req.query.items {
            None => self.write_star(row),
            Some(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (e, alias) in items {
                    out.push((alias.clone(), e.clone(), ctx.eval(e)?));
                }
                self.write_items(out);
            }
        }
        self.emitted += 1;
        Ok(self.req.query.limit.is_some_and(|l| self.emitted >= l))
    }

    fn write_star(&mut self, row: &Row) {
        match (row, &self.req.output) {
            (Row::Csv { fields, .. }, OutputFormat::Csv { .. }) => {
                let vals: Vec<String> = fields.clone();
                self.csv_record(&vals);
            }
            (Row::Csv { fields, names }, OutputFormat::Json { .. }) => {
                let obj = fields
                    .iter()
                    .enumerate()
                    .map(|(i, f)| {
                        let k = names
                            .as_ref()
                            .and_then(|n| n.get(i).cloned())
                            .unwrap_or_else(|| format!("_{}", i + 1));
                        (k, Value::Str(f.clone()))
                    })
                    .collect();
                self.json_record(&Value::Obj(obj));
            }
            (Row::Json(v), OutputFormat::Csv { .. }) => {
                let vals: Vec<String> = match v {
                    Value::Obj(fields) => fields.iter().map(|(_, x)| x.text()).collect(),
                    Value::List(items) => items.iter().map(Value::text).collect(),
                    x => vec![x.text()],
                };
                self.csv_record(&vals);
            }
            (Row::Json(v), OutputFormat::Json { .. }) => match v {
                Value::Obj(_) => self.json_record(v),
                x => self.json_record(&Value::Obj(vec![("_1".into(), x.clone())])),
            },
        }
    }

    fn write_items(&mut self, items: Vec<(Option<String>, sql::Expr, Value)>) {
        match &self.req.output {
            OutputFormat::Csv { .. } => {
                // A NULL item is written `null` (an empty field would be
                // indistinguishable from an empty string).
                let vals: Vec<String> = items
                    .iter()
                    .map(|(_, _, v)| {
                        if matches!(v, Value::Null) {
                            "null".into()
                        } else {
                            v.text()
                        }
                    })
                    .collect();
                self.csv_record(&vals);
            }
            OutputFormat::Json { .. } => {
                let obj = items
                    .into_iter()
                    .enumerate()
                    .map(|(i, (alias, e, v))| {
                        let name = alias.unwrap_or_else(|| match &e {
                            sql::Expr::Path(steps) => match steps.last() {
                                Some(Step::Name(n, _)) => n.clone(),
                                _ => format!("_{}", i + 1),
                            },
                            _ => format!("_{}", i + 1),
                        });
                        (name, v)
                    })
                    .collect();
                self.json_record(&Value::Obj(obj));
            }
        }
    }

    fn csv_record(&mut self, vals: &[String]) {
        let OutputFormat::Csv {
            field_delim,
            record_delim,
            quote,
            escape,
            always,
        } = &self.req.output
        else {
            return;
        };
        let mut line = String::new();
        for (i, v) in vals.iter().enumerate() {
            if i > 0 {
                line.push_str(field_delim);
            }
            let needs = *always
                || v.contains(field_delim.as_str())
                || v.contains(record_delim.as_str())
                || v.contains(*quote)
                || v.contains('\n')
                || v.contains('\r');
            if needs {
                line.push(*quote);
                for c in v.chars() {
                    if c == *quote {
                        line.push(*escape);
                    }
                    line.push(c);
                }
                line.push(*quote);
            } else {
                line.push_str(v);
            }
        }
        line.push_str(record_delim);
        self.out.extend_from_slice(line.as_bytes());
    }

    fn json_record(&mut self, v: &Value) {
        let delim = match &self.req.output {
            OutputFormat::Json { record_delim } => record_delim.as_str(),
            OutputFormat::Csv { .. } => "\n",
        };
        let mut s = String::new();
        write_json(v, &mut s);
        s.push_str(delim);
        self.out.extend_from_slice(s.as_bytes());
    }
}

/// The records a JSON document yields for `FROM S3Object<steps>`: a leading
/// `[*]` is the document itself; a path ending on an array iterates it.
fn from_rows(doc: Value, steps: &[Step]) -> Vec<Value> {
    let steps = match steps.first() {
        Some(Step::Wild) => &steps[1..],
        _ => steps,
    };
    if steps.is_empty() {
        return vec![doc];
    }
    let mut cur = vec![doc];
    for (i, step) in steps.iter().enumerate() {
        let mut next = Vec::new();
        for v in cur {
            match step {
                Step::Wild => match v {
                    Value::List(items) => next.extend(items),
                    Value::Obj(fields) => next.extend(fields.into_iter().map(|(_, x)| x)),
                    _ => {}
                },
                _ => {
                    let x = navigate(&v, std::slice::from_ref(step));
                    let is_last = i + 1 == steps.len();
                    match x {
                        Value::Missing => {}
                        Value::List(items) if is_last => next.extend(items),
                        x => next.push(x),
                    }
                }
            }
        }
        cur = next;
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(expr: &str, input: &str, output: &str) -> String {
        format!(
            "<SelectObjectContentRequest><Expression>{expr}</Expression><ExpressionType>SQL</ExpressionType>\
             <InputSerialization>{input}</InputSerialization><OutputSerialization>{output}</OutputSerialization>\
             </SelectObjectContentRequest>"
        )
    }

    fn run(
        xml: &str,
        data: &[u8],
        chunk: usize,
    ) -> Result<(String, Vec<event::Decoded>), SelectError> {
        let r = parse_request(xml).map_err(|e| SelectError::new(e.code, e.message))?;
        let mut runner = Runner::new(r, 0);
        let mut ev = Vec::new();
        for c in data.chunks(chunk.max(1)) {
            ev.extend(runner.feed(c)?);
            if runner.done() {
                break;
            }
        }
        ev.extend(runner.finish()?);
        let msgs = event::decode(&ev).expect("frames");
        let mut records = String::new();
        for m in &msgs {
            if m.header(":event-type") == Some("Records") {
                records.push_str(&String::from_utf8_lossy(&m.payload));
            }
        }
        Ok((records, msgs))
    }

    fn parquet(codec: &str) -> &'static [u8] {
        match codec {
            "snappy" => include_bytes!("testdata/people-snappy.parquet"),
            "gzip" => include_bytes!("testdata/people-gzip.parquet"),
            "zstd" => include_bytes!("testdata/people-zstd.parquet"),
            "lz4" => include_bytes!("testdata/people-lz4.parquet"),
            "brotli" => include_bytes!("testdata/people-brotli.parquet"),
            "none" => include_bytes!("testdata/people-none.parquet"),
            _ => unreachable!(),
        }
    }

    /// Every column type of the fixtures (testdata/gen_parquet.py), every
    /// codec, fed whole and in small chunks.
    #[test]
    fn parquet_all_types_and_codecs() {
        let want = concat!(
            r#"{"id":1,"name":"Ann","price":12.5,"ts":"2024-01-02T03:04:05Z","day":"2024-01-02T","flag":true,"score":0.5,"tags":["a","b"],"addr":{"city":"Paris","zip":75001},"attrs":{"x":1}}"#,
            "\n",
            r#"{"id":2,"name":null,"price":-0.99,"ts":"2024-06-30T12:00:00.25Z","day":"2024-06-30T","flag":false,"score":2.25,"tags":[],"addr":{"city":"Rome","zip":100},"attrs":{"y":2,"z":3}}"#,
            "\n",
            r#"{"id":3,"name":"Cy","price":1000,"ts":"1999-12-31T23:59:59Z","day":"1999-12-31T","flag":true,"score":-1,"tags":["c"],"addr":{"city":"Oslo","zip":150},"attrs":{}}"#,
            "\n",
        );
        for codec in ["snappy", "gzip", "zstd", "lz4", "brotli", "none"] {
            for chunk in [1, 7, 100_000] {
                let (r, msgs) = run(
                    &req("SELECT * FROM S3Object s", "<Parquet/>", "<JSON/>"),
                    parquet(codec),
                    chunk,
                )
                .expect(codec);
                assert_eq!(r, want, "{codec}, chunks of {chunk}");
                assert_eq!(
                    msgs.last().and_then(|m| m.header(":event-type")),
                    Some("End")
                );
            }
        }
    }

    #[test]
    fn parquet_queries() {
        let q = |sql: &str| {
            run(&req(sql, "<Parquet/>", "<CSV/>"), parquet("snappy"), 1000)
                .expect(sql)
                .0
        };
        // WHERE on a decimal, nested paths in the projection.
        assert_eq!(
            q("SELECT s.name, s.addr.city FROM S3Object s WHERE s.price &gt; 10"),
            "Ann,Paris\nCy,Oslo\n"
        );
        // Timestamps compare as timestamps.
        assert_eq!(
            q("SELECT s.id FROM S3Object s WHERE s.ts &gt; CAST('2024-01-01T' AS TIMESTAMP)"),
            "1\n2\n"
        );
        assert_eq!(
            q("SELECT COUNT(*), SUM(s.score), MAX(s.id) FROM S3Object s"),
            "3,1.75,3\n"
        );
        assert_eq!(q("SELECT s.id FROM S3Object s WHERE s.name IS NULL"), "2\n");
        assert_eq!(q("SELECT s.id FROM S3Object s LIMIT 1"), "1\n");
    }

    #[test]
    fn parquet_refusals() {
        let code = |xml: &str| parse_request(xml).expect_err("refused").code;
        let gz = "<CompressionType>GZIP</CompressionType><Parquet/>";
        assert_eq!(
            code(&req("SELECT * FROM S3Object", gz, "<JSON/>")),
            "InvalidCompressionFormat"
        );
        let ranged = req("SELECT * FROM S3Object", "<Parquet/>", "<JSON/>").replace(
            "</SelectObjectContentRequest>",
            "<ScanRange><Start>0</Start><End>10</End></ScanRange></SelectObjectContentRequest>",
        );
        assert_eq!(code(&ranged), "UnsupportedScanRangeInput");
        let err = run(
            &req("SELECT * FROM S3Object", "<Parquet/>", "<JSON/>"),
            b"not a parquet file at all",
            1000,
        )
        .expect_err("garbage");
        assert_eq!(err.code, "ParquetParsingError");
    }

    const PEOPLE: &str = "name,age,city\nAnn,41,Paris\nBob,17,\"Rome, IT\"\nCy,29,Oslo\n";

    #[test]
    fn csv_queries() {
        let input = "<CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV>";
        let out = "<CSV/>";
        for chunk in [1, 7, 1000] {
            let (r, msgs) = run(
                &req(
                    "SELECT s.name, city FROM S3Object s WHERE CAST(age AS INT) &gt; 20",
                    input,
                    out,
                ),
                PEOPLE.as_bytes(),
                chunk,
            )
            .expect("run");
            assert_eq!(r, "Ann,Paris\nCy,Oslo\n");
            assert_eq!(
                msgs.last().and_then(|m| m.header(":event-type")),
                Some("End")
            );
        }
        let (r, _) = run(
            &req("select * from s3object limit 1", input, out),
            PEOPLE.as_bytes(),
            3,
        )
        .expect("limit");
        assert_eq!(r, "Ann,41,Paris\n");
        let (r, _) = run(
            &req(
                "select count(*), sum(age), max(age), avg(age) from s3object",
                input,
                out,
            ),
            PEOPLE.as_bytes(),
            5,
        )
        .expect("agg");
        assert_eq!(r, "3,87,41,29\n");
        let (r, _) = run(
            &req("select city from s3object where name = 'Bob'", input, out),
            PEOPLE.as_bytes(),
            5,
        )
        .expect("quoted");
        assert_eq!(r, "\"Rome, IT\"\n");
        let (r, _) = run(
            &req(
                "select name, age from s3object where age &lt; 30",
                input,
                "<JSON/>",
            ),
            PEOPLE.as_bytes(),
            5,
        )
        .expect("json out");
        assert_eq!(
            r,
            "{\"name\":\"Bob\",\"age\":\"17\"}\n{\"name\":\"Cy\",\"age\":\"29\"}\n"
        );
        let (r, _) = run(
            &req(
                "select _1 from s3object",
                "<CSV><FileHeaderInfo>IGNORE</FileHeaderInfo></CSV>",
                "<CSV><QuoteFields>ALWAYS</QuoteFields></CSV>",
            ),
            PEOPLE.as_bytes(),
            5,
        )
        .expect("always");
        assert_eq!(r, "\"Ann\"\n\"Bob\"\n\"Cy\"\n");
    }

    #[test]
    fn json_queries() {
        let doc = br#"{"root": [{"a": 1, "b": {"c": "x"}}, {"a": 5, "b": {"c": "y"}}]}"#;
        let (r, _) = run(
            &req(
                "select s.a, s.b.c from s3object[*].root[*] s where s.a &gt; 2",
                "<JSON><Type>DOCUMENT</Type></JSON>",
                "<JSON/>",
            ),
            doc,
            4,
        )
        .expect("json");
        assert_eq!(r, "{\"a\":5,\"c\":\"y\"}\n");
        let (r, _) = run(
            &req(
                "select count(*) from s3object[*].root",
                "<JSON><Type>DOCUMENT</Type></JSON>",
                "<CSV/>",
            ),
            doc,
            4,
        )
        .expect("count");
        assert_eq!(r, "2\n");
        let lines = b"{\"k\":1}\n{\"k\":2}\n{\"k\":3}\n";
        let (r, _) = run(
            &req(
                "select * from s3object s where s.k != 2",
                "<JSON><Type>LINES</Type></JSON>",
                "<JSON/>",
            ),
            lines,
            3,
        )
        .expect("lines");
        assert_eq!(r, "{\"k\":1}\n{\"k\":3}\n");
    }

    #[test]
    fn gzip_input_and_stats() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(PEOPLE.as_bytes()).expect("gz");
        let data = gz.finish().expect("gz");
        let xml = "<SelectObjectContentRequest><Expression>select count(*) from s3object</Expression><ExpressionType>SQL</ExpressionType>\
             <InputSerialization><CompressionType>GZIP</CompressionType><CSV><FileHeaderInfo>USE</FileHeaderInfo></CSV></InputSerialization>\
             <OutputSerialization><CSV/></OutputSerialization><RequestProgress><Enabled>true</Enabled></RequestProgress></SelectObjectContentRequest>";
        let (r, msgs) = run(xml, &data, 9).expect("gzip");
        assert_eq!(r, "3\n");
        let stats = msgs
            .iter()
            .find(|m| m.header(":event-type") == Some("Stats"))
            .expect("stats");
        let s = String::from_utf8_lossy(&stats.payload);
        assert!(
            s.contains(&format!("<BytesScanned>{}</BytesScanned>", data.len())),
            "{s}"
        );
        assert!(
            s.contains(&format!(
                "<BytesProcessed>{}</BytesProcessed>",
                PEOPLE.len()
            )),
            "{s}"
        );
        assert!(s.contains("<BytesReturned>2</BytesReturned>"), "{s}");
        assert!(
            msgs.iter()
                .any(|m| m.header(":event-type") == Some("Progress"))
        );
    }

    #[test]
    fn scan_ranges_take_records_starting_inside() {
        let data = b"aa\nbb\ncc\ndd\n";
        let xml = |s: u64, e: u64| {
            format!(
                "<SelectObjectContentRequest><Expression>select * from s3object</Expression><ExpressionType>SQL</ExpressionType>\
                 <InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization>\
                 <ScanRange><Start>{s}</Start><End>{e}</End></ScanRange></SelectObjectContentRequest>"
            )
        };
        for (s, e, want) in [
            (0, 0, "aa\n"),
            (1, 4, "bb\n"),
            (3, 3, "bb\n"),
            (2, 6, "bb\ncc\n"),
            (0, 100, "aa\nbb\ncc\ndd\n"),
        ] {
            let r = parse_request(&xml(s, e)).expect("req");
            let (from, to) = Runner::read_range(&r, data.len() as u64);
            let mut runner = Runner::new(r, 0);
            let mut ev = runner
                .feed(&data[from as usize..to as usize])
                .expect("feed");
            ev.extend(runner.finish().expect("finish"));
            let recs: String = event::decode(&ev)
                .expect("frames")
                .iter()
                .filter(|m| m.header(":event-type") == Some("Records"))
                .map(|m| String::from_utf8_lossy(&m.payload).into_owned())
                .collect();
            assert_eq!(recs, want, "range {s}-{e}");
        }
    }

    #[test]
    fn request_errors() {
        let bad = |xml: &str| parse_request(xml).expect_err(xml).code;
        assert_eq!(
            bad(&req("select * frm s3object", "<CSV/>", "<CSV/>")),
            "ParseSelectFailure"
        );
        // Parquet is supported (its refusals: `parquet_refusals`).
        assert!(parse_request(&req("select * from s3object", "<Parquet/>", "<CSV/>")).is_ok());
        assert_eq!(
            bad(&req(
                "select * from s3object",
                "<CSV><FileHeaderInfo>X</FileHeaderInfo></CSV>",
                "<CSV/>"
            )),
            "InvalidFileHeaderInfo"
        );
        // Runtime errors end the stream with an error message.
        let r = run(
            &req("select _1 + 1 from s3object", "<CSV/>", "<CSV/>"),
            b"abc\n",
            10,
        );
        assert_eq!(r.expect_err("type").code, "EvaluatorInvalidArguments");
    }
}
