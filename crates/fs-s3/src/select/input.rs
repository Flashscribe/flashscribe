//! Incremental record readers: CSV and JSON (document or lines).

use super::SelectError;
use super::value::{Value, parse_json};

/// CSV input settings.
#[derive(Debug, Clone)]
pub struct CsvIn {
    pub field_delim: Vec<u8>,
    pub record_delim: Vec<u8>,
    pub quote: Option<u8>,
    pub escape: Option<u8>,
    pub comments: Option<u8>,
    pub header: Header,
}

/// `FileHeaderInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    None,
    Use,
    Ignore,
}

impl Default for CsvIn {
    fn default() -> Self {
        Self {
            field_delim: b",".to_vec(),
            record_delim: b"\n".to_vec(),
            quote: Some(b'"'),
            escape: Some(b'"'),
            comments: None,
            header: Header::None,
        }
    }
}

fn utf8(b: Vec<u8>) -> Result<String, SelectError> {
    String::from_utf8(b)
        .map_err(|_| SelectError::new("InvalidTextEncoding", "The input is not valid UTF-8."))
}

/// Splits CSV text into records of fields.
#[derive(Debug)]
pub struct CsvReader {
    cfg: CsvIn,
    buf: Vec<u8>,
}

impl CsvReader {
    pub fn new(cfg: CsvIn) -> Self {
        Self {
            cfg,
            buf: Vec::new(),
        }
    }

    /// Adds input; returns the records it completes (`last`: no more input).
    pub fn feed(&mut self, data: &[u8], last: bool) -> Result<Vec<Vec<String>>, SelectError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut start = 0;
        while let Some((fields, next)) = self.record(start, last)? {
            start = next;
            // Blank lines are not records.
            let skip = fields.len() == 1 && fields[0].is_empty()
                || self.cfg.comments.is_some_and(|c| {
                    fields
                        .first()
                        .is_some_and(|f| f.as_bytes().first() == Some(&c))
                });
            if !skip {
                out.push(fields);
            }
            if start >= self.buf.len() {
                break;
            }
        }
        self.buf.drain(..start);
        Ok(out)
    }

    /// Parses one record at `start`: `Some((fields, next start))`, or `None`
    /// if more input is needed.
    fn record(
        &self,
        start: usize,
        last: bool,
    ) -> Result<Option<(Vec<String>, usize)>, SelectError> {
        let b = &self.buf;
        if start >= b.len() {
            return Ok(None);
        }
        let (fd, rd) = (&self.cfg.field_delim, &self.cfg.record_delim);
        let crlf = rd.as_slice() == b"\n";
        let mut fields = Vec::new();
        let mut field = Vec::new();
        let mut in_q = false;
        let mut i = start;
        loop {
            if i >= b.len() {
                if !last {
                    return Ok(None);
                }
                fields.push(utf8(std::mem::take(&mut field))?);
                return Ok(Some((fields, i)));
            }
            let c = b[i];
            if in_q {
                if Some(c) == self.cfg.escape && self.cfg.escape != self.cfg.quote {
                    match b.get(i + 1) {
                        Some(&n) => {
                            field.push(n);
                            i += 2;
                        }
                        None if !last => return Ok(None),
                        None => {
                            field.push(c);
                            i += 1;
                        }
                    }
                    continue;
                }
                if Some(c) == self.cfg.quote {
                    match b.get(i + 1) {
                        Some(&n) if Some(n) == self.cfg.quote => {
                            field.push(n);
                            i += 2;
                        }
                        None if !last => return Ok(None),
                        _ => {
                            in_q = false;
                            i += 1;
                        }
                    }
                    continue;
                }
                field.push(c);
                i += 1;
                continue;
            }
            if Some(c) == self.cfg.quote {
                in_q = true;
                i += 1;
                continue;
            }
            if Some(c) == self.cfg.escape && self.cfg.escape != self.cfg.quote {
                match b.get(i + 1) {
                    Some(&n) => {
                        field.push(n);
                        i += 2;
                    }
                    None if !last => return Ok(None),
                    None => {
                        field.push(c);
                        i += 1;
                    }
                }
                continue;
            }
            // A delimiter may be split across chunks.
            let partial = |d: &[u8]| !last && b.len() - i < d.len() && d.starts_with(&b[i..]);
            if partial(fd) || partial(rd) {
                return Ok(None);
            }
            if b[i..].starts_with(fd) {
                fields.push(utf8(std::mem::take(&mut field))?);
                i += fd.len();
                continue;
            }
            if b[i..].starts_with(rd) {
                if crlf && field.last() == Some(&b'\r') {
                    field.pop();
                }
                fields.push(utf8(std::mem::take(&mut field))?);
                return Ok(Some((fields, i + rd.len())));
            }
            field.push(c);
            i += 1;
        }
    }
}

/// Splits JSON text into top-level values.
#[derive(Debug, Default)]
pub struct JsonReader {
    buf: Vec<u8>,
}

impl JsonReader {
    pub fn feed(&mut self, data: &[u8], last: bool) -> Result<Vec<Value>, SelectError> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut i = 0;
        let b = &self.buf;
        let mut consumed = 0;
        loop {
            while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b',') {
                i += 1;
            }
            consumed = consumed.max(i);
            if i >= b.len() {
                break;
            }
            let start = i;
            let end = if matches!(b[i], b'{' | b'[') {
                let mut depth = 0usize;
                let mut in_s = false;
                let mut esc = false;
                let mut end = None;
                while i < b.len() {
                    let c = b[i];
                    i += 1;
                    if in_s {
                        if esc {
                            esc = false;
                        } else if c == b'\\' {
                            esc = true;
                        } else if c == b'"' {
                            in_s = false;
                        }
                        continue;
                    }
                    match c {
                        b'"' => in_s = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                end = Some(i);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                end
            } else {
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b',' {
                    i += 1;
                }
                (i < b.len() || last).then_some(i)
            };
            let Some(end) = end else {
                if last {
                    return Err(SelectError::new(
                        "InvalidJsonType",
                        "The JSON input ends inside a value.",
                    ));
                }
                break;
            };
            let text = std::str::from_utf8(&b[start..end]).map_err(|_| {
                SelectError::new("InvalidTextEncoding", "The input is not valid UTF-8.")
            })?;
            out.push(parse_json(text)?);
            consumed = end;
            i = end;
        }
        self.buf.drain(..consumed);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csv(cfg: CsvIn, text: &str, chunk: usize) -> Vec<Vec<String>> {
        let mut r = CsvReader::new(cfg);
        let mut out = Vec::new();
        let bytes = text.as_bytes();
        for c in bytes.chunks(chunk) {
            out.extend(r.feed(c, false).expect("feed"));
        }
        out.extend(r.feed(&[], true).expect("end"));
        out
    }

    #[test]
    fn csv_quotes_escapes_and_chunking() {
        let text = "a,\"b,c\",\"d\"\"e\"\r\n1,x\\,y,\"q\\\"z\"\n\n#c,d\nlast";
        let cfg = CsvIn {
            escape: Some(b'\\'),
            comments: Some(b'#'),
            ..CsvIn::default()
        };
        for chunk in [1, 2, 3, 100] {
            let rows = csv(cfg.clone(), text, chunk);
            assert_eq!(
                rows,
                vec![
                    vec!["a", "b,c", "d\"e"],
                    vec!["1", "x,y", "q\"z"],
                    vec!["last"],
                ],
                "chunk {chunk}"
            );
        }
        let pipe = CsvIn {
            field_delim: b"||".to_vec(),
            record_delim: b"\t".to_vec(),
            ..CsvIn::default()
        };
        assert_eq!(
            csv(pipe, "a||b\tc||d\t", 1),
            vec![vec!["a", "b"], vec!["c", "d"]]
        );
    }

    #[test]
    fn json_documents_and_lines() {
        let text = "{\"a\": \"}\\\"\"}\n{\"b\": [1, {\"c\": 2}]} [3]\n";
        for chunk in [1, 5, 100] {
            let mut r = JsonReader::default();
            let mut out = Vec::new();
            for c in text.as_bytes().chunks(chunk) {
                out.extend(r.feed(c, false).expect("feed"));
            }
            out.extend(r.feed(&[], true).expect("end"));
            assert_eq!(out.len(), 3, "chunk {chunk}");
        }
        let mut r = JsonReader::default();
        assert!(r.feed(b"{\"a\":", true).is_err());
    }
}
