//! Text extraction (index level L1).
//!
//! [`extract`] finds an object's format from its content type, its key's
//! extension and its first bytes, and returns its text:
//!
//! - plain text, Markdown, CSV and other `text/*` (valid UTF-8);
//! - HTML (scripts and styles dropped, entities decoded) and XML;
//! - JSON (keys and string values);
//! - PDF: the text shown by content streams (uncompressed or Flate) in
//!   literal strings; text in hex strings or composite (CID) fonts is not
//!   decoded, nor is text in images (no OCR);
//! - Office Open XML (`.docx`, `.pptx`, `.xlsx`) and OpenDocument (`.odt`,
//!   `.odp`, `.ods`): the text runs of the document, slides or shared
//!   strings.
//!
//! Decompression stops at [`MAX_INFLATE`] bytes and the text at
//! [`MAX_TEXT`], so a compression bomb costs bounded time and memory.

use miniz_oxide::inflate::{decompress_to_vec_with_limit, decompress_to_vec_zlib_with_limit};

/// Most text kept from one object, in bytes.
pub const MAX_TEXT: usize = 4 << 20;
/// Most bytes decompressed from one object.
pub const MAX_INFLATE: usize = 64 << 20;

/// The formats [`extract`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Plain text (Markdown, CSV, source code...).
    Text,
    /// HTML.
    Html,
    /// XML.
    Xml,
    /// JSON.
    Json,
    /// PDF.
    Pdf,
    /// Word (`.docx`).
    Docx,
    /// PowerPoint (`.pptx`).
    Pptx,
    /// Excel (`.xlsx`).
    Xlsx,
    /// OpenDocument (`.odt`, `.odp`, `.ods`).
    Odf,
}

impl Kind {
    /// The format's name.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Text => "text",
            Kind::Html => "html",
            Kind::Xml => "xml",
            Kind::Json => "json",
            Kind::Pdf => "pdf",
            Kind::Docx => "docx",
            Kind::Pptx => "pptx",
            Kind::Xlsx => "xlsx",
            Kind::Odf => "odf",
        }
    }
}

/// An object's format, or `None` if it is not one [`extract`] reads.
pub fn detect(content_type: &str, key: &str, data: &[u8]) -> Option<Kind> {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let ext = key
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    if data.starts_with(b"%PDF-") {
        return Some(Kind::Pdf);
    }
    if data.starts_with(b"PK\x03\x04") {
        let names = zip_entries(data).map(|e| e.into_iter().map(|e| e.name).collect::<Vec<_>>());
        let names = names.unwrap_or_default();
        let has = |n: &str| names.iter().any(|x| x == n);
        let starts = |p: &str| names.iter().any(|x| x.starts_with(p));
        return if has("word/document.xml") {
            Some(Kind::Docx)
        } else if starts("ppt/slides/") {
            Some(Kind::Pptx)
        } else if has("xl/sharedStrings.xml") || starts("xl/worksheets/") {
            Some(Kind::Xlsx)
        } else if has("content.xml") {
            Some(Kind::Odf)
        } else {
            None
        };
    }
    let text = std::str::from_utf8(data).ok()?;
    let head = text
        .trim_start()
        .get(..64.min(text.trim_start().len()))
        .unwrap_or("");
    let head = head.to_ascii_lowercase();
    if ct == "text/html"
        || ext == "html"
        || ext == "htm"
        || head.starts_with("<!doctype html")
        || head.starts_with("<html")
    {
        Some(Kind::Html)
    } else if ct == "application/json" || ext == "json" {
        Some(Kind::Json)
    } else if ct.ends_with("/xml")
        || ct.ends_with("+xml")
        || ext == "xml"
        || head.starts_with("<?xml")
    {
        Some(Kind::Xml)
    } else if text.contains('\0') {
        None
    } else {
        Some(Kind::Text)
    }
}

/// The text of an object, with its format; `None` if the format is not
/// one this reads or the object is not valid in it.
pub fn extract(content_type: &str, key: &str, data: &[u8]) -> Option<(Kind, String)> {
    let kind = detect(content_type, key, data)?;
    let text = match kind {
        Kind::Text => std::str::from_utf8(data).ok()?.to_owned(),
        Kind::Html => html_text(std::str::from_utf8(data).ok()?),
        Kind::Xml => markup_text(std::str::from_utf8(data).ok()?, None, &[]),
        Kind::Json => json_text(data)?,
        Kind::Pdf => pdf_text(data),
        Kind::Docx => office_text(
            data,
            &["word/document.xml"],
            &["w:t"],
            &["w:p", "w:br", "w:tab"],
        )?,
        Kind::Pptx => {
            let mut slides: Vec<String> = zip_entries(data)?
                .into_iter()
                .map(|e| e.name)
                .filter(|n| n.starts_with("ppt/slides/slide") && n.ends_with(".xml"))
                .collect();
            slides.sort_by_key(|n| {
                n.trim_start_matches("ppt/slides/slide")
                    .trim_end_matches(".xml")
                    .parse::<u32>()
                    .unwrap_or(u32::MAX)
            });
            let names: Vec<&str> = slides.iter().map(String::as_str).collect();
            office_text(data, &names, &["a:t"], &["a:p"])?
        }
        Kind::Xlsx => office_text(data, &["xl/sharedStrings.xml"], &["t"], &["si"])?,
        Kind::Odf => {
            let entries = zip_entries(data)?;
            let xml = zip_read(data, entries.iter().find(|e| e.name == "content.xml")?)?;
            markup_text(
                &String::from_utf8_lossy(&xml),
                None,
                &["text:p", "text:h", "table:table-row"],
            )
        }
    };
    Some((kind, truncate(text)))
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_TEXT {
        let mut end = MAX_TEXT;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

// --- markup ---------------------------------------------------------------

/// Decodes the common named and numeric character references.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let end = rest[1..].find(';').map(|e| e + 1).filter(|&e| e <= 10);
        let decoded = end.and_then(|e| {
            let name = &rest[1..e];
            let c = match name {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => {
                    let n = if let Some(h) = name.strip_prefix("#x").or(name.strip_prefix("#X")) {
                        u32::from_str_radix(h, 16).ok()
                    } else {
                        name.strip_prefix('#').and_then(|d| d.parse().ok())
                    };
                    n.and_then(char::from_u32)
                }
            };
            c.map(|c| (c, e))
        });
        match decoded {
            Some((c, e)) => {
                out.push(c);
                rest = &rest[e + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The text of markup. With `only`, just the text inside those elements;
/// a closing tag in `breaks` (and any `<br>`-like empty element named
/// there) ends a line.
fn markup_text(src: &str, only: Option<&[&str]>, breaks: &[&str]) -> String {
    let mut out = String::new();
    let mut depth_in = 0usize;
    let mut rest = src;
    while let Some(lt) = rest.find('<') {
        let text = &rest[..lt];
        if only.is_none() || depth_in > 0 {
            out.push_str(&decode_entities(text));
        }
        rest = &rest[lt..];
        // Comments, CDATA and processing instructions.
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = r.find("-->").map_or("", |e| &r[e + 3..]);
            continue;
        }
        if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let e = r.find("]]>").unwrap_or(r.len());
            if only.is_none() || depth_in > 0 {
                out.push_str(&r[..e]);
            }
            rest = r.get(e + 3..).unwrap_or("");
            continue;
        }
        let Some(gt) = rest.find('>') else {
            break;
        };
        let tag = &rest[1..gt];
        rest = &rest[gt + 1..];
        let closing = tag.starts_with('/');
        let empty = tag.ends_with('/');
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if let Some(only) = only
            && only.contains(&name)
            && !empty
        {
            if closing {
                depth_in = depth_in.saturating_sub(1);
            } else {
                depth_in += 1;
            }
        }
        if breaks.contains(&name) && (closing || empty) {
            out.push(if name.ends_with("tab") { '\t' } else { '\n' });
        } else if only.is_none() && !closing {
            out.push(' ');
        }
    }
    if only.is_none() {
        out.push_str(&decode_entities(rest));
    }
    out
}

const HTML_BLOCKS: &[&str] = &[
    "p",
    "div",
    "br",
    "li",
    "tr",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "section",
    "article",
    "header",
    "footer",
    "blockquote",
    "pre",
    "table",
    "ul",
    "ol",
    "dd",
    "dt",
    "title",
];

/// The visible text of an HTML document.
pub fn html_text(src: &str) -> String {
    // Drop script, style and similar elements whole.
    let mut cleaned = String::with_capacity(src.len());
    let lower = src.to_ascii_lowercase();
    let mut i = 0;
    'outer: while i < src.len() {
        for el in ["script", "style", "noscript", "template", "svg"] {
            let open = format!("<{el}");
            if lower[i..].starts_with(&open)
                && lower[i + open.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c == '>' || c.is_whitespace())
            {
                let close = format!("</{el}");
                i = match lower[i..].find(&close) {
                    Some(e) => lower[i + e..]
                        .find('>')
                        .map_or(src.len(), |g| i + e + g + 1),
                    None => src.len(),
                };
                cleaned.push(' ');
                continue 'outer;
            }
        }
        let c = src[i..].chars().next().unwrap_or(' ');
        cleaned.push(c);
        i += c.len_utf8();
    }
    let lowered_tags = lowercase_tags(&cleaned);
    let text = markup_text(&lowered_tags, None, HTML_BLOCKS);
    tidy(&text)
}

/// HTML tag names are case-insensitive: lowercase them.
fn lowercase_tags(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_name = false;
    for c in src.chars() {
        if c == '<' {
            in_name = true;
            out.push(c);
            continue;
        }
        if in_name && (c.is_whitespace() || c == '>') {
            in_name = false;
        }
        out.push(if in_name { c.to_ascii_lowercase() } else { c });
    }
    out
}

/// Collapses runs of spaces and blank lines.
fn tidy(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank = 0;
    for line in s.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank += 1;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank > 0 { "\n\n" } else { "\n" });
        }
        blank = 0;
        out.push_str(&line);
    }
    out
}

fn json_text(data: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(data).ok()?;
    let mut out = String::new();
    fn walk(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::String(s) => {
                out.push_str(s);
                out.push('\n');
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    out.push_str(k);
                    out.push_str(": ");
                    walk(x, out);
                }
            }
            serde_json::Value::Number(n) => {
                out.push_str(&n.to_string());
                out.push('\n');
            }
            _ => {}
        }
    }
    walk(&v, &mut out);
    Some(out)
}

// --- ZIP (Office files) -------------------------------------------------------

/// An entry of a ZIP archive.
#[derive(Debug, Clone)]
struct ZipEntry {
    name: String,
    method: u16,
    compressed: usize,
    size: usize,
    local: usize,
}

fn u16_at(d: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(i..i + 2)?.try_into().ok()?))
}

fn u32_at(d: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(i..i + 4)?.try_into().ok()?))
}

/// The entries in a ZIP archive's central directory.
fn zip_entries(d: &[u8]) -> Option<Vec<ZipEntry>> {
    // The end-of-central-directory record is in the last 64 KiB + 22 bytes.
    let from = d.len().saturating_sub(65_557);
    let eocd = (from..d.len().saturating_sub(21))
        .rev()
        .find(|&i| u32_at(d, i) == Some(0x0605_4b50))?;
    let count = u16_at(d, eocd + 10)? as usize;
    let mut at = u32_at(d, eocd + 16)? as usize;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count.min(65_535) {
        if u32_at(d, at)? != 0x0201_4b50 {
            return None;
        }
        let name_len = u16_at(d, at + 28)? as usize;
        let extra = u16_at(d, at + 30)? as usize;
        let comment = u16_at(d, at + 32)? as usize;
        let name = String::from_utf8_lossy(d.get(at + 46..at + 46 + name_len)?).into_owned();
        out.push(ZipEntry {
            name,
            method: u16_at(d, at + 10)?,
            compressed: u32_at(d, at + 20)? as usize,
            size: u32_at(d, at + 24)? as usize,
            local: u32_at(d, at + 42)? as usize,
        });
        at += 46 + name_len + extra + comment;
    }
    Some(out)
}

/// An entry's content (stored or deflated), at most [`MAX_INFLATE`] bytes.
fn zip_read(d: &[u8], e: &ZipEntry) -> Option<Vec<u8>> {
    if u32_at(d, e.local)? != 0x0403_4b50 {
        return None;
    }
    let start =
        e.local + 30 + u16_at(d, e.local + 26)? as usize + u16_at(d, e.local + 28)? as usize;
    let raw = d.get(start..start.checked_add(e.compressed)?)?;
    match e.method {
        0 => Some(raw.to_vec()),
        8 => decompress_to_vec_with_limit(raw, MAX_INFLATE.min(e.size.max(1) * 2 + 1024)).ok(),
        _ => None,
    }
}

/// The text inside `elements` of the named parts, in order.
fn office_text(d: &[u8], parts: &[&str], elements: &[&str], breaks: &[&str]) -> Option<String> {
    let entries = zip_entries(d)?;
    let mut out = String::new();
    let mut budget = MAX_INFLATE;
    for p in parts {
        let Some(e) = entries.iter().find(|e| e.name == *p) else {
            continue;
        };
        if e.size > budget {
            break;
        }
        let xml = zip_read(d, e)?;
        budget -= xml.len().min(budget);
        out.push_str(&markup_text(
            &String::from_utf8_lossy(&xml),
            Some(elements),
            breaks,
        ));
        out.push('\n');
    }
    Some(tidy(&out))
}

// --- PDF ------------------------------------------------------------------------

/// The text shown by a PDF's content streams.
pub fn pdf_text(d: &[u8]) -> String {
    let mut out = String::new();
    let mut budget = MAX_INFLATE;
    let mut at = 0;
    while let Some(s) = find(d, b"stream", at) {
        // The stream's dictionary ends just before "stream".
        let dict_start = rfind(d, b"<<", s).unwrap_or(s);
        let dict = &d[dict_start..s];
        let mut data_start = s + 6;
        if d.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if d.get(data_start) == Some(&b'\n') {
            data_start += 1;
        }
        let Some(end) = find(d, b"endstream", data_start) else {
            break;
        };
        at = end + 9;
        if s >= 3 && &d[s - 3..s] == b"end" {
            continue;
        }
        // Skip images, fonts and other binary streams.
        if contains(dict, b"/Image") || contains(dict, b"/FontFile") || contains(dict, b"/Length1")
        {
            continue;
        }
        let raw = &d[data_start..end];
        let content = if contains(dict, b"/FlateDecode") {
            match decompress_to_vec_zlib_with_limit(raw, budget) {
                Ok(v) => v,
                Err(_) => continue,
            }
        } else if contains(dict, b"/Filter") {
            continue;
        } else {
            raw.to_vec()
        };
        budget = budget.saturating_sub(content.len());
        pdf_content_text(&content, &mut out);
        if budget == 0 || out.len() > MAX_TEXT {
            break;
        }
    }
    tidy(&out)
}

fn find(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    h.get(from..)?
        .windows(n.len())
        .position(|w| w == n)
        .map(|p| p + from)
}

fn rfind(h: &[u8], n: &[u8], before: usize) -> Option<usize> {
    h[..before].windows(n.len()).rposition(|w| w == n)
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// Appends the text of a content stream's text-showing operators.
fn pdf_content_text(c: &[u8], out: &mut String) {
    let mut i = 0;
    let mut pending: Vec<u8> = Vec::new();
    let mut in_text = false;
    while i < c.len() {
        match c[i] {
            b'(' => {
                let (s, next) = pdf_literal(c, i);
                pending.extend_from_slice(&s);
                i = next;
                continue;
            }
            b'[' | b']' | b'<' | b'>' => {}
            b'-' | b'0'..=b'9' | b'.' if in_text => {
                // A kerning adjustment inside TJ: a big gap is a space.
                let start = i;
                while i < c.len() && matches!(c[i], b'-' | b'0'..=b'9' | b'.') {
                    i += 1;
                }
                if let Ok(n) = std::str::from_utf8(&c[start..i])
                    .unwrap_or("")
                    .parse::<f32>()
                    && n < -180.0
                    && !pending.is_empty()
                {
                    pending.push(b' ');
                }
                continue;
            }
            b'%' => {
                while i < c.len() && c[i] != b'\n' && c[i] != b'\r' {
                    i += 1;
                }
            }
            b if b.is_ascii_alphabetic() || b == b'\'' || b == b'"' || b == b'*' => {
                let start = i;
                while i < c.len()
                    && (c[i].is_ascii_alphabetic() || matches!(c[i], b'\'' | b'"' | b'*'))
                {
                    i += 1;
                }
                match &c[start..i] {
                    b"BT" => in_text = true,
                    b"ET" => {
                        in_text = false;
                        out.push('\n');
                    }
                    b"Tj" | b"TJ" => flush(&mut pending, out),
                    b"'" | b"\"" | b"T*" => {
                        out.push('\n');
                        flush(&mut pending, out);
                    }
                    b"Td" | b"TD" | b"Tm" => out.push(' '),
                    _ => pending.clear(),
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
}

fn flush(pending: &mut Vec<u8>, out: &mut String) {
    // Literal strings in simple fonts are (close to) Latin-1.
    out.extend(pending.iter().map(|&b| b as char));
    pending.clear();
}

/// A literal string starting at `c[i] == '('`: its bytes and the index
/// after it.
fn pdf_literal(c: &[u8], mut i: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut depth = 0;
    while i < c.len() {
        let b = c[i];
        match b {
            b'(' => {
                if depth > 0 {
                    out.push(b);
                }
                depth += 1;
            }
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (out, i + 1);
                }
                out.push(b);
            }
            b'\\' => {
                i += 1;
                match c.get(i) {
                    Some(b'n') => out.push(b'\n'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'b' | b'f') => {}
                    Some(d @ b'0'..=b'7') => {
                        let mut v = u32::from(d - b'0');
                        for _ in 0..2 {
                            match c.get(i + 1) {
                                Some(d @ b'0'..=b'7') => {
                                    v = v * 8 + u32::from(d - b'0');
                                    i += 1;
                                }
                                _ => break,
                            }
                        }
                        out.push(v as u8);
                    }
                    Some(b'\r' | b'\n') => {}
                    Some(&x) => out.push(x),
                    None => {}
                }
            }
            _ => out.push(b),
        }
        i += 1;
    }
    (out, c.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal ZIP archive of stored and deflated entries.
    pub(crate) fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (i, (name, data)) in entries.iter().enumerate() {
            let deflate = i % 2 == 1;
            let body = if deflate {
                miniz_oxide::deflate::compress_to_vec(data, 6)
            } else {
                data.to_vec()
            };
            let local = out.len() as u32;
            let method: u16 = if deflate { 8 } else { 0 };
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0]);
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 8]); // time, date, crc
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&body);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&[0; 8]);
            central.extend_from_slice(&(body.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]); // extra, comment, disk, attrs
            central.extend_from_slice(&local.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn text(ct: &str, key: &str, d: &[u8]) -> (Kind, String) {
        extract(ct, key, d).expect("extracted")
    }

    #[test]
    fn html_drops_scripts_and_decodes_entities() {
        let (k, t) = text(
            "text/html",
            "a",
            b"<HTML><head><title>T&amp;C</title><script>var x='<p>no</p>';</script></head>\
              <body><P>Hello&nbsp;<b>world</b> &#x263A;</P><style>p{}</style><div>bye</div></body></HTML>",
        );
        assert_eq!(k, Kind::Html);
        assert_eq!(t, "T&C\nHello world ☺\nbye");
    }

    #[test]
    fn json_xml_and_plain_text() {
        let (_, t) = text(
            "",
            "a.json",
            br#"{"title":"Q3 report","pages":12,"tags":["x"]}"#,
        );
        assert!(t.contains("title: Q3 report") && t.contains("12") && t.contains('x'));
        let (k, t) = text(
            "",
            "a",
            b"<?xml version=\"1.0\"?><a>one<b>two</b><![CDATA[<three>]]></a>",
        );
        assert_eq!(k, Kind::Xml);
        assert_eq!(crate::text::tokens(&t), ["one", "two", "three"]);
        assert_eq!(text("", "notes.md", b"# Title\nbody").1, "# Title\nbody");
        assert!(extract("", "bin", b"\x00\x01\xff").is_none());
        assert!(extract("", "bin", b"abc\0def").is_none());
    }

    #[test]
    fn office_files() {
        let doc = br#"<w:document><w:body><w:p><w:r><w:t>Hello</w:t></w:r><w:r><w:t xml:space="preserve"> there</w:t></w:r></w:p><w:p><w:r><w:t>Second &amp; last</w:t></w:r></w:p></w:body></w:document>"#;
        let d = zip(&[
            ("[Content_Types].xml", b"<Types/>"),
            ("word/document.xml", doc),
        ]);
        assert_eq!(
            text("", "a.docx", &d),
            (Kind::Docx, "Hello there\nSecond & last".into())
        );
        let slide =
            |t: &str| format!("<p:sld><a:p><a:r><a:t>{t}</a:t></a:r></a:p></p:sld>").into_bytes();
        let (s1, s2, s10) = (slide("one"), slide("two"), slide("ten"));
        let d = zip(&[
            ("ppt/slides/slide10.xml", &s10),
            ("ppt/slides/slide2.xml", &s2),
            ("ppt/slides/slide1.xml", &s1),
        ]);
        assert_eq!(
            text("", "a.pptx", &d),
            (Kind::Pptx, "one\n\ntwo\n\nten".into())
        );
        let d = zip(&[(
            "xl/sharedStrings.xml",
            b"<sst><si><t>Revenue</t></si><si><r><t>Q</t></r><r><t>3</t></r></si></sst>",
        )]);
        assert_eq!(text("", "a.xlsx", &d), (Kind::Xlsx, "Revenue\nQ3".into()));
        let d = zip(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("content.xml", b"<office:text><text:h>Title</text:h><text:p>Body <text:span>text</text:span></text:p></office:text>"),
        ]);
        let (k, t) = text("", "a.odt", &d);
        assert_eq!(k, Kind::Odf);
        assert_eq!(crate::text::tokens(&t), ["title", "body", "text"]);
        // Another ZIP file is not a document.
        assert!(extract("", "a.zip", &zip(&[("x.txt", b"x")])).is_none());
    }

    #[test]
    fn pdf_text_streams() {
        let content = b"BT /F1 12 Tf 72 712 Td (Quarterly \\(Q3\\) report) Tj 0 -14 Td [(Reve) 20 (nue) -300 (grew)] TJ ET";
        let compressed = miniz_oxide::deflate::compress_to_vec_zlib(content, 6);
        let mut pdf = b"%PDF-1.4\n1 0 obj << /Length 10 /Filter /FlateDecode >>\nstream\n".to_vec();
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n2 0 obj << /Subtype /Image /Length 3 >>\nstream\n(no) Tj\nendstream\n");
        pdf.extend_from_slice(
            b"3 0 obj << /Length 20 >>\nstream\nBT (plain \\101BC) Tj ET\nendstream\n%%EOF",
        );
        let (k, t) = text("application/pdf", "a.pdf", &pdf);
        assert_eq!(k, Kind::Pdf);
        assert_eq!(t, "Quarterly (Q3) report Revenue grew\nplain ABC");
    }

    #[test]
    fn bombs_are_bounded() {
        let big = vec![b'a'; MAX_INFLATE + 10];
        let d = zip(&[("x", b"x"), ("word/document.xml", &big)]);
        // Over the limit: the part is not read.
        assert!(extract("", "a.docx", &d).is_none_or(|(_, t)| t.len() <= MAX_TEXT));
    }
}
