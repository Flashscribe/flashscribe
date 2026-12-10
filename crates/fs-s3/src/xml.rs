//! Minimal XML writing and the one request body S3 needs us to parse
//! (`DeleteObjects`).

/// Escapes text for XML.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            // Character references keep whitespace-only text (a key of "\n")
            // from being normalised away by XML parsers.
            c if (c as u32) < 0x20 => out.push_str(&format!("&#x{:X};", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Builds an XML document.
#[derive(Debug, Default)]
pub struct Xml {
    out: String,
}

impl Xml {
    /// Starts a document with a root element in the S3 namespace.
    pub fn root(name: &str) -> Self {
        Self {
            out: format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{name} xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            ),
        }
    }
    /// Starts a document with a root element and no namespace.
    pub fn bare(name: &str) -> Self {
        Self {
            out: format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{name}>"),
        }
    }
    /// Opens an element.
    pub fn open(&mut self, name: &str) -> &mut Self {
        self.out.push_str(&format!("<{name}>"));
        self
    }
    /// Closes an element.
    pub fn close(&mut self, name: &str) -> &mut Self {
        self.out.push_str(&format!("</{name}>"));
        self
    }
    /// Writes `<name>text</name>`.
    pub fn elem(&mut self, name: &str, text: impl AsRef<str>) -> &mut Self {
        self.out
            .push_str(&format!("<{name}>{}</{name}>", escape(text.as_ref())));
        self
    }
    /// Writes the element only if `text` is `Some`.
    pub fn opt(&mut self, name: &str, text: Option<impl AsRef<str>>) -> &mut Self {
        if let Some(t) = text {
            self.elem(name, t);
        }
        self
    }
    /// Writes raw, already-escaped markup.
    pub fn raw(&mut self, markup: &str) -> &mut Self {
        self.out.push_str(markup);
        self
    }
    /// Closes the root and returns the document.
    pub fn finish(mut self, root: &str) -> String {
        self.out.push_str(&format!("</{root}>"));
        self.out
    }
}

fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let end = rest[i..].find(';')? + i;
        let ent = &rest[i + 1..end];
        match ent {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let code =
                    if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                        u32::from_str_radix(h, 16).ok()?
                    } else {
                        ent.strip_prefix('#')?.parse().ok()?
                    };
                out.push(char::from_u32(code)?);
            }
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Text of each `<tag>...</tag>` directly inside `xml` (no nesting of the same tag).
pub(crate) fn elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else { break };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

/// The unescaped text of the first `<tag>` element: `Some(None)` if absent,
/// `None` if the document is malformed.
pub fn element_text(xml: &str, tag: &str) -> Option<Option<String>> {
    if !xml.contains('<') {
        return None;
    }
    match elements(xml, tag).first() {
        Some(t) => Some(Some(unescape(t.trim())?)),
        None => Some(None),
    }
}

/// One `<Part>` of a `CompleteMultipartUpload` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletePart {
    /// Part number.
    pub number: u32,
    /// ETag as given (possibly quoted).
    pub etag: String,
    /// `(algorithm, base64)` if the part listed a checksum.
    pub checksum: Option<(String, String)>,
}

/// Parses a `<CompleteMultipartUpload>` body.
pub fn parse_complete(body: &str) -> Option<Vec<CompletePart>> {
    if !body.contains("<CompleteMultipartUpload") {
        return None;
    }
    elements(body, "Part")
        .into_iter()
        .map(|p| {
            let number = elements(p, "PartNumber").first()?.trim().parse().ok()?;
            let etag = unescape(elements(p, "ETag").first()?.trim())?;
            let checksum = ["CRC32", "CRC32C", "CRC64NVME", "SHA1", "SHA256"]
                .iter()
                .find_map(|a| {
                    elements(p, &format!("Checksum{a}"))
                        .first()
                        .map(|v| (a.to_ascii_lowercase(), v.trim().to_string()))
                });
            Some(CompletePart {
                number,
                etag,
                checksum,
            })
        })
        .collect()
}

/// One entry of a `DeleteObjects` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteEntry {
    /// Object key.
    pub key: String,
    /// Version ID, if given.
    pub version_id: Option<String>,
}

/// Parses a `<Delete>` body. Returns entries and the `Quiet` flag.
pub fn parse_delete(body: &str) -> Option<(Vec<DeleteEntry>, bool)> {
    if !body.contains("<Delete") || !body.contains("</Delete>") {
        return None;
    }
    let quiet = elements(body, "Quiet")
        .first()
        .is_some_and(|q| q.trim().eq_ignore_ascii_case("true"));
    let mut entries = Vec::new();
    for obj in elements(body, "Object") {
        let key = unescape(elements(obj, "Key").first()?)?;
        let version_id = match elements(obj, "VersionId").first() {
            Some(v) => Some(unescape(v)?),
            None => None,
        };
        entries.push(DeleteEntry { key, version_id });
    }
    Some((entries, quiet))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_body() {
        let body = r#"<?xml version="1.0"?><Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Object><Key>a&amp;b</Key></Object><Object><Key>&#x263A;x</Key><VersionId>null</VersionId></Object><Quiet>true</Quiet></Delete>"#;
        let (entries, quiet) = parse_delete(body).expect("parse");
        assert!(quiet);
        assert_eq!(
            entries[0],
            DeleteEntry {
                key: "a&b".into(),
                version_id: None
            }
        );
        assert_eq!(
            entries[1],
            DeleteEntry {
                key: "\u{263A}x".into(),
                version_id: Some("null".into())
            }
        );
        assert!(parse_delete("<Nope/>").is_none());
        assert!(parse_delete("<Delete><Object><Key>a&bogus;</Key></Object></Delete>").is_none());
    }

    #[test]
    fn complete_body() {
        let body = "<CompleteMultipartUpload><Part><ETag>&quot;a&quot;</ETag><PartNumber>1</PartNumber></Part><Part><PartNumber>3</PartNumber><ETag>b</ETag></Part></CompleteMultipartUpload>";
        let parts = parse_complete(body).expect("parse");
        assert_eq!((parts[0].number, parts[0].etag.as_str()), (1, "\"a\""));
        assert_eq!(
            (
                parts[1].number,
                parts[1].etag.as_str(),
                parts[1].checksum.clone()
            ),
            (3, "b", None)
        );
        let with = "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>e</ETag><ChecksumSHA256>abc=</ChecksumSHA256></Part></CompleteMultipartUpload>";
        assert_eq!(
            parse_complete(with).expect("parse")[0].checksum,
            Some(("sha256".into(), "abc=".into()))
        );
        assert_eq!(
            parse_complete(
                "<CompleteMultipartUpload><Part><PartNumber>x</PartNumber><ETag>a</ETag></Part></CompleteMultipartUpload>"
            ),
            None
        );
        assert_eq!(parse_complete("<Nope/>"), None);
    }

    #[test]
    fn writer_escapes() {
        let mut x = Xml::root("R");
        x.elem("Key", "a<b>&\"c'\u{1}");
        assert!(
            x.finish("R")
                .ends_with("<Key>a&lt;b&gt;&amp;&quot;c&apos;&#x1;</Key></R>")
        );
    }
}
