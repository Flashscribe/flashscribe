//! A YAML subset, enough for job files such as MinIO's `mc batch` ones:
//! block mappings and sequences (`- ` items, mappings inside them), plain
//! and quoted scalars, `[]`/`{}` and JSON flow values, comments. No anchors,
//! tags, multi-line strings or documents.

use serde_json::{Map, Value};

struct Line {
    indent: usize,
    text: String,
    no: usize,
}

/// Removes a trailing comment (a `#` outside quotes, at the start or after
/// white space).
fn strip_comment(s: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut prev_space = true;
    for (i, c) in s.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && prev_space => return &s[..i],
            None => {}
        }
        prev_space = c == ' ' || c == '\t';
    }
    s
}

/// Parses a document.
pub fn parse(doc: &str) -> Result<Value, String> {
    let t = doc.trim_start();
    if t.starts_with('{') {
        return serde_json::from_str(t).map_err(|e| format!("JSON: {e}"));
    }
    let mut lines = Vec::new();
    for (no, raw) in doc.lines().enumerate() {
        if raw.trim() == "---" {
            continue;
        }
        if raw.contains('\t') && raw.trim_start().len() < raw.trim_start_matches(' ').len() {
            return Err(format!(
                "line {}: tabs are not allowed in indentation",
                no + 1
            ));
        }
        let s = strip_comment(raw).trim_end();
        if s.trim().is_empty() {
            continue;
        }
        let indent = s.len() - s.trim_start_matches(' ').len();
        lines.push(Line {
            indent,
            text: s[indent..].to_string(),
            no: no + 1,
        });
    }
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    let mut i = 0;
    let ind = lines[0].indent;
    let v = block(&mut lines, &mut i, ind)?;
    if let Some(l) = lines.get(i) {
        return Err(format!("line {}: unexpected indentation", l.no));
    }
    Ok(v)
}

fn is_item(t: &str) -> bool {
    t == "-" || t.starts_with("- ")
}

/// A `key: value` split (the key may be quoted).
fn split_key(t: &str, no: usize) -> Result<Option<(String, String)>, String> {
    let (key, rest) = if let Some(q @ ('"' | '\'')) = t.chars().next() {
        let Some(end) = t[1..].find(q) else {
            return Err(format!("line {no}: unterminated quote"));
        };
        let rest = &t[end + 2..];
        let Some(rest) = rest.strip_prefix(':') else {
            return Ok(None);
        };
        (t[1..=end].to_string(), rest)
    } else {
        let Some(at) = t
            .find(": ")
            .or_else(|| t.ends_with(':').then(|| t.len() - 1))
        else {
            return Ok(None);
        };
        (t[..at].trim().to_string(), &t[at + 1..])
    };
    Ok(Some((key, rest.trim().to_string())))
}

fn block(lines: &mut [Line], i: &mut usize, ind: usize) -> Result<Value, String> {
    if is_item(&lines[*i].text) {
        return seq(lines, i, ind);
    }
    if split_key(&lines[*i].text, lines[*i].no)?.is_none() {
        let l = &lines[*i];
        *i += 1;
        return scalar(&l.text, l.no);
    }
    map(lines, i, ind)
}

fn seq(lines: &mut [Line], i: &mut usize, ind: usize) -> Result<Value, String> {
    let mut out = Vec::new();
    while *i < lines.len() && lines[*i].indent == ind && is_item(&lines[*i].text) {
        let rest = lines[*i].text[1..].trim_start().to_string();
        if rest.is_empty() {
            *i += 1;
            match lines.get(*i) {
                Some(n) if n.indent > ind => {
                    let ni = n.indent;
                    out.push(block(lines, i, ni)?);
                }
                _ => out.push(Value::Null),
            }
        } else {
            // The item's content as a line of its own, further in.
            let off = lines[*i].text.len() - rest.len();
            lines[*i].indent = ind + off;
            lines[*i].text = rest;
            let ni = lines[*i].indent;
            out.push(block(lines, i, ni)?);
        }
    }
    Ok(Value::Array(out))
}

fn map(lines: &mut [Line], i: &mut usize, ind: usize) -> Result<Value, String> {
    let mut out = Map::new();
    while *i < lines.len() && lines[*i].indent == ind && !is_item(&lines[*i].text) {
        let no = lines[*i].no;
        let Some((key, rest)) = split_key(&lines[*i].text, no)? else {
            return Err(format!("line {no}: expected `key: value`"));
        };
        *i += 1;
        let v = if !rest.is_empty() {
            scalar(&rest, no)?
        } else {
            match lines.get(*i) {
                Some(n) if n.indent > ind => {
                    let ni = n.indent;
                    block(lines, i, ni)?
                }
                // A sequence may sit at its key's indentation.
                Some(n) if n.indent == ind && is_item(&n.text) => seq(lines, i, ind)?,
                _ => Value::Null,
            }
        };
        if out.insert(key.clone(), v).is_some() {
            return Err(format!("line {no}: {key} given twice"));
        }
    }
    if let Some(l) = lines.get(*i)
        && l.indent > ind
    {
        return Err(format!("line {}: unexpected indentation", l.no));
    }
    Ok(Value::Object(out))
}

fn scalar(t: &str, no: usize) -> Result<Value, String> {
    let t = t.trim();
    if let Some(s) = t.strip_prefix('"') {
        let s = s
            .strip_suffix('"')
            .ok_or_else(|| format!("line {no}: unterminated quote"))?;
        return serde_json::from_str(&format!("\"{s}\"")).map_err(|e| format!("line {no}: {e}"));
    }
    if let Some(s) = t.strip_prefix('\'') {
        let s = s
            .strip_suffix('\'')
            .ok_or_else(|| format!("line {no}: unterminated quote"))?;
        return Ok(Value::String(s.replace("''", "'")));
    }
    if t.starts_with('[') || t.starts_with('{') {
        return serde_json::from_str(t)
            .map_err(|_| format!("line {no}: only JSON flow values are supported"));
    }
    Ok(match t {
        "~" | "null" | "Null" | "NULL" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => {
            if let Ok(n) = t.parse::<i64>() {
                Value::from(n)
            } else if t.contains('.')
                && let Ok(f) = t.parse::<f64>()
            {
                Value::from(f)
            } else {
                Value::String(t.to_string())
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::parse;
    use serde_json::json;

    #[test]
    fn job_files() {
        let doc = r#"
# A job.
expire:
  apiVersion: v1
  bucket: mybucket # the bucket
  prefix: "logs/"
  rules:
    - type: object
      olderThan: 7d
      tags:
        - key: "name"
          value: 'pick*'
      size:
        lessThan: 10MiB
      purge:
          # retainVersions: 0
    - type: deleted
      createdBefore: "2006-01-02T15:04:05.00Z"
      purge:
        retainVersions: 0
  notify:
    endpoint: "http://x#y"
list:
- a
- [1, 2]
-
  - nested
empty: {}
"#;
        assert_eq!(
            parse(doc).expect("parses"),
            json!({
                "expire": {"apiVersion": "v1", "bucket": "mybucket", "prefix": "logs/",
                    "rules": [
                        {"type": "object", "olderThan": "7d",
                         "tags": [{"key": "name", "value": "pick*"}],
                         "size": {"lessThan": "10MiB"}, "purge": null},
                        {"type": "deleted", "createdBefore": "2006-01-02T15:04:05.00Z",
                         "purge": {"retainVersions": 0}}],
                    "notify": {"endpoint": "http://x#y"}},
                "list": ["a", [1, 2], ["nested"]],
                "empty": {}
            })
        );
        assert_eq!(parse("{\"a\": 1}").expect("json"), json!({"a": 1}));
        assert!(parse("a: 1\n   b: 2\n").is_err());
        assert!(parse("a: 1\na: 2\n").is_err());
    }
}
