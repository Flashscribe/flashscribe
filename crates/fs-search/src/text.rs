//! Tokens and chunks.
//!
//! A token is a run of alphanumeric characters, lowercased, at most
//! [`MAX_TOKEN`] bytes; a final `s` is dropped from words longer than three
//! letters that do not end in `ss` (a light plural fold, so "reports"
//! matches "report"). The same function tokenizes documents and queries.
//!
//! Documents are cut into chunks of about [`CHUNK_WORDS`] words that
//! overlap by [`OVERLAP_WORDS`], each with its byte range in the text, so a
//! hit can point at the passage that matched.

/// Longest token kept, in bytes.
pub const MAX_TOKEN: usize = 64;
/// Target words per chunk.
pub const CHUNK_WORDS: usize = 200;
/// Words shared by consecutive chunks.
pub const OVERLAP_WORDS: usize = 40;

/// The tokens of `text`, in order.
pub fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (start, end) in word_spans(text) {
        if let Some(t) = normalize(&text[start..end]) {
            out.push(t);
        }
    }
    out
}

/// A word as a token: lowercased and folded; `None` if too long.
pub fn normalize(word: &str) -> Option<String> {
    if word.len() > MAX_TOKEN {
        return None;
    }
    let mut t = word.to_lowercase();
    if t.len() > 3 && t.ends_with('s') && !t.ends_with("ss") && t.is_ascii() {
        t.pop();
    }
    Some(t)
}

/// Byte ranges of the words of `text` (runs of alphanumeric characters).
pub fn word_spans(text: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = None;
    for (i, c) in text.char_indices() {
        if c.is_alphanumeric() {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            spans.push((s, i));
        }
    }
    if let Some(s) = start {
        spans.push((s, text.len()));
    }
    spans
}

/// A chunk of a document: a byte range of its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    /// First byte.
    pub start: usize,
    /// End (exclusive).
    pub end: usize,
}

/// Cuts `text` into chunks of `words` words overlapping by `overlap` (an
/// empty text has no chunk; a text shorter than one chunk is one chunk).
pub fn chunks(text: &str, words: usize, overlap: usize) -> Vec<Chunk> {
    let spans = word_spans(text);
    if spans.is_empty() {
        return Vec::new();
    }
    let words = words.max(1);
    let step = words.saturating_sub(overlap).max(1);
    let mut out = Vec::new();
    let mut first = 0;
    loop {
        let last = (first + words).min(spans.len()) - 1;
        out.push(Chunk {
            start: spans[first].0,
            end: spans[last].1,
        });
        if last + 1 >= spans.len() {
            break;
        }
        first += step;
    }
    out
}

/// A short excerpt of `text` around the first occurrence of any of
/// `terms` (tokens), at most about `width` bytes, cut at word boundaries.
pub fn snippet(text: &str, terms: &[String], width: usize) -> String {
    let spans = word_spans(text);
    let hit = spans
        .iter()
        .position(|&(s, e)| normalize(&text[s..e]).is_some_and(|t| terms.contains(&t)))
        .unwrap_or(0);
    if spans.is_empty() {
        return String::new();
    }
    // Start a few words before the hit, then extend while under the width.
    let first = hit.saturating_sub(8);
    let start = spans[first].0;
    let mut end = spans[first].1;
    for &(_, e) in &spans[first..] {
        if e - start > width {
            break;
        }
        end = e;
    }
    let mut out = String::new();
    if first > 0 {
        out.push('…');
    }
    out.push_str(
        &text[start..end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
    );
    if end < spans[spans.len() - 1].1 {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_fold_case_and_plurals() {
        assert_eq!(
            tokens("Quarterly Reports: the CLASS's bus, É-tudes; x2"),
            [
                "quarterly",
                "report",
                "the",
                "class",
                "s",
                "bus",
                "é",
                "tude",
                "x2"
            ]
        );
        assert!(tokens(&"a".repeat(100)).is_empty());
    }

    #[test]
    fn chunks_overlap_and_cover_the_text() {
        let text: String = (0..450).map(|i| format!("w{i} ")).collect();
        let c = chunks(&text, 200, 40);
        assert_eq!(c.len(), 3);
        assert_eq!(&text[c[0].start..c[0].start + 2], "w0");
        assert!(text[c[1].start..].starts_with("w160 "));
        assert!(text[..c[2].end].ends_with("w449"));
        assert!(chunks("  ,; ", 200, 40).is_empty());
        assert_eq!(chunks("one two", 200, 40), [Chunk { start: 0, end: 7 }]);
    }

    #[test]
    fn snippet_centres_on_a_term() {
        let text: String = (0..100).map(|i| format!("w{i} ")).collect::<String>() + "needle here";
        let s = snippet(&text, &["needle".into()], 60);
        assert!(s.starts_with('…') && s.contains("needle"), "{s}");
    }
}
