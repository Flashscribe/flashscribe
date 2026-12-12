//! Full-text index with BM25 ranking.
//!
//! One [`Fts`] indexes the chunks of one data file of a search table (see
//! the crate docs). A query spans several, so the statistics BM25 needs
//! (document count, average length, document frequency of each query
//! term) are summed over all of them first ([`Stats::over`]) and every
//! index scores with the same numbers: a chunk's score does not depend on
//! which file it is in.

use std::collections::{BTreeMap, HashMap};

/// BM25's term-frequency saturation.
pub const K1: f32 = 1.2;
/// BM25's length normalisation.
pub const B: f32 = 0.75;

/// The inverted index of a set of documents (chunks), numbered from 0 in
/// the order added.
#[derive(Debug, Clone, Default)]
pub struct Fts {
    /// Postings: (document, term frequency), by document.
    terms: BTreeMap<String, Vec<(u32, u32)>>,
    /// Tokens per document.
    lens: Vec<u32>,
    total: u64,
}

/// Collection statistics for one query.
#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    /// Documents.
    pub docs: u64,
    /// Average tokens per document.
    pub avg_len: f32,
    /// Inverse document frequency of each query term.
    pub idf: Vec<f32>,
}

impl Stats {
    /// The statistics of `terms` over all of `indexes`.
    pub fn over(indexes: &[&Fts], terms: &[String]) -> Stats {
        let docs: u64 = indexes.iter().map(|f| f.lens.len() as u64).sum();
        let total: u64 = indexes.iter().map(|f| f.total).sum();
        let idf = terms
            .iter()
            .map(|t| {
                let df: u64 = indexes.iter().map(|f| f.df(t) as u64).sum();
                idf(docs, df)
            })
            .collect();
        Stats {
            docs,
            avg_len: if docs == 0 {
                1.0
            } else {
                (total as f32 / docs as f32).max(1.0)
            },
            idf,
        }
    }
}

fn idf(docs: u64, df: u64) -> f32 {
    let (n, df) = (docs as f32, df as f32);
    (1.0 + (n - df + 0.5) / (df + 0.5)).ln()
}

impl Fts {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a document given as its tokens; returns its number.
    pub fn add(&mut self, tokens: &[String]) -> u32 {
        let doc = self.lens.len() as u32;
        let mut tf: HashMap<&str, u32> = HashMap::new();
        for t in tokens {
            *tf.entry(t).or_default() += 1;
        }
        for (t, n) in tf {
            self.terms.entry(t.to_owned()).or_default().push((doc, n));
        }
        self.lens.push(tokens.len() as u32);
        self.total += tokens.len() as u64;
        doc
    }

    /// Documents indexed.
    pub fn len(&self) -> usize {
        self.lens.len()
    }

    /// Whether no document is indexed.
    pub fn is_empty(&self) -> bool {
        self.lens.is_empty()
    }

    /// Documents containing `term`.
    pub fn df(&self, term: &str) -> usize {
        self.terms.get(term).map_or(0, Vec::len)
    }

    /// The best `k` documents for `terms` (query tokens, `stats` from
    /// [`Stats::over`] for the same terms) among those `keep` accepts, best
    /// first; ties go to the lower document number.
    pub fn search(
        &self,
        terms: &[String],
        stats: &Stats,
        k: usize,
        keep: impl Fn(u32) -> bool,
    ) -> Vec<(u32, f32)> {
        let mut scores: HashMap<u32, f32> = HashMap::new();
        for (t, idf) in terms.iter().zip(&stats.idf) {
            let Some(postings) = self.terms.get(t) else {
                continue;
            };
            for &(doc, tf) in postings {
                let tf = tf as f32;
                let len = self.lens[doc as usize] as f32;
                let norm = K1 * (1.0 - B + B * len / stats.avg_len);
                *scores.entry(doc).or_default() += idf * tf * (K1 + 1.0) / (tf + norm);
            }
        }
        let mut hits: Vec<(u32, f32)> = scores.into_iter().filter(|&(d, _)| keep(d)).collect();
        hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        hits.truncate(k);
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::tokens;

    fn index(docs: &[&str]) -> Fts {
        let mut f = Fts::new();
        for d in docs {
            f.add(&tokens(d));
        }
        f
    }

    #[test]
    fn ranks_rarer_and_denser_terms_first() {
        let f = index(&[
            "the cat sat on the mat",
            "the dog chased the cat around the cat tree",
            "a quarterly report about dogs",
            "nothing relevant here at all",
        ]);
        let q = tokens("cat report");
        let s = Stats::over(&[&f], &q);
        let hits = f.search(&q, &s, 10, |_| true);
        let order: Vec<u32> = hits.iter().map(|h| h.0).collect();
        assert_eq!(order, [2, 1, 0]);
        // The filter drops documents, not their statistics.
        let hits = f.search(&q, &s, 10, |d| d != 2);
        assert_eq!(hits[0].0, 1);
    }

    #[test]
    fn split_indexes_score_like_one() {
        let docs = [
            "alpha beta gamma",
            "beta beta delta",
            "gamma epsilon",
            "alpha alpha alpha zeta",
            "delta beta",
        ];
        let whole = index(&docs);
        let (a, b) = (index(&docs[..2]), index(&docs[2..]));
        let q = tokens("alpha beta delta");
        let s1 = Stats::over(&[&whole], &q);
        let s2 = Stats::over(&[&a, &b], &q);
        assert_eq!(s1, s2);
        let one = whole.search(&q, &s1, 10, |_| true);
        let mut two: Vec<(u32, f32)> = a.search(&q, &s2, 10, |_| true);
        two.extend(
            b.search(&q, &s2, 10, |_| true)
                .into_iter()
                .map(|(d, s)| (d + 2, s)),
        );
        two.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(&y.0)));
        assert_eq!(one, two);
    }
}
