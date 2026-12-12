//! A bucket's search index in memory: the documents of its segments,
//! applied in order, with full-text and vector indexes over their chunks.
//!
//! Applying a document replaces the key's earlier chunks, which stay in
//! the indexes as dead entries (filtered out of every search) until the
//! index is rebuilt from a compacted segment. Every chunk has the same
//! number in the text index, the vector index and the chunk table.
//!
//! A search returns candidates, best first, at most one per key (its best
//! chunk). They are only candidates: the server rechecks each against the
//! live metadata and the caller's permissions before returning it.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::bm25::{Fts, Stats};
use crate::graph::{Graph, Hop};
use crate::ivf::{Ivf, Metric};
use crate::segment::{Doc, DocChunk};
use crate::text::tokens;

#[derive(Debug, Clone)]
struct Entry {
    key: Arc<str>,
    version_id: Arc<str>,
    start: u64,
    end: u64,
    text: Box<str>,
    live: bool,
}

#[derive(Debug, Clone)]
struct KeyEntry {
    version_id: Arc<str>,
    etag: String,
    kind: String,
    ids: Vec<u32>,
}

/// A search candidate.
#[derive(Debug, Clone, PartialEq)]
pub struct Candidate {
    /// Object key.
    pub key: String,
    /// The version the index holds for it.
    pub version_id: String,
    /// That version's ETag (with the version, identifies the content
    /// indexed: an unversioned overwrite keeps the version id).
    pub etag: String,
    /// The best chunk's byte range in the extracted text.
    pub start: u64,
    /// End (exclusive).
    pub end: u64,
    /// The best chunk's text.
    pub text: String,
    /// Fused score (higher is better).
    pub score: f32,
}

/// How a query ranks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// BM25 and vectors, fused.
    Hybrid,
    /// BM25 only.
    Text,
    /// Vectors only.
    Vector,
}

/// A search index.
#[derive(Debug, Clone)]
pub struct Index {
    chunks: Vec<Entry>,
    /// Indexed keys: the version seen and its live chunks (none when the
    /// version has nothing to index).
    keys: BTreeMap<String, KeyEntry>,
    fts: Fts,
    ivf: Ivf,
    dead: usize,
    graph: Graph,
}

impl Index {
    /// An empty index for vectors of `dims` dimensions (cosine).
    pub fn new(dims: usize) -> Self {
        Self {
            chunks: Vec::new(),
            keys: BTreeMap::new(),
            fts: Fts::new(),
            ivf: Ivf::new(dims, Metric::Cosine),
            dead: 0,
            graph: Graph::new(),
        }
    }

    /// Vector dimensions.
    pub fn dims(&self) -> usize {
        self.ivf.dims()
    }

    /// Keys indexed.
    pub fn keys(&self) -> usize {
        self.keys.len()
    }

    /// Live chunks.
    pub fn live_chunks(&self) -> usize {
        self.chunks.len() - self.dead
    }

    /// Replaced chunks still held.
    pub fn dead_chunks(&self) -> usize {
        self.dead
    }

    /// The version indexed for `key`, if any (it may have no chunks).
    pub fn version(&self, key: &str) -> Option<&str> {
        self.keys.get(key).map(|e| &*e.version_id)
    }

    /// Every indexed key with its version and ETag, in key order.
    pub fn versions(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.keys
            .iter()
            .map(|(k, e)| (k.as_str(), &*e.version_id, e.etag.as_str()))
    }

    /// The live documents, in key order (vectors as stored: normalised).
    pub fn docs(&self) -> Vec<Doc> {
        self.keys
            .iter()
            .map(|(k, e)| Doc {
                key: k.clone(),
                version_id: e.version_id.to_string(),
                etag: e.etag.clone(),
                kind: e.kind.clone(),
                chunks: e
                    .ids
                    .iter()
                    .map(|&id| {
                        let c = &self.chunks[id as usize];
                        DocChunk {
                            start: c.start,
                            end: c.end,
                            text: c.text.to_string(),
                            vector: if self.ivf.is_live(id) {
                                self.ivf.vector(id).to_vec()
                            } else {
                                Vec::new()
                            },
                        }
                    })
                    .collect(),
                edges: self.graph.owned(k).to_vec(),
            })
            .collect()
    }

    /// Applies a document: the key's chunks become `doc`'s. A document
    /// without a version removes the key; one with a version but no chunk
    /// records that version as having nothing to index.
    pub fn apply(&mut self, doc: &Doc) {
        if let Some(old) = self.keys.remove(&doc.key) {
            for id in old.ids {
                let e = &mut self.chunks[id as usize];
                if e.live {
                    e.live = false;
                    self.dead += 1;
                    self.ivf.remove(id);
                }
            }
        }
        // The model's edges were extracted from the content replaced here.
        self.graph
            .set(&crate::graph::llm_owner(&doc.key), Vec::new());
        if doc.version_id.is_empty() {
            self.graph.set(&doc.key, Vec::new());
            return;
        }
        self.graph.set(&doc.key, doc.edges.clone());
        let key: Arc<str> = doc.key.as_str().into();
        let version: Arc<str> = doc.version_id.as_str().into();
        let mut ids = Vec::with_capacity(doc.chunks.len());
        for c in &doc.chunks {
            let id = self.chunks.len() as u32;
            let fid = self.fts.add(&tokens(&c.text));
            let vector_ok = c.vector.len() == self.ivf.dims();
            let vid = if vector_ok {
                self.ivf.add(&c.vector)
            } else {
                let v = self.ivf.add(&vec![0.0; self.ivf.dims()]);
                self.ivf.remove(v);
                v
            };
            debug_assert!(fid == id && vid == id);
            self.chunks.push(Entry {
                key: key.clone(),
                version_id: version.clone(),
                start: c.start,
                end: c.end,
                text: c.text.as_str().into(),
                live: true,
            });
            ids.push(id);
        }
        self.keys.insert(
            doc.key.clone(),
            KeyEntry {
                version_id: version,
                etag: doc.etag.clone(),
                kind: doc.kind.clone(),
                ids,
            },
        );
    }

    /// The graph's stored edges.
    pub fn graph(&self) -> &Graph {
        &self.graph
    }

    /// Whether `key` is indexed (with a version).
    pub fn contains(&self, key: &str) -> bool {
        self.keys.contains_key(key)
    }

    /// The indexed version and ETag of `key`.
    pub fn indexed(&self, key: &str) -> Option<(&str, &str)> {
        self.keys
            .get(key)
            .map(|e| (&*e.version_id, e.etag.as_str()))
    }

    /// Sets the edges a language model extracted from `key`'s indexed
    /// version (ignored if `key` is not indexed).
    pub fn set_llm_edges(&mut self, key: &str, edges: Vec<crate::graph::Edge>) {
        if self.keys.contains_key(key) {
            self.graph.set(&crate::graph::llm_owner(key), edges);
        }
    }

    /// Whether `key` has a model-extracted layer.
    pub fn has_llm_edges(&self, key: &str) -> bool {
        !self.graph.owned(&crate::graph::llm_owner(key)).is_empty()
    }

    /// Every step from `node` along the given kinds ([`crate::graph::adjacent`]).
    pub fn adjacent(&self, node: &str, kinds: &[&str]) -> Vec<Hop> {
        crate::graph::adjacent(&self.graph, &self.keys, node, kinds)
    }

    /// The normalised mean of `key`'s chunk vectors.
    pub fn key_vector(&self, key: &str) -> Option<Vec<f32>> {
        let e = self.keys.get(key)?;
        crate::graph::mean_vector(
            e.ids
                .iter()
                .filter(|&&id| self.ivf.is_live(id))
                .map(|&id| self.ivf.vector(id)),
        )
    }

    /// The keys whose mean vectors are nearest `v` (normalised), with
    /// their cosine similarity, best first; `skip` is left out.
    pub fn similar_keys(&self, v: &[f32], k: usize, skip: &str) -> Vec<(String, f32)> {
        if v.len() != self.ivf.dims() || k == 0 {
            return Vec::new();
        }
        let nprobe = self.ivf.default_nprobe();
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for (id, _) in self.ivf.search(v, k * 8 + 8, nprobe, |id| {
            let e = &self.chunks[id as usize];
            e.live && &*e.key != skip
        }) {
            let key = self.chunks[id as usize].key.clone();
            if !seen.insert(key.clone()) {
                continue;
            }
            if let Some(m) = self.key_vector(&key) {
                out.push((key.to_string(), crate::graph::cosine(v, &m)));
            }
        }
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        out.truncate(k);
        out
    }

    /// `key`'s chunk that best matches the query (its first chunk when
    /// none matches), as a candidate scored `score`.
    pub fn best_chunk(
        &self,
        key: &str,
        text: Option<&str>,
        vector: Option<&[f32]>,
        score: f32,
    ) -> Option<Candidate> {
        let e = self.keys.get(key)?;
        let mut c = self
            .search(text, vector, 1, |k| k == key)
            .pop()
            .or_else(|| {
                let id = *e.ids.first()?;
                let ch = &self.chunks[id as usize];
                Some(Candidate {
                    key: key.to_string(),
                    version_id: e.version_id.to_string(),
                    etag: e.etag.clone(),
                    start: ch.start,
                    end: ch.end,
                    text: ch.text.to_string(),
                    score,
                })
            })?;
        c.score = score;
        Some(c)
    }

    /// The best candidates, at most `k` and one per key, among live chunks
    /// whose key `keep` accepts. `text` ranks by BM25 and `vector` by
    /// cosine distance; with both (hybrid), the rankings are fused.
    pub fn search(
        &self,
        text: Option<&str>,
        vector: Option<&[f32]>,
        k: usize,
        keep: impl Fn(&str) -> bool,
    ) -> Vec<Candidate> {
        // Several chunks per key may rank: fetch more, then keep each key's
        // best.
        let want = k.saturating_mul(4).max(k + 16);
        let ok = |id: u32| {
            let e = &self.chunks[id as usize];
            e.live && keep(&e.key)
        };
        let mut lists: Vec<Vec<u32>> = Vec::new();
        if let Some(q) = text {
            let terms = tokens(q);
            let stats = Stats::over(&[&self.fts], &terms);
            lists.push(
                self.fts
                    .search(&terms, &stats, want, ok)
                    .into_iter()
                    .map(|h| h.0)
                    .collect(),
            );
        }
        if let Some(v) = vector
            && v.len() == self.ivf.dims()
            && v.iter().any(|&x| x != 0.0)
        {
            let nprobe = self.ivf.default_nprobe();
            lists.push(
                self.ivf
                    .search(v, want, nprobe, ok)
                    .into_iter()
                    .map(|h| h.0)
                    .collect(),
            );
        }
        let fused = crate::rrf::fuse(&lists);
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for (id, score) in fused {
            let e = &self.chunks[id as usize];
            if !seen.insert(e.key.clone()) {
                continue;
            }
            out.push(Candidate {
                key: e.key.to_string(),
                version_id: e.version_id.to_string(),
                etag: self
                    .keys
                    .get(&*e.key)
                    .map(|k| k.etag.clone())
                    .unwrap_or_default(),
                start: e.start,
                end: e.end,
                text: e.text.to_string(),
                score,
            });
            if out.len() == k {
                break;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embed::HashEmbedder;
    use crate::text::chunks;

    fn doc(key: &str, version: &str, text: &str) -> Doc {
        let e = HashEmbedder::default();
        Doc {
            key: key.into(),
            version_id: version.into(),
            etag: String::new(),
            kind: "text".into(),
            chunks: chunks(text, 8, 2)
                .into_iter()
                .map(|c| DocChunk {
                    start: c.start as u64,
                    end: c.end as u64,
                    text: text[c.start..c.end].into(),
                    vector: e.embed(&text[c.start..c.end]),
                })
                .collect(),
            edges: Vec::new(),
        }
    }

    #[test]
    fn replaced_and_removed_keys_never_match() {
        let e = HashEmbedder::default();
        let mut ix = Index::new(e.dims);
        ix.apply(&doc("a", "1", "the quarterly revenue report for the board"));
        ix.apply(&doc(
            "b",
            "1",
            "banana bread recipe with walnuts and quarterly notes",
        ));
        ix.apply(&doc("c", "1", "unrelated words only"));
        let q = "quarterly revenue";
        let qv = e.embed(q);
        let hits = ix.search(Some(q), Some(&qv), 10, |_| true);
        assert_eq!(hits[0].key, "a");
        assert!(hits.iter().all(|h| h.key != "c" || h.score < hits[0].score));
        // A new version replaces the old chunks.
        ix.apply(&doc("a", "2", "nothing about money here"));
        let hits = ix.search(Some(q), Some(&qv), 10, |_| true);
        assert!(hits.iter().all(|h| h.key != "a" || h.version_id == "2"));
        assert_eq!(hits[0].key, "b");
        // Removal.
        ix.apply(&Doc {
            key: "b".into(),
            ..Doc::default()
        });
        let hits = ix.search(Some(q), None, 10, |_| true);
        assert!(hits.iter().all(|h| h.key != "b"));
        assert_eq!(ix.version("b"), None);
        // A version with nothing to index is remembered, without chunks.
        ix.apply(&Doc {
            key: "img".into(),
            version_id: "7".into(),
            ..Doc::default()
        });
        assert_eq!(ix.version("img"), Some("7"));
        // Documents export as applied.
        let docs = ix.docs();
        assert_eq!(
            docs.iter().map(|d| d.key.as_str()).collect::<Vec<_>>(),
            ["a", "c", "img"]
        );
        assert_eq!(docs[0].version_id, "2");
        assert!(docs[2].chunks.is_empty());
        let mut again = Index::new(e.dims);
        for d in &docs {
            again.apply(d);
        }
        assert_eq!(
            again.search(Some("money"), None, 5, |_| true),
            ix.search(Some("money"), None, 5, |_| true)
        );
        assert_eq!(ix.version("a"), Some("2"));
        assert!(ix.dead_chunks() > 0);
        // The filter applies before ranking.
        let hits = ix.search(Some("words"), None, 10, |k| k != "c");
        assert!(hits.is_empty());
    }

    #[test]
    fn one_candidate_per_key() {
        let mut ix = Index::new(HashEmbedder::default().dims);
        let long: String = (0..60).map(|i| format!("alpha w{i} ")).collect();
        ix.apply(&doc("long", "1", &long));
        ix.apply(&doc("short", "1", "alpha"));
        let hits = ix.search(Some("alpha"), None, 10, |_| true);
        assert_eq!(hits.len(), 2);
    }
}
