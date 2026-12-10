//! The internal RAG evaluation for graph-expanded retrieval (I3's exit
//! criterion): does expanding search hits along the graph find more of
//! what answers a question?
//!
//! The corpus is a synthetic knowledge base, generated deterministically:
//! for each topic, an overview page that names the topic and links to its
//! detail pages; detail pages that hold the facts (in their own words, not
//! the topic's name), tagged with the topic's team; and distractor pages
//! ("news") that mention the topic's name in passing and link nowhere.
//! Two kinds of questions:
//! - **direct**: a question in a detail page's own words; that page is the
//!   answer (expansion should not push it out);
//! - **multi-hop**: a question naming the topic, answered by its detail
//!   pages (and partly by the overview), which share no words with it.
//!
//! The same code as the server's builds the edges (references, tags,
//! `similar_to` by mean embedding) and expands the hits
//! ([`fs_search::graph::expand`], [`fs_search::graph::merge`]). Run with
//! `--nocapture` to see the table.

use std::collections::{BTreeMap, HashMap};

use fs_search::embed::HashEmbedder;
use fs_search::gnn::{Gnn, GraphData, Train};
use fs_search::graph::{self, Access, Checker, Expansion};
use fs_search::index::Index;
use fs_search::segment::{Doc, DocChunk};
use fs_search::text;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn word(rng: &mut Rng) -> String {
    const S: &[&str] = &[
        "ka", "lo", "mi", "ner", "tos", "va", "qui", "dre", "sal", "pon", "ur", "bel", "gim", "fo",
        "zan", "ret", "lix", "mo", "sha", "tev",
    ];
    (0..3).map(|_| S[rng.below(S.len())]).collect()
}

struct Corpus {
    docs: BTreeMap<String, (String, Vec<(String, String)>)>,
    /// (question, relevance by key, multi-hop).
    questions: Vec<(String, HashMap<String, u32>, bool)>,
}

fn corpus(seed: u64, topics: usize) -> Corpus {
    let mut rng = Rng(seed | 1);
    let vocab: Vec<String> = (0..4000).map(|_| word(&mut rng)).collect();
    let background = |rng: &mut Rng, n: usize| -> String {
        (0..n)
            .map(|_| vocab[rng.below(vocab.len())].as_str())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut docs = BTreeMap::new();
    let mut questions = Vec::new();
    for t in 0..topics {
        let name = format!("{} {}", word(&mut rng), word(&mut rng));
        let team = format!("team{}", t % 7);
        let mut details = Vec::new();
        for j in 0..3 {
            let facts: Vec<String> = (0..4).map(|_| word(&mut rng)).collect();
            let key = format!("kb/topic{t}/detail{j}.md");
            let body = format!(
                "{} {} {}",
                background(&mut rng, 60),
                facts.join(" "),
                background(&mut rng, 60)
            );
            docs.insert(key.clone(), (body, vec![("team".into(), team.clone())]));
            questions.push((
                format!("{} {} {}", facts[0], facts[1], facts[2]),
                HashMap::from([(key.clone(), 2)]),
                false,
            ));
            details.push(key);
        }
        let links: Vec<String> = details
            .iter()
            .enumerate()
            .map(|(j, k)| format!("[part {j}](../{})", k.trim_start_matches("kb/")))
            .collect();
        let overview = format!("kb/topic{t}/index.md");
        docs.insert(
            overview.clone(),
            (
                format!(
                    "# {name}\n{name} overview. {} See {}. {}",
                    background(&mut rng, 40),
                    links.join(", "),
                    background(&mut rng, 40)
                ),
                Vec::new(),
            ),
        );
        // Distractors: the name in passing, no links.
        for n in 0..3 {
            docs.insert(
                format!("news/{t}-{n}.md"),
                (
                    format!(
                        "{} {name} {} {name}",
                        background(&mut rng, 50),
                        background(&mut rng, 50)
                    ),
                    Vec::new(),
                ),
            );
        }
        let mut rel: HashMap<String, u32> = details.iter().map(|k| (k.clone(), 2)).collect();
        rel.insert(overview, 1);
        questions.push((format!("{name} details"), rel, true));
    }
    Corpus { docs, questions }
}

fn build(c: &Corpus) -> Index {
    let e = HashEmbedder::default();
    let mut ix = Index::new(e.dims);
    let mut docs: Vec<Doc> = Vec::new();
    for (key, (body, tags)) in &c.docs {
        let chunks = text::chunks(body, text::CHUNK_WORDS, text::OVERLAP_WORDS)
            .into_iter()
            .map(|s| DocChunk {
                start: s.start as u64,
                end: s.end as u64,
                text: body[s.start..s.end].to_string(),
                vector: e.embed(&body[s.start..s.end]),
            })
            .collect();
        let edges = graph::content_edges("kb", key, body, None, tags, &|k| c.docs.contains_key(k));
        docs.push(Doc {
            key: key.clone(),
            version_id: "1".into(),
            etag: "e".into(),
            kind: "markdown".into(),
            chunks,
            edges,
        });
    }
    for d in &docs {
        ix.apply(d);
    }
    // Similarity edges, as the indexer adds them once the chunks are in.
    for d in &mut docs {
        if let Some(v) = ix.key_vector(&d.key) {
            let near = ix.similar_keys(&v, graph::SIMILAR_PER_OBJECT + 1, &d.key);
            d.edges.extend(graph::similar_edges(
                &d.key,
                &near,
                graph::SIMILAR_THRESHOLD,
                graph::SIMILAR_PER_OBJECT,
            ));
        }
        ix.apply(d);
    }
    ix
}

fn dcg(ranked: &[String], rel: &HashMap<String, u32>, k: usize) -> f64 {
    ranked
        .iter()
        .take(k)
        .enumerate()
        .map(|(i, key)| {
            let g = f64::from(*rel.get(key).unwrap_or(&0));
            (2f64.powf(g) - 1.0) / ((i + 2) as f64).log2()
        })
        .sum()
}

fn ndcg(ranked: &[String], rel: &HashMap<String, u32>, k: usize) -> f64 {
    let mut ideal: Vec<(String, u32)> = rel.iter().map(|(k, g)| (k.clone(), *g)).collect();
    ideal.sort_by_key(|x| std::cmp::Reverse(x.1));
    let ideal: Vec<String> = ideal.into_iter().map(|(k, _)| k).collect();
    let best = dcg(&ideal, rel, k);
    if best == 0.0 {
        0.0
    } else {
        dcg(ranked, rel, k) / best
    }
}

fn recall(ranked: &[String], rel: &HashMap<String, u32>, k: usize) -> f64 {
    let wanted = rel.values().filter(|g| **g >= 2).count().max(1);
    let got = ranked
        .iter()
        .take(k)
        .filter(|key| rel.get(*key).is_some_and(|g| *g >= 2))
        .count();
    got as f64 / wanted as f64
}

const K: usize = 10;
const SEEDS: usize = 5;

/// (nDCG@10, recall@10) over (all, direct, multi-hop) questions.
fn evaluate(
    ix: &Index,
    c: &Corpus,
    x: Option<&Expansion>,
    seeds: usize,
    gnn: Option<&Gnn>,
) -> [(f64, f64); 3] {
    let e = HashEmbedder::default();
    let mut sums = [(0.0, 0.0, 0usize); 3];
    for (q, rel, multi) in &c.questions {
        let qv = e.embed(q);
        let hits = ix.search(Some(q), Some(&qv), K, |_| true);
        let base: Vec<String> = hits.iter().map(|h| h.key.clone()).collect();
        let ranked: Vec<String> = match x {
            None => base.clone(),
            Some(x) => {
                let adj = |n: &str, kinds: &[&str]| ix.adjacent(n, kinds);
                let mut all = Checker::new(|_: &str| Access::Fresh);
                let seeds: Vec<(String, f32)> = base
                    .iter()
                    .take(seeds)
                    .enumerate()
                    .map(|(i, k)| (k.clone(), graph::rank_score(i)))
                    .collect();
                let mut ex = graph::expand(&adj, &mut all, &seeds, x);
                if let Some(m) = gnn {
                    m.rerank(&mut ex);
                }
                graph::merge(&base, &ex, K)
                    .into_iter()
                    .map(|(k, _, _)| k)
                    .collect()
            }
        };
        let (n, r) = (ndcg(&ranked, rel, K), recall(&ranked, rel, K));
        for i in [0, if *multi { 2 } else { 1 }] {
            sums[i].0 += n;
            sums[i].1 += r;
            sums[i].2 += 1;
        }
    }
    sums.map(|(n, r, c)| (n / c.max(1) as f64, r / c.max(1) as f64))
}

#[test]
fn graph_expansion_improves_the_rag_evaluation() {
    let c = corpus(0x5eed, 60);
    let ix = build(&c);
    assert!(!ix.graph().is_empty());
    let base = evaluate(&ix, &c, None, SEEDS, None);
    let mut rows = vec![("no expansion".to_string(), base)];
    let mut best_default = None;
    for (hops, decay, seeds) in [
        (1, 0.5, 3),
        (1, 0.5, 5),
        (1, 1.0, 5),
        (2, 0.5, 3),
        (2, 0.5, 5),
        (2, 1.0, 5),
    ] {
        let x = Expansion {
            hops,
            decay,
            ..Expansion::default()
        };
        let r = evaluate(&ix, &c, Some(&x), seeds, None);
        let d = Expansion::default();
        if hops == d.hops && (decay - d.decay).abs() < 1e-6 && seeds == SEEDS {
            best_default = Some(r);
        }
        rows.push((format!("{hops} hop, decay {decay}, {seeds} seeds"), r));
    }
    let model = Gnn::train(&GraphData::from_index(&ix, 64), &Train::default());
    let gnn_row = evaluate(&ix, &c, Some(&Expansion::default()), SEEDS, Some(&model));
    rows.push(("1 hop + GNN rerank".to_string(), gnn_row));
    println!(
        "{} docs, {} questions, {} edges",
        c.docs.len(),
        c.questions.len(),
        ix.graph().len()
    );
    println!(
        "{:<28} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "", "nDCG all", "R@10 all", "nDCG dir", "R@10 dir", "nDCG hop", "R@10 hop"
    );
    for (name, r) in &rows {
        println!(
            "{name:<28} {:>10.3} {:>10.3} {:>10.3} {:>10.3} {:>10.3} {:>10.3}",
            r[0].0, r[0].1, r[1].0, r[1].1, r[2].0, r[2].1
        );
    }
    let d = best_default.expect("the default expansion was evaluated");
    // What was measured (and why expansion is opt-in): better overall and
    // much better on multi-hop questions, at a cost of about 5 points of
    // recall@10 on direct ones. These bounds catch a regression either way.
    assert!(
        d[0].0 > base[0].0 + 0.01,
        "nDCG {:.3} vs {:.3}",
        d[0].0,
        base[0].0
    );
    assert!(
        d[2].1 > base[2].1 + 0.2,
        "multi-hop recall {:.3} vs {:.3}",
        d[2].1,
        base[2].1
    );
    assert!(
        d[1].1 >= base[1].1 - 0.06,
        "direct recall {:.3} vs {:.3}",
        d[1].1,
        base[1].1
    );
}
