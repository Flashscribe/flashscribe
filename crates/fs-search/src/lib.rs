//! Search (I2): the algorithms behind permission-correct hybrid search.
//!
//! - [`extract`]: text from documents (plain text, Markdown, HTML, JSON,
//!   CSV, XML, PDF, Office Open XML and OpenDocument files);
//! - [`text`]: tokens, chunks and snippets;
//! - [`bm25`]: the full-text index;
//! - [`embed`]: the built-in model-free embedder;
//! - [`ivf`]: the approximate nearest-neighbour index;
//! - [`rrf`]: hybrid ranking by reciprocal rank fusion;
//! - [`filter`]: S3 Vectors metadata filters;
//! - [`graph`]: the structural graph and its traversals;
//! - [`gnn`]: a graph neural network for reranking and link prediction;
//! - [`segment`]: search segments (Parquet);
//! - [`index`]: a bucket's search index in memory.
//!
//! Nothing here does I/O: the server stores chunks and vectors, rechecks
//! every hit against live metadata and IAM, and keeps the indexes fresh.

pub mod bm25;
pub mod embed;
pub mod extract;
pub mod filter;
pub mod gnn;
pub mod graph;
pub mod index;
pub mod ivf;
pub mod rrf;
pub mod segment;
pub mod text;
