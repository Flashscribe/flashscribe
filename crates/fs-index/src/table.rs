//! A metadata table's state and its copy-on-write updates.
//!
//! The key space is cut into ranges: range `i` holds the keys `k` with
//! `after(i) < k <= after(i + 1)` (the first range starts at the smallest
//! key, the last has no end), and each range's versions are in at most one
//! data file. An update rewrites whole ranges: the indexer re-reads every
//! version in a run of adjacent ranges from the live metadata and writes
//! them again, cut into ranges of at most the target size. So a range's
//! file always equals what a full rebuild would write for its keys, and
//! applying a change twice, late or out of order changes nothing.
//!
//! [`State::commit`] then writes a new Iceberg snapshot listing every live
//! file. Snapshots stay for the retention time after being replaced, so a
//! reader that loaded older metadata can still read their files; files no
//! snapshot needs any more are removed after the same delay.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::iceberg::{self, Counts, DataFile, Snapshot};
use crate::rows::Row;

/// A range of keys and its file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    /// Keys after this one (`None`: from the first key).
    pub after: Option<String>,
    /// The range's data file (`None`: no versions).
    pub file: Option<DataFile>,
    /// A hash of the range's rows, to skip rewrites that change nothing.
    pub hash: u64,
}

/// Adjacent ranges to rewrite together: `first..=last`, holding the keys
/// after `after`, up to and including `upto` (`None`: no end).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// First range.
    pub first: usize,
    /// Last range (inclusive).
    pub last: usize,
    /// Keys after this one.
    pub after: Option<String>,
    /// Up to this key (inclusive).
    pub upto: Option<String>,
}

impl Run {
    /// Whether `key` is in the run.
    pub fn contains(&self, key: &str) -> bool {
        self.after.as_deref().is_none_or(|a| key > a)
            && self.upto.as_deref().is_none_or(|u| key <= u)
    }
}

/// A table's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Table UUID.
    pub uuid: String,
    /// Location (`s3://system-bucket/bucket`).
    pub location: String,
    /// Highest sequence number assigned.
    pub last_sequence_number: i64,
    /// Version of the current metadata file (`v<N>.metadata.json`).
    pub metadata_version: u64,
    /// Ranges, in key order.
    pub ranges: Vec<Range>,
    /// Retained snapshots, oldest first.
    pub snapshots: Vec<Snapshot>,
    /// Earlier metadata files: `(replaced at ms, location)`.
    pub metadata_log: Vec<(u64, String)>,
    /// Files to remove: `(not before ms, location)`.
    pub garbage: Vec<(u64, String)>,
    /// Table properties.
    pub properties: BTreeMap<String, String>,
}

/// The files of a commit, to write in order: data files first (written
/// by the caller already), then these, the metadata file last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// `(location, content)`, metadata last.
    pub files: Vec<(String, Vec<u8>)>,
    /// The new metadata file.
    pub metadata_location: String,
    /// The new snapshot.
    pub snapshot_id: i64,
}

/// A hash of rows (FNV-1a over their fields), stable across processes.
pub fn rows_hash(rows: &[Row]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut eat = |b: &[u8]| {
        for x in b.iter().chain(&[0xff]) {
            h = (h ^ u64::from(*x)).wrapping_mul(0x100_0000_01b3);
        }
    };
    for r in rows {
        eat(format!("{r:?}").as_bytes());
    }
    h
}

/// Cuts rows (in key order) into chunks of at most `target` rows, never
/// splitting one key's versions, as `(after, rows)`: the first chunk keeps
/// `after`, each later one starts after the previous chunk's last key.
pub fn chunk(
    after: Option<String>,
    rows: Vec<Row>,
    target: usize,
) -> Vec<(Option<String>, Vec<Row>)> {
    let target = target.max(1);
    let mut out: Vec<(Option<String>, Vec<Row>)> = vec![(after, Vec::new())];
    for r in rows {
        let full = {
            let cur = &out[out.len() - 1].1;
            cur.len() >= target && cur.last().is_some_and(|l| l.key != r.key)
        };
        if full {
            let prev = out[out.len() - 1].1.last().map(|l| l.key.clone());
            out.push((prev, Vec::new()));
        }
        let n = out.len();
        out[n - 1].1.push(r);
    }
    out
}

impl State {
    /// A new, empty table.
    pub fn new(uuid: String, location: String, properties: BTreeMap<String, String>) -> Self {
        Self {
            uuid,
            location,
            last_sequence_number: 0,
            metadata_version: 0,
            ranges: vec![Range {
                after: None,
                file: None,
                hash: rows_hash(&[]),
            }],
            snapshots: Vec::new(),
            metadata_log: Vec::new(),
            garbage: Vec::new(),
            properties,
        }
    }

    /// The current metadata file, if any.
    pub fn metadata_location(&self) -> Option<String> {
        (self.metadata_version > 0).then(|| self.metadata_file(self.metadata_version))
    }

    fn metadata_file(&self, v: u64) -> String {
        format!("{}/metadata/v{v}.metadata.json", self.location)
    }

    /// The range holding `key`.
    pub fn range_of(&self, key: &str) -> usize {
        // The last range whose start is before the key.
        self.ranges
            .partition_point(|r| r.after.as_deref().is_none_or(|a| a < key))
            .saturating_sub(1)
    }

    /// Every range.
    pub fn all(&self) -> BTreeSet<usize> {
        (0..self.ranges.len()).collect()
    }

    /// One run per range: a reconcile rescans every range as it is, so an
    /// up-to-date table keeps its files.
    pub fn each(&self) -> Vec<Run> {
        (0..self.ranges.len())
            .map(|i| Run {
                first: i,
                last: i,
                after: self.ranges[i].after.clone(),
                upto: self.ranges.get(i + 1).and_then(|x| x.after.clone()),
            })
            .collect()
    }

    fn rows(&self, i: usize) -> u64 {
        self.ranges[i].file.as_ref().map_or(0, |f| f.records)
    }

    /// Runs covering the `dirty` ranges, each extended by an adjacent
    /// range with fewer than `small` rows so small ranges merge.
    pub fn plan(&self, dirty: &BTreeSet<usize>, small: u64) -> Vec<Run> {
        let n = self.ranges.len();
        let mut want: BTreeSet<usize> = dirty.iter().copied().filter(|i| *i < n).collect();
        for i in want.clone() {
            if self.rows(i) < small {
                // A small range joins a neighbour.
                if i + 1 < n {
                    want.insert(i + 1);
                } else if i > 0 {
                    want.insert(i - 1);
                }
            } else {
                for j in [i.wrapping_sub(1), i + 1] {
                    if j < n && self.rows(j) < small {
                        want.insert(j);
                    }
                }
            }
        }
        let mut runs: Vec<Run> = Vec::new();
        for i in want {
            match runs.last_mut() {
                Some(r) if r.last + 1 == i => r.last = i,
                _ => runs.push(Run {
                    first: i,
                    last: i,
                    after: None,
                    upto: None,
                }),
            }
        }
        for r in &mut runs {
            r.after = self.ranges[r.first].after.clone();
            r.upto = self.ranges.get(r.last + 1).and_then(|x| x.after.clone());
        }
        runs
    }

    /// Replaces each run's ranges by `new` ones (in order, the first
    /// starting where the run does) and, if anything changed, writes a
    /// snapshot `snapshot_id` at `now_ms`. Returns `None` when every run
    /// came out as it was (never for a table without a snapshot yet). Snapshots and files are kept `retain_ms` after
    /// they stop being current.
    pub fn commit(
        &mut self,
        rewrites: Vec<(Run, Vec<Range>)>,
        snapshot_id: i64,
        now_ms: u64,
        retain_ms: u64,
        sync: [u8; 16],
    ) -> Option<Commit> {
        let mut removed: Vec<DataFile> = Vec::new();
        // A new table always gets its first (possibly empty) snapshot.
        let mut changed = self.metadata_version == 0;
        // Later runs first, so earlier indices stay valid.
        let mut rewrites = rewrites;
        rewrites.sort_by_key(|(r, _)| std::cmp::Reverse(r.first));
        for (run, new) in rewrites {
            let old = &self.ranges[run.first..=run.last];
            let same = old.len() == new.len()
                && old
                    .iter()
                    .zip(&new)
                    .all(|(o, n)| o.after == n.after && o.hash == n.hash);
            if same {
                // Keep the old files; drop any the caller wrote anyway.
                for n in &new {
                    if let Some(f) = &n.file
                        && f.snapshot_id == snapshot_id
                    {
                        self.garbage.push((now_ms, f.path.clone()));
                    }
                }
                continue;
            }
            changed = true;
            for o in old {
                removed.extend(o.file.clone());
            }
            self.ranges.splice(run.first..=run.last, new);
        }
        if !changed {
            return None;
        }
        let seq = self.last_sequence_number + 1;
        // Files added now carry this snapshot's sequence number.
        for r in &mut self.ranges {
            if let Some(f) = &mut r.file
                && f.snapshot_id == snapshot_id
            {
                f.sequence_number = seq;
            }
        }
        let live: Vec<&DataFile> = self.ranges.iter().filter_map(|r| r.file.as_ref()).collect();
        let (manifest, counts) = iceberg::manifest(snapshot_id, &live, &removed, sync);
        let min_seq = live.iter().map(|f| f.sequence_number).min().unwrap_or(seq);
        let manifest_path = format!("{}/metadata/{snapshot_id}-m0.avro", self.location);
        let list_path = format!("{}/metadata/snap-{snapshot_id}.avro", self.location);
        let parent = self.snapshots.last().map(|s| s.id);
        let list = iceberg::manifest_list(
            snapshot_id,
            parent,
            seq,
            &manifest_path,
            manifest.len() as u64,
            min_seq,
            counts,
            sync,
        );
        let total_records: u64 = live.iter().map(|f| f.records).sum();
        let total_size: u64 = live.iter().map(|f| f.size).sum();
        let summary = summary(counts, &live, &removed, total_records, total_size);
        // Retire what readers no longer need, after the retention time.
        for f in &removed {
            self.garbage.push((now_ms + retain_ms, f.path.clone()));
        }
        self.snapshots.push(Snapshot {
            id: snapshot_id,
            parent,
            sequence_number: seq,
            timestamp_ms: now_ms,
            manifest_list: list_path.clone(),
            operation: if removed.is_empty() {
                "append"
            } else {
                "overwrite"
            }
            .into(),
            summary,
        });
        // A snapshot expires once its successor is older than the retention.
        let keep_from = self
            .snapshots
            .windows(2)
            .position(|w| w[1].timestamp_ms + retain_ms > now_ms)
            .unwrap_or(self.snapshots.len() - 1);
        for s in self.snapshots.drain(..keep_from) {
            self.garbage
                .push((now_ms + retain_ms, s.manifest_list.clone()));
            self.garbage.push((
                now_ms + retain_ms,
                format!("{}/metadata/{}-m0.avro", self.location, s.id),
            ));
        }
        if self.metadata_version > 0 {
            let prev = self.metadata_file(self.metadata_version);
            self.metadata_log.push((now_ms, prev));
        }
        let keep_log = self
            .metadata_log
            .iter()
            .position(|(t, _)| t + retain_ms > now_ms)
            .unwrap_or(self.metadata_log.len());
        for (_, f) in self.metadata_log.drain(..keep_log) {
            self.garbage.push((now_ms + retain_ms, f));
        }
        self.last_sequence_number = seq;
        self.metadata_version += 1;
        let metadata_location = self.metadata_file(self.metadata_version);
        let meta = iceberg::metadata_json(&iceberg::Metadata {
            uuid: &self.uuid,
            location: &self.location,
            last_sequence_number: seq,
            last_updated_ms: now_ms,
            snapshots: &self.snapshots,
            metadata_log: &self.metadata_log,
            properties: &self.properties,
        });
        let meta = serde_json::to_vec_pretty(&meta).unwrap_or_default();
        Some(Commit {
            files: vec![
                (manifest_path, manifest),
                (list_path, list),
                (metadata_location.clone(), meta),
            ],
            metadata_location,
            snapshot_id,
        })
    }

    /// Files due for removal at `now_ms` (taken out of the state).
    pub fn take_garbage(&mut self, now_ms: u64) -> Vec<String> {
        let (due, keep): (Vec<_>, Vec<_>) = self.garbage.drain(..).partition(|(t, _)| *t <= now_ms);
        self.garbage = keep;
        due.into_iter().map(|(_, f)| f).collect()
    }

    /// Rows and data files in the current snapshot.
    pub fn totals(&self) -> (u64, u64) {
        let files = self.ranges.iter().filter(|r| r.file.is_some()).count() as u64;
        let rows = self
            .ranges
            .iter()
            .map(|r| r.file.as_ref().map_or(0, |f| f.records))
            .sum();
        (rows, files)
    }
}

fn summary(
    c: Counts,
    live: &[&DataFile],
    removed: &[DataFile],
    total_records: u64,
    total_size: u64,
) -> BTreeMap<String, String> {
    let removed_size: u64 = removed.iter().map(|f| f.size).sum();
    let mut m = BTreeMap::new();
    let mut put = |k: &str, v: u64| {
        m.insert(k.to_string(), v.to_string());
    };
    put("added-data-files", c.added_files);
    put("deleted-data-files", c.deleted_files);
    put("added-records", c.added_rows);
    put("deleted-records", c.deleted_rows);
    put("removed-files-size", removed_size);
    put("total-records", total_records);
    put("total-data-files", live.len() as u64);
    put("total-delete-files", 0);
    put("total-position-deletes", 0);
    put("total-equality-deletes", 0);
    put("total-files-size", total_size);
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(keys: &[&str]) -> Vec<Row> {
        keys.iter()
            .map(|k| Row {
                bucket: "b".into(),
                key: (*k).into(),
                ..Row::default()
            })
            .collect()
    }

    fn file(snap: i64, rows: &[Row]) -> Option<DataFile> {
        (!rows.is_empty()).then(|| DataFile {
            path: format!("s3://t/b/data/{snap}-{}.parquet", rows[0].key),
            size: 10,
            records: rows.len() as u64,
            min_key: rows[0].key.clone(),
            max_key: rows[rows.len() - 1].key.clone(),
            snapshot_id: snap,
            sequence_number: 0,
        })
    }

    /// Rewrites `runs` from `all` (the whole table's rows, by key).
    fn rewrite(
        st: &mut State,
        plan: impl FnOnce(&State) -> Vec<Run>,
        all: &[Row],
        snap: i64,
        now: u64,
    ) -> Option<Commit> {
        let runs = plan(st);
        let mut rw = Vec::new();
        for run in runs {
            let in_run: Vec<Row> = all
                .iter()
                .filter(|r| run.contains(&r.key))
                .cloned()
                .collect();
            let new = chunk(run.after.clone(), in_run, 2)
                .into_iter()
                .map(|(after, rows)| Range {
                    after,
                    file: file(snap, &rows),
                    hash: rows_hash(&rows),
                })
                .collect();
            rw.push((run, new));
        }
        st.commit(rw, snap, now, 100, [0; 16])
    }

    #[test]
    fn chunks_never_split_a_key() {
        let r = rows(&["a", "a", "a", "b", "c", "c", "d"]);
        let c = chunk(None, r, 2);
        let shape: Vec<(Option<String>, Vec<String>)> = c
            .into_iter()
            .map(|(a, rs)| (a, rs.into_iter().map(|r| r.key).collect()))
            .collect();
        assert_eq!(
            shape,
            vec![
                (None, vec!["a".into(), "a".into(), "a".into()]),
                (Some("a".into()), vec!["b".into(), "c".into(), "c".into()]),
                (Some("c".into()), vec!["d".into()]),
            ]
        );
        assert_eq!(
            chunk(Some("x".into()), vec![], 2),
            vec![(Some("x".into()), vec![])]
        );
    }

    #[test]
    fn ranges_find_keys_and_plans_merge_small_neighbours() {
        let mut st = State::new("u".into(), "s3://t/b".into(), BTreeMap::new());
        let all = rows(&["a", "b", "c", "d", "e", "f", "g"]);
        let c =
            rewrite(&mut st, |s: &State| s.plan(&s.all(), 1), &all, 1, 0).expect("first commit");
        assert_eq!(c.metadata_location, "s3://t/b/metadata/v1.metadata.json");
        let afters: Vec<Option<&str>> = st.ranges.iter().map(|r| r.after.as_deref()).collect();
        assert_eq!(afters, vec![None, Some("b"), Some("d"), Some("f")]);
        assert_eq!(st.range_of(""), 0);
        assert_eq!(st.range_of("b"), 0);
        assert_eq!(st.range_of("ba"), 1);
        assert_eq!(st.range_of("zzz"), 3);
        // The last range has one row: with `small` 2 it joins its neighbour.
        let runs = st.plan(&BTreeSet::from([3]), 2);
        assert_eq!(
            runs,
            vec![Run {
                first: 2,
                last: 3,
                after: Some("d".into()),
                upto: None
            }]
        );
        let runs = st.plan(&BTreeSet::from([1]), 1);
        assert_eq!(runs[0].upto.as_deref(), Some("d"));
        assert!(runs[0].contains("c") && runs[0].contains("d") && !runs[0].contains("b"));
    }

    #[test]
    fn incremental_updates_equal_a_rebuild() {
        let mut keys: Vec<String> = (0..40).map(|i| format!("k{:03}", i * 7 % 40)).collect();
        keys.sort();
        let mut all: Vec<Row> = keys
            .iter()
            .map(|k| Row {
                key: k.clone(),
                ..Row::default()
            })
            .collect();
        let mut st = State::new("u".into(), "s3://t/b".into(), BTreeMap::new());
        rewrite(&mut st, |s: &State| s.plan(&s.all(), 1), &all, 1, 0).expect("built");
        // Change, add and remove keys; rewrite only the dirty ranges.
        for (snap, step) in (2..).zip(0..30u64) {
            let k = format!("k{:03}", (step * 13) % 50);
            let dirty = match all.iter().position(|r| r.key == k) {
                Some(i) if step % 3 == 0 => {
                    all.remove(i);
                    k
                }
                Some(i) => {
                    all[i].size = Some(step as i64);
                    k
                }
                None => {
                    all.push(Row {
                        key: k.clone(),
                        ..Row::default()
                    });
                    all.sort_by(|a, b| a.key.cmp(&b.key));
                    k
                }
            };
            let d = BTreeSet::from([st.range_of(&dirty)]);
            rewrite(&mut st, |s: &State| s.plan(&d, 1), &all, snap, step);
        }
        // Every range holds exactly the rows a rebuild gives for its keys.
        for (i, r) in st.ranges.iter().enumerate() {
            let upto = st.ranges.get(i + 1).and_then(|n| n.after.clone());
            let run = Run {
                first: i,
                last: i,
                after: r.after.clone(),
                upto,
            };
            let want: Vec<Row> = all
                .iter()
                .filter(|x| run.contains(&x.key))
                .cloned()
                .collect();
            assert_eq!(r.hash, rows_hash(&want), "range {i}");
        }
        // And a full rebuild of an up-to-date table changes nothing.
        let before = st.clone();
        assert_eq!(rewrite(&mut st, State::each, &all, 999, 1000), None);
        assert_eq!(st.ranges, before.ranges);
    }

    #[test]
    fn snapshots_and_files_expire_after_the_retention() {
        let mut st = State::new("u".into(), "s3://t/b".into(), BTreeMap::new());
        let mut all = rows(&["a", "b"]);
        rewrite(&mut st, |s: &State| s.plan(&s.all(), 1), &all, 1, 0).expect("1");
        all[0].size = Some(1);
        rewrite(&mut st, |s: &State| s.plan(&s.all(), 1), &all, 2, 10).expect("2");
        assert_eq!(st.snapshots.len(), 2);
        assert_eq!(st.snapshots[1].operation, "overwrite");
        assert_eq!(st.metadata_log.len(), 1);
        assert!(st.take_garbage(50).is_empty(), "too early");
        all[1].size = Some(1);
        rewrite(&mut st, |s: &State| s.plan(&s.all(), 1), &all, 3, 200).expect("3");
        // Snapshot 1 was replaced at 10: expired by 200 (retention 100).
        assert_eq!(
            st.snapshots.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![2, 3]
        );
        let g = st.take_garbage(110);
        assert_eq!(g, vec!["s3://t/b/data/1-a.parquet".to_string()]);
        let g = st.take_garbage(400);
        assert!(
            g.contains(&"s3://t/b/metadata/snap-1.avro".to_string()),
            "{g:?}"
        );
        assert!(
            g.contains(&"s3://t/b/metadata/1-m0.avro".to_string()),
            "{g:?}"
        );
        assert!(
            g.contains(&"s3://t/b/metadata/v1.metadata.json".to_string()),
            "{g:?}"
        );
    }
}
