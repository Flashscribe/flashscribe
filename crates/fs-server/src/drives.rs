//! Drive identities: which slot of the deployment a drive directory is.
//!
//! Every drive carries `.flashscribe-drive.json` (as MinIO's drives carry
//! `format.json`): the deployment it belongs to, its slot (its index in the
//! store's drive list, which records address) and the deployment's pool
//! table (drives per pool, in slot order) with a version. At startup the
//! drives on the command line are put into their recorded slots, whatever
//! the order of the arguments, and:
//!
//! - a slot no argument supplies is **absent** (a retired pool's drives can
//!   leave the command line; for a pool still in use it is a failed drive);
//! - drives without an identity in an argument group (`{...}` pool) whose
//!   other drives belong to pool P fill P's empty slots (replaced disks);
//! - an argument group with no identified drive is a new pool, appended;
//! - a drive of another deployment, two drives claiming one slot, or a group
//!   mixing pools is refused.
//!
//! A fresh deployment numbers drives in argument order.
//!
//! The table also records which slots hold the metadata replicas (one
//! node: the first drives). Before a retired pool's drives can go, its
//! metadata replicas move: the store schedules the move (`meta_next`) and
//! the next start copies the metadata files, before anything opens them.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The identity file in each drive directory.
pub const FILE: &str = ".flashscribe-drive.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DriveId {
    deployment: String,
    slot: usize,
    pools: Vec<usize>,
    version: u64,
    /// Slots holding the metadata replicas (empty: the first ones).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    meta: Vec<usize>,
    /// A scheduled move of the metadata replicas to these slots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    meta_next: Option<Vec<usize>>,
}

/// Where each slot's drive is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Per slot: the directory, or `None` (absent).
    pub slots: Vec<Option<PathBuf>>,
    /// Drives per pool, in slot order.
    pub pools: Vec<usize>,
    /// Slots holding the metadata replicas.
    pub meta: Vec<usize>,
    deployment: String,
    version: u64,
}

impl Placement {
    /// The pool of `slot`.
    pub fn pool_of(&self, slot: usize) -> usize {
        pool_of(&self.pools, slot)
    }
}

fn pool_of(pools: &[usize], slot: usize) -> usize {
    let mut end = 0;
    for (p, n) in pools.iter().enumerate() {
        end += n;
        if slot < end {
            return p;
        }
    }
    pools.len()
}

fn read(dir: &Path) -> Result<Option<DriveId>, String> {
    match std::fs::read(dir.join(FILE)) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{}: unreadable drive identity: {e}", dir.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

fn write(dir: &Path, id: &DriveId) -> Result<(), String> {
    let tmp = dir.join(format!("{FILE}.tmp"));
    let body = serde_json::to_vec_pretty(id).map_err(|e| e.to_string())?;
    let done = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, dir.join(FILE))?;
        std::fs::File::open(dir)?.sync_all()
    })();
    done.map_err(|e| format!("{}: cannot record the drive identity: {e}", dir.display()))
}

/// Places the drives of `groups` (one group per command-line pool, each a
/// list of directories, which must exist) into their slots, recording
/// identities on drives that lack them or hold an older table.
/// `new_deployment` names a fresh deployment.
pub fn place(groups: &[Vec<PathBuf>], new_deployment: &str) -> Result<Placement, String> {
    let mut ids: Vec<Vec<Option<DriveId>>> = Vec::new();
    for g in groups {
        ids.push(g.iter().map(|d| read(d)).collect::<Result<_, _>>()?);
    }
    let newest = ids
        .iter()
        .flatten()
        .flatten()
        .max_by_key(|i| i.version)
        .cloned();
    let (deployment, mut pools, mut version) = match &newest {
        None => (new_deployment.to_string(), Vec::new(), 0),
        Some(n) => (n.deployment.clone(), n.pools.clone(), n.version),
    };
    let mut meta = newest.as_ref().map(|n| n.meta.clone()).unwrap_or_default();
    let meta_next = newest.as_ref().and_then(|n| n.meta_next.clone());
    for (g, gi) in groups.iter().zip(&ids) {
        for (d, i) in g.iter().zip(gi) {
            if let Some(i) = i
                && i.deployment != deployment
            {
                return Err(format!(
                    "{}: drive of another deployment ({}, not {deployment})",
                    d.display(),
                    i.deployment
                ));
            }
        }
    }
    let total: usize = pools.iter().sum();
    let mut slots: Vec<Option<PathBuf>> = vec![None; total];
    let mut changed = false;
    for (g, gi) in groups.iter().zip(&ids) {
        // The pool this group is, from its identified drives.
        let mut pool = None;
        for (d, i) in g.iter().zip(gi) {
            let Some(i) = i else { continue };
            let p = pool_of(&pools, i.slot);
            if i.slot >= slots.len() {
                return Err(format!(
                    "{}: slot {} is beyond the deployment's {} drives",
                    d.display(),
                    i.slot,
                    slots.len()
                ));
            }
            if pool.is_some_and(|q| q != p) {
                return Err(format!(
                    "{}: this argument mixes drives of pools {} and {p}; give each pool as one argument",
                    d.display(),
                    pool.unwrap_or(0) + 1
                ));
            }
            pool = Some(p);
            if let Some(other) = &slots[i.slot] {
                return Err(format!(
                    "{} and {} both claim drive slot {}",
                    other.display(),
                    d.display(),
                    i.slot
                ));
            }
            slots[i.slot] = Some(d.clone());
        }
        match pool {
            Some(p) => {
                // Unidentified drives replace this pool's missing ones.
                let start: usize = pools[..p].iter().sum();
                let range = start..start + pools[p];
                for (d, i) in g.iter().zip(gi) {
                    if i.is_some() {
                        continue;
                    }
                    let Some(free) = range.clone().find(|s| slots[*s].is_none()) else {
                        return Err(format!(
                            "{}: pool {} already has its {} drives",
                            d.display(),
                            p + 1,
                            pools[p]
                        ));
                    };
                    slots[free] = Some(d.clone());
                    changed = true;
                }
            }
            None => {
                // A new pool.
                pools.push(g.len());
                slots.extend(g.iter().cloned().map(Some));
                changed = true;
            }
        }
    }
    if meta.is_empty() {
        meta = (0..slots.len().min(fs_store::META_REPLICAS)).collect();
    }
    // A scheduled metadata move: copy the files (nothing has them open
    // yet), then record the new slots. Interrupted, it is redone.
    if let Some(next) = meta_next {
        // Replica i moves to new slot i, so the set keeps its replicas and
        // the store's own recovery picks the newest as it would have; one
        // whose drive is missing is restored by that recovery.
        let mut copied = 0;
        for (old, new) in meta.iter().zip(&next) {
            let Some(Some(to)) = slots.get(*new) else {
                return Err(format!("metadata move: drive slot {new} was not given"));
            };
            if let Some(Some(from)) = slots.get(*old) {
                copy_meta(from, to)?;
                copied += 1;
            }
        }
        if copied == 0 {
            return Err(
                "the metadata is to move, but none of its drives was given: add them back for one start"
                    .into(),
            );
        }
        eprintln!(
            "drives: metadata replicas moved from slots {meta:?} to {next:?}; the old drives may now be removed if their pool is retired"
        );
        meta = next;
        changed = true;
    }
    if meta
        .iter()
        .all(|s| slots.get(*s).is_none_or(Option::is_none))
    {
        return Err(format!(
            "none of the drives holding the metadata (slots {meta:?}) was given"
        ));
    }
    if changed {
        version += 1;
    }
    let p = Placement {
        slots,
        pools,
        meta,
        deployment,
        version,
    };
    p.record(None)?;
    Ok(p)
}

impl Placement {
    /// Writes the table to every present drive (where it differs).
    fn record(&self, meta_next: Option<&[usize]>) -> Result<(), String> {
        for (slot, d) in self.slots.iter().enumerate() {
            let Some(d) = d else { continue };
            let want = DriveId {
                deployment: self.deployment.clone(),
                slot,
                pools: self.pools.clone(),
                version: self.version,
                meta: self.meta.clone(),
                meta_next: meta_next.map(<[usize]>::to_vec),
            };
            if read(d)?.as_ref() != Some(&want) {
                write(d, &want)?;
            }
        }
        Ok(())
    }

    /// Schedules moving the metadata replicas to `to` (present slots) at
    /// the next start.
    pub fn schedule_meta_move(&mut self, to: &[usize]) -> Result<(), String> {
        self.version += 1;
        self.record(Some(to))
    }
}

/// Copies the metadata database of drive `from` to drive `to` (through a
/// temporary file, synced, then renamed).
fn copy_meta(from: &Path, to: &Path) -> Result<(), String> {
    let src = from.join(fs_store::META_FILE);
    let dst = to.join(fs_store::META_FILE);
    let tmp = to.join(format!("{}.tmp", fs_store::META_FILE));
    let done = (|| -> std::io::Result<()> {
        std::fs::copy(&src, &tmp)?;
        std::fs::File::open(&tmp)?.sync_all()?;
        std::fs::rename(&tmp, &dst)?;
        std::fs::File::open(to)?.sync_all()
    })();
    done.map_err(|e| format!("metadata move {} -> {}: {e}", src.display(), dst.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs(root: &Path, names: &[&str]) -> Vec<PathBuf> {
        names
            .iter()
            .map(|n| {
                let d = root.join(n);
                std::fs::create_dir_all(&d).expect("dir");
                d
            })
            .collect()
    }

    fn names(p: &Placement) -> Vec<Option<String>> {
        p.slots
            .iter()
            .map(|s| {
                s.as_ref().map(|d| {
                    d.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                })
            })
            .collect()
    }

    #[test]
    fn drives_keep_their_slots_whatever_the_order() {
        let t = tempdir();
        let a = dirs(&t, &["a1", "a2", "a3", "a4"]);
        let p = place(std::slice::from_ref(&a), "dep").expect("fresh");
        assert_eq!(p.pools, vec![4]);
        let mut shuffled = a.clone();
        shuffled.reverse();
        let q = place(&[shuffled], "other").expect("reordered");
        assert_eq!(q.slots, p.slots, "same slots, same deployment");
    }

    #[test]
    fn pools_append_retired_ones_may_go_and_replacements_fill_gaps() {
        let t = tempdir();
        let a = dirs(&t, &["a1", "a2", "a3", "a4"]);
        let b = dirs(&t, &["b1", "b2", "b3", "b4"]);
        place(std::slice::from_ref(&a), "dep").expect("fresh");
        let p = place(&[a.clone(), b.clone()], "x").expect("grown");
        assert_eq!(p.pools, vec![4, 4]);
        assert_eq!(p.pool_of(5), 1);
        // Pool 0 holds the metadata: it cannot simply go.
        assert!(place(std::slice::from_ref(&b), "x").is_err());
        // Once its metadata has moved (scheduled, done at the next start),
        // pool 0's slots may be absent (retired, say).
        for d in &a[..3] {
            std::fs::write(d.join(fs_store::META_FILE), b"meta").expect("meta");
        }
        let mut p = place(&[a.clone(), b.clone()], "x").expect("both");
        assert_eq!(p.meta, vec![0, 1, 2]);
        p.schedule_meta_move(&[4, 5, 6]).expect("schedule");
        let p = place(&[a.clone(), b.clone()], "x").expect("moved");
        assert_eq!(p.meta, vec![4, 5, 6]);
        assert_eq!(
            std::fs::read(b[0].join(fs_store::META_FILE)).expect("copied"),
            b"meta"
        );
        let q = place(std::slice::from_ref(&b), "x").expect("without pool 0");
        assert_eq!(
            names(&q),
            [
                None,
                None,
                None,
                None,
                Some("b1".into()),
                Some("b2".into()),
                Some("b3".into()),
                Some("b4".into())
            ]
        );
        // A replaced disk in pool 1 takes the missing slot.
        let fresh = dirs(&t, &["b3new"]);
        let r = place(
            &[vec![
                b[0].clone(),
                b[1].clone(),
                fresh[0].clone(),
                b[3].clone(),
            ]],
            "x",
        )
        .expect("replaced");
        assert_eq!(names(&r)[6], Some("b3new".into()));
        // Two drives of different pools in one argument: refused.
        assert!(place(&[vec![a[0].clone(), b[0].clone()]], "x").is_err());
        // A drive of another deployment: refused.
        let c = dirs(&t, &["c1"]);
        place(std::slice::from_ref(&c), "other").expect("other deployment");
        assert!(place(&[b.clone(), c], "x").is_err());
    }

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "fs-drives-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }
}
