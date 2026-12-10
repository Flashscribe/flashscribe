//! Buckets made with `mkdir`, as MinIO allows.
//!
//! MinIO treats a top-level directory on a drive as a bucket, and compose
//! files rely on it: Langfuse's runs `mkdir -p /data/langfuse && minio
//! server /data`, so the `langfuse` bucket exists before anything calls
//! CreateBucket. Flashscribe keeps buckets in its metadata, so at startup an
//! empty top-level directory whose name is a valid bucket name becomes a
//! bucket, and the directory is removed. Only empty directories: one with
//! files is someone's data, not an empty bucket to adopt, and is left alone
//! with a warning. Flashscribe's own entries (`meta.redb`, the drive
//! identity, `s-<hex>` shard directories) are never touched.

use std::path::{Path, PathBuf};

/// Whether `name` is one of Flashscribe's own entries at a drive's top level.
fn internal(name: &str) -> bool {
    name.starts_with('.')
        || name == fs_store::META_FILE
        || name
            .strip_prefix("s-")
            .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The directories on `drives` to adopt as buckets (empty ones), and those
/// that look like buckets but hold files (to warn about).
pub fn candidates(drives: &[PathBuf]) -> (Vec<(String, Vec<PathBuf>)>, Vec<PathBuf>) {
    let mut adopt: Vec<(String, Vec<PathBuf>)> = Vec::new();
    let mut nonempty = Vec::new();
    for d in drives {
        let Ok(entries) = std::fs::read_dir(d) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            if internal(&name) || !fs_store::valid_bucket_name(&name) {
                continue;
            }
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let path = e.path();
            if is_empty(&path) {
                match adopt.iter_mut().find(|(n, _)| *n == name) {
                    Some((_, paths)) => paths.push(path),
                    None => adopt.push((name, vec![path])),
                }
            } else {
                nonempty.push(path);
            }
        }
    }
    adopt.sort();
    (adopt, nonempty)
}

fn is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut r| r.next().is_none())
}

/// Creates a bucket for each empty top-level directory and removes the
/// directories. Returns the names of the buckets created.
pub fn adopt<D>(store: &fs_store::ObjectStore<D>, drives: &[PathBuf]) -> Vec<String>
where
    D: fs_core_io::Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    let (adopt, nonempty) = candidates(drives);
    for p in nonempty {
        eprintln!(
            "note: {} is a directory with files, not a bucket; S3 does not see it",
            p.display()
        );
    }
    let mut created = Vec::new();
    for (name, paths) in adopt {
        match store.create_bucket(&name) {
            Ok(()) => created.push(name.clone()),
            Err(fs_store::StoreError::BucketExists) => {}
            Err(e) => {
                eprintln!(
                    "WARNING: could not create bucket {name} for the directory {}: {e}",
                    paths[0].display()
                );
                continue;
            }
        }
        for p in paths {
            // Only if still empty: nothing written meanwhile is lost.
            let _ = std::fs::remove_dir(&p);
        }
    }
    created
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_bucket_named_directories_are_adopted_and_internal_ones_are_not() {
        let root = std::env::temp_dir().join(format!("fs-adopt-{}", std::process::id()));
        let (d1, d2) = (root.join("d1"), root.join("d2"));
        for d in [&d1, &d2] {
            std::fs::create_dir_all(d.join("langfuse")).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::create_dir_all(d1.join("s-0123456789abcdef0123456789abcdef"))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(d1.join("Not_A_Bucket")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(d1.join(".hidden")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(d1.join("with-files")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d1.join("with-files/x"), b"x").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d1.join("plainfile"), b"x").unwrap_or_else(|e| panic!("{e}"));
        let (adopt, nonempty) = candidates(&[d1.clone(), d2.clone()]);
        assert_eq!(
            adopt,
            vec![(
                "langfuse".to_string(),
                vec![d1.join("langfuse"), d2.join("langfuse")]
            )]
        );
        assert_eq!(nonempty, vec![d1.join("with-files")]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
