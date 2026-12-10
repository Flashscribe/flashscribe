//! Healing: find missing or corrupt shards and rebuild them from the others.

use fs_core_io::{Disk, DiskFile};
use fs_ec::{HASH_LEN, Layout, ShardHeader, block_hash, reconstruct};

use crate::read::{check_header, read_shard};
use crate::{ErasurePart, ObjectStore, Result, Storage, VersionEntry, VersionQuery};

/// What a heal pass found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealReport {
    /// Objects examined.
    pub objects_checked: u64,
    /// Parts examined (objects' and in-progress uploads').
    pub parts_checked: u64,
    /// Shards rebuilt.
    pub shards_rebuilt: u64,
    /// Shards that could not be checked because their drive is offline.
    pub shards_unreachable: u64,
    /// Parts with fewer than `k` good shards (data loss).
    pub parts_unrecoverable: u64,
    /// Metadata replicas restored.
    pub meta_replicas_restored: usize,
    /// Metadata replicas re-verified page by page (deep heals).
    pub meta_replicas_verified: usize,
}

impl HealReport {
    /// Whether every shard on every online drive is now present and verified.
    pub fn is_clean(&self) -> bool {
        self.parts_unrecoverable == 0 && self.shards_unreachable == 0
    }
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Checks every object and upload, rebuilding bad shards. `deep` verifies
    /// every block hash; otherwise shards are checked for presence, header
    /// and size only.
    pub async fn heal(&self, deep: bool) -> Result<HealReport> {
        let mut report = HealReport {
            meta_replicas_restored: self.meta.heal(),
            ..HealReport::default()
        };
        if deep {
            // Bit rot in a metadata replica while running: re-verify each one.
            let (verified, rebuilt) = self.meta.scrub();
            report.meta_replicas_verified = verified;
            report.meta_replicas_restored += rebuilt;
        }
        for (bucket, _) in self.list_buckets()? {
            // Every version (noncurrent ones too) owns shards that must heal.
            let mut marker: Option<(String, String)> = None;
            loop {
                let q = VersionQuery {
                    key_marker: marker.as_ref().map(|m| m.0.clone()),
                    version_id_marker: marker.as_ref().map(|m| m.1.clone()),
                    max_keys: 1000,
                    ..VersionQuery::default()
                };
                let page = self.list_versions(&bucket, &q)?;
                for e in &page.entries {
                    let VersionEntry::Version(key, rec, _) = e else {
                        continue;
                    };
                    marker = Some((key.clone(), rec.version_label().to_string()));
                    if rec.delete_marker {
                        continue;
                    }
                    report.objects_checked += 1;
                    if let Storage::Erasure(info) = &rec.storage {
                        let layout = Layout {
                            k: usize::from(info.k),
                            m: usize::from(info.m),
                            block_size: info.block_size as usize,
                        };
                        let lost_before = report.parts_unrecoverable;
                        for part in &info.parts {
                            self.heal_part(&layout, &info.distribution, part, deep, &mut report)
                                .await;
                        }
                        // Remove anything we rebuilt for a version that was replaced or
                        // deleted meanwhile, but only on proof: a failed lookup must never
                        // delete a live object's shards. (Found by the simulator.)
                        let replaced =
                            match self.head_version(&bucket, key, Some(rec.version_label())) {
                                Ok(now) => now.part_files() != rec.part_files(),
                                Err(crate::StoreError::NoSuchVersion) => true,
                                Err(_) => false,
                            };
                        if replaced {
                            // Its shards may have gone with it: not a loss.
                            report.parts_unrecoverable = lost_before;
                            self.collect_unconditionally(&rec.part_files()).await;
                        }
                    }
                }
                if !page.is_truncated {
                    break;
                }
            }
            for (id, up) in self.meta.list_uploads(&bucket)? {
                let layout = Layout {
                    k: usize::from(up.k),
                    m: usize::from(up.m),
                    block_size: up.block_size as usize,
                };
                let lost_before = report.parts_unrecoverable;
                for part in &up.parts {
                    self.heal_part(&layout, &up.distribution, part, deep, &mut report)
                        .await;
                }
                // Completed or aborted meanwhile: its parts moved or went.
                if report.parts_unrecoverable > lost_before
                    && matches!(self.meta.get_upload(&id), Ok(None))
                {
                    report.parts_unrecoverable = lost_before;
                }
            }
        }
        Ok(report)
    }

    async fn shard_ok(
        &self,
        file: &D::File,
        layout: &Layout,
        part: &ErasurePart,
        i: usize,
        deep: bool,
    ) -> bool {
        if !check_header(file, part, i, layout).await {
            return false;
        }
        if file.len().await.ok() != Some(layout.shard_file_len(part.size)) {
            return false;
        }
        if deep {
            for b in 0..layout.blocks(part.size) {
                if read_shard(file, part, i, layout, b, layout.block_len(part.size, b))
                    .await
                    .is_none()
                {
                    return false;
                }
            }
        }
        true
    }

    async fn heal_part(
        &self,
        layout: &Layout,
        dist: &[u16],
        part: &ErasurePart,
        deep: bool,
        report: &mut HealReport,
    ) {
        report.parts_checked += 1;
        let name = part.file_name();
        let n = layout.n();
        let mut good: Vec<Option<D::File>> = Vec::with_capacity(n);
        let mut bad: Vec<usize> = Vec::new();
        for (i, &drive) in dist.iter().enumerate() {
            let drive = usize::from(drive);
            if !self.is_online(drive) {
                report.shards_unreachable += 1;
                good.push(None);
                continue;
            }
            match self.topo().drives[drive].open(&name).await {
                Ok(f) if self.shard_ok(&f, layout, part, i, deep).await => good.push(Some(f)),
                _ => {
                    good.push(None);
                    bad.push(i);
                }
            }
        }
        if bad.is_empty() {
            return;
        }
        if good.iter().filter(|g| g.is_some()).count() < layout.k {
            report.parts_unrecoverable += 1;
            return;
        }

        // Rebuild into temporary files, then swap them in atomically.
        let tmp = format!("{name}.heal");
        let mut targets: Vec<(usize, usize, D::File)> = Vec::new(); // (shard, drive, file)
        for &i in &bad {
            let drive = usize::from(dist[i]);
            match self.topo().drives[drive].create(&tmp).await {
                Ok(f) => targets.push((i, drive, f)),
                Err(_) => self.take_offline(drive),
            }
        }
        for b in 0..layout.blocks(part.size) {
            let block_len = layout.block_len(part.size, b);
            let mut shards: Vec<Option<Vec<u8>>> = vec![None; n];
            let mut have = 0;
            for (i, g) in good.iter().enumerate() {
                if have == layout.k {
                    break;
                }
                if let Some(f) = g
                    && let Some(bytes) = read_shard(f, part, i, layout, b, block_len).await
                {
                    shards[i] = Some(bytes);
                    have += 1;
                }
            }
            let Ok(all) = reconstruct(layout, block_len, &shards) else {
                report.parts_unrecoverable += 1;
                for (_, drive, _) in &targets {
                    let _ = self.topo().drives[*drive].remove(&tmp).await;
                }
                return;
            };
            for (i, drive, f) in &targets {
                let mut rec = Vec::with_capacity(HASH_LEN + all[*i].len());
                rec.extend_from_slice(&block_hash(&part.id, *i as u16, b, &all[*i]));
                rec.extend_from_slice(&all[*i]);
                if f.write_at(layout.record_offset(b), &rec).await.is_err() {
                    self.take_offline(*drive);
                }
            }
        }
        for (i, drive, f) in targets {
            if !self.is_online(drive) {
                continue;
            }
            let header = ShardHeader {
                object_id: part.id,
                shard_index: i as u16,
                layout: *layout,
                size: part.size,
            };
            let d = &self.topo().drives[drive];
            let ok = f.write_at(0, &header.encode()).await.is_ok()
                && f.sync().await.is_ok()
                && d.rename(&tmp, &name).await.is_ok()
                && d.sync_dir().await.is_ok();
            if ok {
                report.shards_rebuilt += 1;
            } else {
                self.take_offline(drive);
            }
        }
    }
}

impl<D> ObjectStore<D>
where
    D: Disk + Clone + 'static,
    D::File: std::fmt::Debug + 'static,
{
    /// Describes the on-disk state of every shard of an object: per part and
    /// shard, the drive, whether the file opens, its header verifies, its
    /// length, and which blocks pass their hash. For diagnostics.
    pub async fn inspect_object(&self, bucket: &str, key: &str) -> Result<String> {
        let rec = self.head_object(bucket, key)?;
        let Storage::Erasure(info) = &rec.storage else {
            return Ok("inline".into());
        };
        let layout = Layout {
            k: usize::from(info.k),
            m: usize::from(info.m),
            block_size: info.block_size as usize,
        };
        let mut out = String::new();
        for part in &info.parts {
            out.push_str(&format!(
                "part {} {} size {}:\n",
                part.number,
                part.file_name(),
                part.size
            ));
            for (i, &drive) in info.distribution.iter().enumerate() {
                let drive = usize::from(drive);
                let line = match self.topo().drives[drive].open(&part.file_name()).await {
                    Err(e) => format!("open failed: {e}"),
                    Ok(f) => {
                        let header = check_header(&f, part, i, &layout).await;
                        let len = f.len().await.ok();
                        let mut blocks = String::new();
                        for b in 0..layout.blocks(part.size) {
                            let ok =
                                read_shard(&f, part, i, &layout, b, layout.block_len(part.size, b))
                                    .await
                                    .is_some();
                            blocks.push(if ok { '+' } else { 'x' });
                        }
                        format!(
                            "header {header} len {len:?} (want {}) blocks [{blocks}]",
                            layout.shard_file_len(part.size)
                        )
                    }
                };
                out.push_str(&format!(
                    "  shard {i} on drive {drive} (online {}): {line}\n",
                    self.is_online(drive)
                ));
            }
        }
        Ok(out)
    }
}
