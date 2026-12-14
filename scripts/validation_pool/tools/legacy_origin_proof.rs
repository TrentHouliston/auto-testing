//! Inspect frozen legacy PUT and pool metadata with the pinned RustFS codecs.
//! No network, storage writes, raw metadata, or owner identifiers.
#![forbid(unsafe_code)]

use bytes::Bytes;
use rustfs_ecstore::api::{
    capacity::{PoolDecommissionInfo, PoolMeta},
    object::ObjectInfo,
};
use rustfs_filemeta::FileMeta;
use rustfs_utils::http::{
    MINIO_INTERNAL_PREFIX, SUFFIX_ACTUAL_SIZE, SUFFIX_DATA_MOVED, SUFFIX_DATA_MOVED_TAGS, SUFFIX_DATA_MOVEMENT_UPLOAD,
    contains_key_str, internal_key_rustfs, try_get_consistent_str,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::process::ExitCode;
use uuid::Uuid;

const COMMIT: &str = include_str!("legacy-origin-proof.commit");
const MAX_HEAD: u64 = 2 * 1024 * 1024;
type Proof<T> = Result<T, &'static str>;

fn read_head(path: &str, files: &mut HashSet<(u64, u64)>) -> Proof<Bytes> {
    let before = fs::symlink_metadata(path).map_err(|_| "missing metadata head")?;
    if !before.is_file() || !(1..=MAX_HEAD).contains(&before.len()) || !files.insert((before.dev(), before.ino())) {
        return Err("expected distinct bounded regular metadata heads");
    }
    let file = fs::File::open(path).map_err(|_| "cannot open metadata head")?;
    let mut bytes = Vec::new();
    (&file)
        .take(MAX_HEAD + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read metadata head")?;
    let after = file.metadata().map_err(|_| "cannot verify metadata head")?;
    if (after.dev(), after.ino(), after.len(), after.mtime(), after.mtime_nsec())
        != (before.dev(), before.ino(), before.len(), before.mtime(), before.mtime_nsec())
        || bytes.len() as u64 != before.len()
    {
        return Err("metadata head changed during read");
    }
    Ok(Bytes::from(bytes))
}

fn object(raw: &[u8], bucket: &str, key: &str) -> Proof<Value> {
    let meta = FileMeta::load(raw).map_err(|_| "invalid object metadata")?;
    if bucket.is_empty() || bucket.starts_with('.') || key.is_empty() || meta.versions.len() != 1 {
        return Err("expected one ordinary object version");
    }
    let fi = meta
        .into_fileinfo(bucket, key, "", false, true, true)
        .map_err(|_| "missing object version")?;
    let info = ObjectInfo::from_file_info(&fi, bucket, key, false);
    let dir = fi.data_dir.filter(|id| !id.is_nil()).ok_or("missing data directory")?;
    let [part] = fi.parts.as_slice() else {
        return Err("expected one PUT part");
    };
    if !fi.is_valid()
        || fi.deleted
        || fi.mark_deleted
        || fi.versioned
        || fi.version_id.is_some_and(|id| !id.is_nil())
        || fi.mod_time.is_none()
        || fi.size < 0
        || info.is_encrypted()
        || info.is_compressed()
        || !fi.transition_status.is_empty()
        || part.number != 1
        || part.actual_size != fi.size
        || i64::try_from(part.size) != Ok(fi.size)
        || part.encrypted_etag
        || part.checksums.as_ref().is_some_and(|map| !map.is_empty())
        || !info
            .etag
            .as_ref()
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        || contains_key_str(&fi.metadata, SUFFIX_DATA_MOVEMENT_UPLOAD)
    {
        return Err("expected an unversioned plain PUT");
    }
    let marker = |suffix| try_get_consistent_str(&fi.metadata, suffix).map_err(|_| "inconsistent marker aliases");
    let actual = marker(SUFFIX_ACTUAL_SIZE)?;
    if actual.is_some_and(|value| value.parse::<i64>().ok() != Some(fi.size)) {
        return Err("actual size does not match the object");
    }
    let revision = marker("logical-body-revision-v1")?
        .map(Uuid::parse_str)
        .transpose()
        .map_err(|_| "invalid body revision")?;
    let moved = match (marker(SUFFIX_DATA_MOVED)?, marker(SUFFIX_DATA_MOVED_TAGS)?) {
        (None, None) if revision.is_none() => false,
        (Some("true"), Some(tags))
            if tags == format!("v1:{}", info.user_tags)
                && revision.is_some_and(|id| !id.is_nil() && id != dir)
                && [SUFFIX_DATA_MOVED, SUFFIX_DATA_MOVED_TAGS].iter().all(|suffix| {
                    fi.metadata.contains_key(&internal_key_rustfs(suffix))
                        && fi.metadata.contains_key(&format!("{MINIO_INTERNAL_PREFIX}{suffix}"))
                }) =>
        {
            true
        }
        _ => return Err("unverified movement ownership or revision"),
    };
    Ok(json!({
        "dataDir": dir, "logicalBodyRevision": revision, "actualSizePresent": actual.is_some(),
        "moved": moved, "size": fi.size, "shardIndex": fi.erasure.index, "distribution": fi.erasure.distribution,
        "data": fi.erasure.data_blocks, "parity": fi.erasure.parity_blocks
    }))
}

const BUCKET: &str = "expansion-fixtures";
const META_BUCKETS: [&str; 5] = [
    ".rustfs.sys/config",
    ".rustfs.sys/buckets",
    ".rustfs.sys/ilm",
    ".rustfs.sys/s3tables",
    ".rustfs.sys/s3vectors",
];
const NOT_CHECKPOINT: u8 = 3;

async fn snapshot(heads: &[Bytes]) -> Option<PoolMeta> {
    let (first, second) = heads.split_at(heads.len() / 2);
    if first == second {
        return None;
    }
    PoolMeta::read_legacy_origin_snapshot(first, second).await
}

fn source(meta: &PoolMeta) -> Proof<Option<&PoolDecommissionInfo>> {
    let [p0, p1] = meta.pools.as_slice() else {
        return Err("expected exactly two pools");
    };
    if p0.id != 0 || p1.id != 1 || p0.cmd_line == p1.cmd_line {
        return Err("unexpected pool identities");
    }
    Ok(p1.decommission.as_ref())
}

// The five system prefixes drain serially before the fixture bucket starts.
// Do not classify a candidate using its fee or expected progress delta.
fn metadata_boundary(status: &PoolDecommissionInfo) -> bool {
    status.queued_buckets == [BUCKET]
        && status.decommissioned_buckets.len() == META_BUCKETS.len()
        && META_BUCKETS
            .iter()
            .all(|name| status.decommissioned_buckets.iter().any(|done| done == name))
        && !(status.bucket == BUCKET && !status.object.is_empty())
}

fn validate(status: &PoolDecommissionInfo, width: usize, terminal: bool) -> Proof<()> {
    if status.start_time.is_none()
        || status.complete != terminal
        || status.failed
        || status.canceled
        || status.queued
        || status.items_decommission_failed != 0
        || status.bytes_failed != 0
        || !status.terminal_reload_failures.is_empty()
        || !status.unresolved_entries.is_empty()
        || status.capacity_blocked_reason.is_some()
    {
        return Err("unclean decommission state");
    }
    if terminal
        && (!status.queued_buckets.is_empty()
            || status.decommissioned_buckets.len() != META_BUCKETS.len() + 1
            || !META_BUCKETS
                .iter()
                .chain([&BUCKET])
                .all(|name| status.decommissioned_buckets.iter().any(|done| done == name)))
    {
        return Err("terminal bucket inventory is incomplete");
    }
    let ledger = status.capacity_reservation.as_ref().ok_or("missing capacity reservation")?;
    let [target] = ledger.targets.as_slice() else {
        return Err("expected exactly one target allocation");
    };
    if ledger.source_pool_index != 1
        || target.pool_index != 0
        || ledger.source_layout.data.checked_add(ledger.source_layout.parity) != Some(width)
        || target.layout.data.checked_add(target.layout.parity) != Some(width)
        || ledger.released_at.is_some() != terminal
        || ledger.release_reason.as_deref() != terminal.then_some("completed")
    {
        return Err("unexpected reservation identity, layout or release");
    }
    if ledger.pending_target_physical_bytes != 0
        || ledger.inflight_target_physical_bytes != 0
        || target.pending_physical_bytes != 0
        || target.inflight_physical_bytes != 0
        || target.pending_mutation_id.is_some()
        || !target.temporary_mutations.is_empty()
    {
        return Err("unsettled target mutation");
    }
    // Each counter is capped separately. No positive charge may be masked by
    // a saturated source estimate, target estimate or per-target allocation.
    let copies = ledger.temporary_copies.checked_add(1).ok_or("invalid temporary copies")?;
    if ledger.committed_data_bytes >= ledger.source_data_equivalent_bytes
        || ledger.consumed_target_physical_bytes >= ledger.predicted_physical_bytes
        || target.consumed_physical_bytes >= target.reserved_physical_bytes / copies
    {
        return Err("insufficient accounting headroom");
    }
    Ok(())
}

// None means a sampled BEFORE was not the metadata boundary. Every identified
// checkpoint must pass, including one carrying a wrong or unsettled charge.
async fn capacity(before: &[Bytes], after: &[Bytes], count: usize, size: usize) -> Proof<Option<Value>> {
    let width = after.len() / 2;
    let end_meta = snapshot(after)
        .await
        .ok_or("expected two complete, agreeing committed terminal replicas")?;
    let end = source(&end_meta)?.ok_or("missing terminal decommission")?;
    validate(end, width, true)?;
    let Some(start_meta) = snapshot(before).await else {
        return Ok(None);
    };
    let Some(start) = source(&start_meta)?.filter(|s| metadata_boundary(s)) else {
        return Ok(None);
    };
    validate(start, width, false)?;
    let initial = start.capacity_reservation.as_ref().ok_or("missing initial reservation")?;
    let ledger = end.capacity_reservation.as_ref().ok_or("missing terminal reservation")?;
    let from = &initial.targets[0];
    let target = &ledger.targets[0];
    if start_meta.version != end_meta.version
        || start_meta
            .pools
            .iter()
            .zip(&end_meta.pools)
            .any(|(l, r)| l.cmd_line != r.cmd_line)
        || start_meta.pools[1].last_update >= end_meta.pools[1].last_update
        || start.start_time != end.start_time
        || initial.operation_id != ledger.operation_id
        || initial.generation != ledger.generation
        || initial.owner_nonce != ledger.owner_nonce
        || initial.model_version != ledger.model_version
        || initial.created_at != ledger.created_at
        || initial.source_layout != ledger.source_layout
        || initial.source_data_equivalent_bytes != ledger.source_data_equivalent_bytes
        || initial.predicted_physical_bytes != ledger.predicted_physical_bytes
        || from.layout != target.layout
        || from.reserved_physical_bytes != target.reserved_physical_bytes
    {
        return Err("checkpoint does not belong to the same reservation");
    }
    if count == 0
        || size == 0
        || end.items_decommissioned.checked_sub(start.items_decommissioned) != Some(count)
        || end.bytes_done.checked_sub(start.bytes_done) != Some(size)
    {
        return Err("checkpoint progress does not match the full return corpus");
    }
    let delta = |before: usize, after: usize| {
        after
            .checked_sub(before)
            .filter(|n| *n == 0)
            .ok_or("duplicate return changed capacity accounting")
    };
    Ok(Some(json!({
        "version": end_meta.version, "sourcePoolIndex": ledger.source_pool_index,
        "complete": end.complete, "released": ledger.released_at.is_some(),
        "metadataCommittedDataBytes": initial.committed_data_bytes,
        "metadataConsumedPhysicalBytes": initial.consumed_target_physical_bytes,
        "terminalCommittedDataBytes": ledger.committed_data_bytes,
        "terminalConsumedPhysicalBytes": ledger.consumed_target_physical_bytes,
        "returnedObjects": count, "returnedBytes": size,
        "committedDataBytes": delta(initial.committed_data_bytes, ledger.committed_data_bytes)?,
        "consumedTargetPhysicalBytes": delta(initial.consumed_target_physical_bytes, ledger.consumed_target_physical_bytes)?,
        "pendingTargetPhysicalBytes": ledger.pending_target_physical_bytes,
        "inflightTargetPhysicalBytes": ledger.inflight_target_physical_bytes,
        "targets": [{
            "poolIndex": target.pool_index, "data": target.layout.data, "parity": target.layout.parity,
            "consumedPhysicalBytes": delta(from.consumed_physical_bytes, target.consumed_physical_bytes)?,
            "pendingPhysicalBytes": target.pending_physical_bytes,
            "inflightPhysicalBytes": target.inflight_physical_bytes,
            "pendingMutation": target.pending_mutation_id.is_some(),
            "temporaryMutations": target.temporary_mutations.len()
        }]
    })))
}

async fn run(args: &[String]) -> Proof<Option<Value>> {
    let mut files = HashSet::new();
    match args {
        [cmd] if cmd == "identity" => Ok(Some(json!({"commit": COMMIT}))),
        [cmd, path, bucket, key] if cmd == "object" => object(&read_head(path, &mut files)?, bucket, key).map(Some),
        [cmd, width, count, size, paths @ ..] if cmd == "capacity" => {
            let width = width.parse::<usize>().map_err(|_| "invalid pool width")?;
            let count = count.parse::<usize>().map_err(|_| "invalid return count")?;
            let size = size.parse::<usize>().map_err(|_| "invalid return size")?;
            if !(2..=16).contains(&width) || paths.len() != width * 4 || count == 0 || size == 0 {
                return Err("expected a nonempty corpus and four complete equal-width sets");
            }
            let heads = paths
                .iter()
                .map(|path| read_head(path, &mut files))
                .collect::<Proof<Vec<_>>>()?;
            let (before, after) = heads.split_at(2 * width);
            capacity(before, after, count, size).await
        }
        _ => Err("expected identity, object XL_META BUCKET KEY, or capacity WIDTH COUNT SIZE BEFORE_HEADS... FINAL_HEADS..."),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Decoder diagnostics can include metadata. Only fixed error messages are public.
    std::panic::set_hook(Box::new(|_| eprintln!("invalid fixture metadata")));
    match run(&std::env::args().skip(1).collect::<Vec<_>>()).await {
        Ok(None) => ExitCode::from(NOT_CHECKPOINT),
        Ok(Some(value)) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[path = "legacy_origin_proof/tests.rs"]
mod tests;
