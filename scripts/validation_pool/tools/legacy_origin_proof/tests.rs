//! Synthetic disk heads only. The reader never starts a server or opens a live drive.
use super::*;
use rustfs_ecstore::api::{
    capacity::PoolDecommissionInfo,
    erasure::{BitrotWriterWrapper, CustomWriter, Erasure},
};
use rustfs_filemeta::FileInfo;
use rustfs_utils::{HashAlgorithm, http::insert_str};
use time::OffsetDateTime;

const WHEN: &str = "2025-01-01T00:00:00Z";

const COUNT: usize = 12;
const SIZE: usize = COUNT * (4 * 1024 * 1024 + 1);

fn fixture_info(bucket: &str, key: &str, size: usize, etag: &str) -> FileInfo {
    let mut info = FileInfo::new_for_object(bucket, key, 2, 2);
    info.volume = bucket.to_string();
    info.name = key.to_string();
    info.data_dir = Some(Uuid::new_v4());
    info.mod_time = Some(OffsetDateTime::from_unix_timestamp(1735689600).unwrap());
    info.size = size as i64;
    info.metadata.insert("etag".to_string(), etag.to_string());
    info.erasure.index = info.erasure.distribution[0];
    info.add_object_part(1, etag.to_string(), size, info.mod_time, info.size, None, None);
    info
}

fn encode(info: FileInfo) -> Bytes {
    let mut meta = FileMeta::new();
    meta.add_version(info).unwrap();
    Bytes::from(meta.marshal_msg().unwrap())
}

#[test]
fn object_preserves_the_missing_marker_and_validates_movement_proof() {
    let mut info = fixture_info("bucket", "key", 4194305, "0123456789abcdef0123456789abcdef");
    let read = |head: FileInfo| object(&encode(head), "bucket", "key");
    let origin = read(info.clone()).unwrap();
    assert_eq!(origin["distribution"], json!(info.erasure.distribution));
    assert_eq!(origin["shardIndex"], origin["distribution"][0]);
    assert_eq!(origin["data"], 2);
    assert_eq!(origin["parity"], 2);
    assert!(origin["logicalBodyRevision"].is_null());
    assert_eq!(origin["actualSizePresent"], false);
    assert_eq!(origin["moved"], false);
    let revision = info.data_dir.unwrap();
    info.data_dir = Some(Uuid::new_v4());
    info.set_data_moved();
    insert_str(&mut info.metadata, "logical-body-revision-v1", revision.to_string());
    insert_str(&mut info.metadata, SUFFIX_ACTUAL_SIZE, info.size.to_string());
    let moved = read(info.clone()).unwrap();
    assert_eq!(moved["logicalBodyRevision"], origin["dataDir"]);
    assert_ne!(moved["dataDir"], origin["dataDir"]);
    assert_eq!(moved["moved"], true);
    assert_eq!(moved["actualSizePresent"], true);
    info.metadata.remove(&internal_key_rustfs(SUFFIX_DATA_MOVED_TAGS));
    assert!(read(info).is_err());
}

// The persisted decommission tuple includes progress fields skipped by the
// public API. Serialize its 22 positions independently of the reader.
struct Progress(PoolDecommissionInfo);

impl serde::Serialize for Progress {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut fields = serializer.serialize_seq(Some(22))?;
        let info = &self.0;
        for value in [
            json!(WHEN),
            json!(0),
            json!(0),
            json!(0),
            json!(info.complete),
            json!(info.failed),
            json!(info.canceled),
            json!(info.queued),
            json!(info.queued_buckets),
            json!(info.decommissioned_buckets),
            json!(info.bucket),
            json!(info.prefix),
            json!(info.object),
            json!(info.items_decommissioned),
            json!(info.items_decommission_failed),
            json!(info.bytes_done),
            json!(info.bytes_failed),
            json!(null),
            json!(info.terminal_reload_failures),
            json!([]),
        ] {
            fields.serialize_element(&value)?;
        }
        fields.serialize_element(&info.capacity_reservation)?;
        fields.serialize_element(&info.capacity_blocked_reason)?;
        fields.end()
    }
}

fn ledger() -> PoolDecommissionInfo {
    let mut status = PoolDecommissionInfo::default();
    status.queued_buckets = vec![BUCKET.to_string()];
    status.decommissioned_buckets = META_BUCKETS.iter().map(|name| name.to_string()).collect();
    status.bucket = ".rustfs.sys".to_string();
    // Five system objects processed, only one billed. The progress counters
    // do not identify the charged subset and cannot substitute for a ledger.
    status.items_decommissioned = 5;
    status.bytes_done = 7798;
    status.capacity_reservation = Some(
        serde_json::from_value(json!({
            "modelVersion": 2, "operationId": Uuid::new_v4(), "generation": 1, "ownerNonce": Uuid::new_v4(),
            "sourcePoolIndex": 1, "sourceLayout": {"data": 2, "parity": 2},
            "sourcePhysicalTotalBytes": 640000000, "sourcePhysicalBytes": 169017344, "sourceDataEquivalentBytes": 84508672,
            "predictedPhysicalBytes": 169017344, "temporaryCopies": 1, "temporaryPhysicalBytes": 169017344,
            "peakPhysicalBytes": 338034688, "committedDataBytes": 1561, "predictionErrorBytes": 0,
            "consumedTargetPhysicalBytes": 3122,
            "createdAt": WHEN, "renewedAt": WHEN, "expiresAt": WHEN,
            "targets": [{
                "consumedPhysicalBytes": 3122,
                "poolIndex": 0, "layout": {"data": 2, "parity": 2}, "physicalTotalAtReservation": 640000000,
                "physicalFreeAtReservation": 640000000, "reservedPhysicalBytes": 338034688,
            }],
        }))
        .unwrap(),
    );
    status
}

fn completed(start: &PoolDecommissionInfo) -> PoolDecommissionInfo {
    let mut status = start.clone();
    status.complete = true;
    status.queued_buckets.clear();
    status.decommissioned_buckets.push(BUCKET.to_string());
    status.bucket.clear();
    status.items_decommissioned += COUNT;
    status.bytes_done += SIZE;
    let reservation = status.capacity_reservation.as_mut().unwrap();
    reservation.released_at = Some(reservation.created_at);
    reservation.release_reason = Some("completed".into());
    status
}

fn payload(status: PoolDecommissionInfo, version: u8, committed: bool) -> Vec<u8> {
    let updated = if status.complete { "2025-01-01T00:00:01Z" } else { WHEN };
    let generation = if status.complete && committed { 2 } else { 1 };
    let pools = ((0, "zero", WHEN, ()), (1, "one", updated, Progress(status)));
    let mut raw = vec![1, 0, version, 0];
    let body = if version == 3 {
        let cluster = Uuid::from_u128(42).to_string();
        let transaction = Uuid::new_v4().to_string();
        rmp_serde::to_vec(&(version, cluster, 1, generation, transaction, committed, pools, ())).unwrap()
    } else {
        rmp_serde::to_vec(&(version, pools)).unwrap()
    };
    raw.extend(body);
    raw
}

async fn heads(raw: &[u8]) -> Vec<Bytes> {
    let etag = hex_simd::encode_to_string(HashAlgorithm::Md5.hash_encode(raw).as_ref(), hex_simd::AsciiCase::Lower);
    let mut info = fixture_info(".rustfs.sys", "pool.bin", raw.len(), &etag);
    insert_str(&mut info.metadata, SUFFIX_ACTUAL_SIZE, raw.len().to_string());
    info.set_inline_data();
    let codec = Erasure::try_new(2, 2, info.erasure.block_size).unwrap();
    let shards = codec.encode_data(raw).unwrap();
    let mut heads = Vec::new();
    for index in info.erasure.distribution.clone() {
        let mut writer =
            BitrotWriterWrapper::new(CustomWriter::new_inline_buffer(), codec.shard_size(), HashAlgorithm::HighwayHash256S);
        writer.write(&shards[index - 1]).await.unwrap();
        writer.shutdown().await.unwrap();
        info.erasure.index = index;
        info.data = Some(writer.into_inline_data().unwrap());
        heads.push(encode(info.clone()));
    }
    heads
}

async fn replicas(raw: &[u8]) -> Vec<Bytes> {
    let mut all = heads(raw).await;
    all.extend(heads(raw).await);
    all
}

async fn pair(status: PoolDecommissionInfo, version: u8) -> Vec<Bytes> {
    replicas(&payload(status, version, true)).await
}

#[tokio::test]
async fn measures_only_the_return_delta_for_both_persisted_versions() {
    for version in [2, 3] {
        for (objects, bytes, billed) in [(5, 7798, 1561), (1, 16, 16), (0, 0, 0)] {
            let mut start = ledger();
            start.items_decommissioned = objects;
            start.bytes_done = bytes;
            let initial = start.capacity_reservation.as_mut().unwrap();
            initial.committed_data_bytes = billed;
            initial.consumed_target_physical_bytes = billed * 2;
            initial.targets[0].consumed_physical_bytes = billed * 2;
            let after = pair(completed(&start), version).await;
            let before = pair(start, version).await;
            let proof = capacity(&before, &after, COUNT, SIZE).await.unwrap().unwrap();
            assert_eq!(proof["version"], version);
            assert_eq!(proof["committedDataBytes"], 0);
            assert_eq!(proof["consumedTargetPhysicalBytes"], 0);
            assert_eq!(proof["targets"][0]["consumedPhysicalBytes"], 0);
            assert_eq!(proof["targets"][0]["pendingMutation"], false);
            assert_eq!(proof["metadataCommittedDataBytes"], billed);
            assert_eq!(proof["metadataConsumedPhysicalBytes"], 2 * billed);
            assert_eq!(proof["terminalCommittedDataBytes"], billed);
            assert_eq!(proof["terminalConsumedPhysicalBytes"], 2 * billed);
            assert_eq!(proof["returnedObjects"], COUNT);
            assert_eq!(proof["returnedBytes"], SIZE);
            assert!(!proof.to_string().contains("owner"));
        }
    }
}

#[tokio::test]
async fn requires_complete_committed_consensus_even_when_a_quorum_survives() {
    for version in [2, 3] {
        let start = ledger();
        let before = pair(start.clone(), version).await;
        let after = pair(completed(&start), version).await;
        let mut duplicated = after[..4].to_vec();
        duplicated.extend_from_slice(&after[..4]);
        let mut reversed = after.clone();
        reversed.swap(4, 5);
        let mut mixed = after.clone();
        mixed[4] = before[4].clone();
        let mut divergent = after.clone();
        divergent[4..].clone_from_slice(&before[4..]);
        for bad in [duplicated, reversed, mixed, divergent, after[1..].to_vec()] {
            assert!(capacity(&before, &bad, COUNT, SIZE).await.is_err());
            assert!(capacity(&bad, &after, COUNT, SIZE).await.unwrap().is_none());
        }
    }
    let start = ledger();
    let pending = replicas(&payload(start.clone(), 3, false)).await;
    let after = pair(completed(&start), 3).await;
    assert!(capacity(&pending, &after, COUNT, SIZE).await.unwrap().is_none());
    assert!(capacity(&pair(start, 3).await, &pending, COUNT, SIZE).await.is_err());
}

#[tokio::test]
async fn skips_only_non_boundary_samples() {
    let start = ledger();
    let after = pair(completed(&start), 3).await;
    let mut early = start.clone();
    early.queued_buckets.push(early.decommissioned_buckets.pop().unwrap());
    let mut active = start.clone();
    active.bucket = BUCKET.to_string();
    active.object = "object-in-flight".to_string();
    for other in [early, active, completed(&start)] {
        assert!(capacity(&pair(other, 3).await, &after, COUNT, SIZE).await.unwrap().is_none());
    }
    let before = pair(start, 3).await;
    assert!(capacity(&before, &after, COUNT + 1, SIZE).await.is_err());
    assert!(capacity(&before, &after, COUNT, SIZE - 1).await.is_err());
}

#[tokio::test]
async fn any_identified_checkpoint_mismatch_is_fatal() {
    let start = ledger();
    for change in [
        "operation",
        "generation",
        "owner",
        "saturated",
        "pending",
        "inflight",
        "temporary",
        "pending_id",
        "physical_saturation",
        "blocked",
        "failed",
        "reload",
        "committed",
        "consumed",
        "rollback",
        "release",
        "premature",
        "inventory",
    ] {
        let mut candidate = start.clone();
        let mut final_status = completed(&start);
        let initial = candidate.capacity_reservation.as_mut().unwrap();
        let reservation = final_status.capacity_reservation.as_mut().unwrap();
        match change {
            "operation" => initial.operation_id = Uuid::new_v4(),
            "generation" => initial.generation += 1,
            "owner" => initial.owner_nonce = Uuid::new_v4(),
            "saturated" => {
                initial.committed_data_bytes = initial.source_data_equivalent_bytes;
                reservation.committed_data_bytes = initial.committed_data_bytes;
            }
            "pending" => {
                initial.pending_target_physical_bytes = 2;
                initial.targets[0].pending_physical_bytes = 2;
                initial.targets[0].pending_mutation_id = Some(Uuid::new_v4());
            }
            "inflight" => {
                reservation.observed_target_physical_bytes = 2;
                reservation.inflight_target_physical_bytes = 2;
                reservation.targets[0].observed_physical_bytes = 2;
                reservation.targets[0].inflight_physical_bytes = 2;
            }
            "temporary" => {
                // A target-fence marker can hold a zero-byte intent.
                reservation.targets[0]
                    .temporary_mutations
                    .push(serde_json::from_value(json!({"mutationId": Uuid::new_v4(), "physicalBytes": 0})).unwrap());
            }
            "pending_id" => initial.targets[0].pending_mutation_id = Some(Uuid::new_v4()),
            "physical_saturation" => {
                for ledger in [initial, reservation] {
                    ledger.consumed_target_physical_bytes = ledger.predicted_physical_bytes;
                    ledger.targets[0].consumed_physical_bytes = ledger.predicted_physical_bytes;
                }
            }
            "blocked" => candidate.capacity_blocked_reason = Some("blocked".into()),
            "failed" => final_status.items_decommission_failed = 1,
            "reload" => final_status.terminal_reload_failures.push("failed".into()),
            "committed" => reservation.committed_data_bytes += 1,
            "consumed" => {
                reservation.consumed_target_physical_bytes += 2;
                reservation.targets[0].consumed_physical_bytes += 2;
            }
            "rollback" => reservation.committed_data_bytes -= 1,
            "release" => {
                reservation.released_at = None;
                reservation.release_reason = None;
            }
            "premature" => {
                initial.released_at = reservation.released_at;
                initial.release_reason = reservation.release_reason.clone();
            }
            "inventory" => final_status.decommissioned_buckets[0] = BUCKET.into(),
            _ => unreachable!(),
        }
        let before = pair(candidate, 3).await;
        let after = pair(final_status, 3).await;
        assert!(snapshot(&before).await.is_some(), "{change} before");
        assert!(snapshot(&after).await.is_some(), "{change} after");
        assert!(capacity(&before, &after, COUNT, SIZE).await.is_err(), "{change}");
    }
}

#[tokio::test]
async fn command_line_requires_four_distinct_ordered_groups() {
    let path = tempfile::tempdir().unwrap();
    let start = ledger();
    let mut heads = pair(start.clone(), 3).await;
    heads.extend(pair(completed(&start), 3).await);
    let mut args = vec!["capacity".to_string(), "4".to_string(), COUNT.to_string(), SIZE.to_string()];
    for (index, head) in heads.iter().enumerate() {
        let file = path.path().join(format!("{index}.meta"));
        fs::write(&file, head).unwrap();
        args.push(file.to_str().unwrap().to_owned());
    }
    assert!(run(&args).await.unwrap().is_some());
    args.swap(4, 5);
    assert!(run(&args).await.unwrap().is_none());
    args.swap(4, 5);
    args[5] = args[4].clone();
    assert!(run(&args).await.is_err());
    args.pop();
    assert!(run(&args).await.is_err());
}
