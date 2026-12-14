"""Rebalance legacy single PUTs and return them to their intact originals."""

import json
import subprocess
from uuid import UUID

from . import expansion_gate as pool
from . import upgrade_origin_checkpoints as checkpoints
from .pool_status import decommission_complete, decommission_entry
from .upgrade_integrity import Ledger, create_fixture_bucket, payload, put, wait_fixture_write_quorum
from .upgrade_origin_disk import snapshot

ORIGIN_CASE = "legacy-origin-decommission"
# Stay above the small-write fast grant threshold even on larger test disks.
MIN_BYTES = 4 * 1024 * 1024 + 1


def seed_origins(s3, count, size, phases, *, node):
    """Keep all user objects in one bucket and return duplicates only."""
    create_fixture_bucket(s3, pool.BUCKET, phases, node=node)
    objects = {}
    for index in range(count):
        key = f"before/{index:03d}"
        _, objects[key] = put(s3, pool.BUCKET, key, payload(key, max(size, MIN_BYTES)))
    return Ledger(plain={pool.BUCKET: objects})


def read_proof(reader, command, *args):
    process = subprocess.run([reader, command, *map(str, args)], capture_output=True, check=False, timeout=60)
    pool.require(process.returncode == 0, f"Offline {command} proof rejected the fixture")
    document = json.loads(process.stdout)
    pool.require(isinstance(document, dict), f"Expected a {command} proof")
    return document


def check_reader(reader, commit):
    pool.require(reader is not None and commit, "Legacy return requires --origin-reader and a pinned target source SHA")
    pool.require(read_proof(reader, "identity") == {"commit": commit}, "Reader and target commits differ")
    return {"commit": commit, "sha256": pool.sha256(reader)}


def nonnegative(document, name):
    value = document.get(name)
    pool.require(type(value) is int and value >= 0, f"Missing or invalid {name}")
    return value


def verify_capacity(proof, profile, count, size):
    pool.require(count > 0 and size > 0 and nonnegative(proof, "returnedObjects") == count
                 and nonnegative(proof, "returnedBytes") == size, "Unexpected return progress after metadata migration")
    for field in ("CommittedDataBytes", "ConsumedPhysicalBytes"):
        pool.require(nonnegative(proof, "metadata" + field) == nonnegative(proof, "terminal" + field),
                     f"Returning duplicates changed {field}")
    pool.require(nonnegative(proof, "version") in (2, 3) and nonnegative(proof, "sourcePoolIndex") == 1
                 and proof.get("complete") is True and proof.get("released") is True,
                 "Expected a committed, completed and released reservation for pool 1")
    for field in ("committedDataBytes", "consumedTargetPhysicalBytes", "pendingTargetPhysicalBytes",
                  "inflightTargetPhysicalBytes"):
        pool.require(nonnegative(proof, field) == 0, f"Returning duplicates charged {field}")
    targets = proof.get("targets")
    pool.require(isinstance(targets, list) and len(targets) == 1, "Expected exactly one capacity target")
    target = targets[0]
    pool.require(isinstance(target, dict) and nonnegative(target, "poolIndex") == 0
                 and nonnegative(target, "data") == profile.stripe_width - profile.parity
                 and nonnegative(target, "parity") == profile.parity, "Unexpected capacity target or erasure layout")
    pool.require(target.get("pendingMutation") is False, "A capacity mutation is still pending")
    for field in ("consumedPhysicalBytes", "pendingPhysicalBytes", "inflightPhysicalBytes", "temporaryMutations"):
        pool.require(nonnegative(target, field) == 0, f"Returning duplicates left nonzero {field}")


def inspect_copy(reader, saved, index, key, expected, profile):
    width = profile.stripe_width
    paths = saved.metadata_paths(index, key)
    pool.require(len(paths) == width, f"{key}: missing metadata slots on pool {index}")
    copies = [read_proof(reader, "object", path, pool.BUCKET, key) for path in paths]
    first = copies[0]
    distribution = first["distribution"]
    pool.require(isinstance(distribution, list) and all(type(slot) is int for slot in distribution)
                 and sorted(distribution) == list(range(1, width + 1)), f"{key}: invalid erasure distribution")
    directory = saved.data_dir(index, key)
    for row, slot in zip(copies, distribution, strict=True):
        pool.require(row["distribution"] == distribution and nonnegative(row, "shardIndex") == slot
                     and nonnegative(row, "data") == width - profile.parity
                     and nonnegative(row, "parity") == profile.parity
                     and nonnegative(row, "size") == expected.size
                     and row["dataDir"] == directory and UUID(row["dataDir"]).int
                     and row["logicalBodyRevision"] == first["logicalBodyRevision"]
                     and row["actualSizePresent"] is bool(index) and row["moved"] is bool(index),
                     f"{key}: unexpected plain PUT or movement markers on pool {index}")
    return first


def verify_lineage(reader, saved, records, profiles):
    pool.require(saved.moved, "Rebalance did not move a legacy PUT")
    for key in saved.moved:
        origin, moved = (
            inspect_copy(reader, saved, index, key, records[key], profile)
            for index, profile in enumerate(profiles)
        )
        pool.require(origin["logicalBodyRevision"] is None and origin["dataDir"] != moved["dataDir"]
                     and moved["logicalBodyRevision"] == origin["dataDir"],
                     f"{key}: moved copy does not identify the retained original")


def drain_complete(report, count, size):
    if not decommission_complete(report, 1):
        return False
    info = decommission_entry(report, 1)["decommissionInfo"]
    for field in ("objectsDecommissionedFailed", "bytesDecommissionedFailed"):
        pool.require(nonnegative(info, field) == 0, f"Unexpected {field}")
    pool.require(nonnegative(info, "objectsDecommissioned") >= count
                 and nonnegative(info, "bytesDecommissioned") >= size, "Movement did not cover the restored corpus")
    return True


def run_return(cluster, nodes, existing, allocations, volumes, ledger, timeout, phases, reader, rebalance):
    """Simulate the gap between publishing the moved copy and deleting its origin."""
    roots = cluster.disk_roots(allocations)
    profiles = tuple(profile for _, profile in allocations)
    records = ledger.plain[pool.BUCKET]
    phases["current"] = "origin-snapshot"
    # The shared expansion probe wrote a fresh object. Isolate the return ledger.
    with cluster.s3(existing[0]) as s3:
        s3.delete_object(Bucket=pool.BUCKET, Key="added/2")
    del records["added/2"]
    ledger.checkpoint(cluster, nodes, "origin-only")
    cluster.stop(nodes)
    saved = snapshot(roots, pool.BUCKET, tuple(records), cluster.sandbox / "original-shards")
    cluster.start(nodes)
    cluster.wait_ready(nodes)
    wait_fixture_write_quorum(cluster, nodes, "origin-rebalance")
    phases["current"] = "origin-rebalance"
    operation = rebalance()
    pool.require(operation and phases["rebalanced"]["pass"], "Rebalance or readback failed")

    phases["current"] = "origin-restore"
    cluster.stop(nodes)
    saved.restore_moved()
    verify_lineage(reader, saved, records, profiles)
    cluster.start(nodes)
    cluster.wait_ready(nodes)
    wait_fixture_write_quorum(cluster, nodes, "origin-return")
    ledger.checkpoint(cluster, nodes, "origin-overlap")
    overlap = saved.verify_overlap()
    phases["origin-restore"] = {"pass": True, "simulatedCleanupInterruption": True, **overlap}

    phases["current"] = "origin-drain"
    with checkpoints.capture(roots) as observed:
        status, _ = cluster.admin(existing[0], "POST", "/pools/decommission?pool=1&by-id=true")
        pool.require(status == 200, f"Return decommission failed with HTTP {status}")
        size = sum(records[key].size for key in saved.moved)

        def settled():
            reports = {node: cluster.admin_ok(node, "GET", "/decommission/status") for node in nodes}
            pool.write_json(cluster.evidence / "origin-status.json", reports)
            complete = [drain_complete(report, len(saved.moved), size) for report in reports.values()]
            return all(complete)

        pool.wait_for("Return to the original pool on every node", settled, timeout)
    ledger.checkpoint(cluster, nodes, "origin-returned")
    cluster.stop(nodes)
    phases["current"] = "origin-capacity"
    retired = saved.verify_retired()
    proof = checkpoints.read_capacity(reader, roots, len(saved.moved), size, observed.result())
    verify_capacity(proof, profiles[0], len(saved.moved), size)
    phases["origin-capacity"] = {"pass": True, "reservation": proof, **retired}

    phases["current"] = "origin-restart"
    profile = profiles[0]
    cluster.stage(existing, volumes[0], profile.stripe_width, profile.parity)
    cluster.start(existing)
    cluster.wait_ready(existing)
    pool.geometry(cluster, existing, (profile,), "origin-retired", volumes[0])
    ledger.checkpoint(cluster, existing, "origin-restarted")
    with cluster.s3(existing[0]) as s3:
        key = "after-retirement/new-write"
        _, records[key] = put(s3, pool.BUCKET, key, payload(key, 2049))
    ledger.checkpoint(cluster, existing, "origin-retirement-readback")
    return {"rebalanceId": operation, "nodeCount": len(existing), "poolCount": 1}
