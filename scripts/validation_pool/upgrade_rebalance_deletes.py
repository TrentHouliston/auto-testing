"""Exercise per-key delete admission during active Rebalance (rustfs/rustfs#10543)."""

from botocore.exceptions import ClientError

from .expansion_gate import BUCKET, require, wait_for, write_json
from .pool_status import rebalance_complete, rebalance_entries
from .upgrade_integrity import payload, put, stream_digest

CASE = "rebalance-unversioned-deletes"
# Sort after the before/* movement corpus. Check actual placement before mutating.
PREFIX = "zz-10543/"
SOURCE = PREFIX + "source-only"
BATCH = PREFIX + "overwrite-batch"
SINGLE = PREFIX + "overwrite-single"
TARGET = PREFIX + "target-only"
MISSING = PREFIX + "missing"
BATCH_KEYS = (SOURCE, BATCH, TARGET, MISSING)
KEYS = (*BATCH_KEYS, SINGLE)


def seed_source(s3, ledger):
    require(not s3.get_bucket_versioning(Bucket=BUCKET).get("Status"), f"{BUCKET} must be unversioned")
    for key in (SOURCE, BATCH, SINGLE):
        _, ledger.plain[BUCKET][key] = put(s3, BUCKET, key, payload(key + "/v1", 512 * 1024))


def check_placement(roots, width, document, operation, expected, receipt):
    pools = rebalance_entries(document, operation)
    states = {row["id"]: row["status"].lower() for row in pools}
    require(set(states) == set(range(len(roots))), "Rebalance topology differs from the fixture")
    counts = receipt["metadataSlotsByPool"] = {
        key: [sum((root / BUCKET / key / "xl.meta").is_file() for _, root in group) for group in roots]
        for key in expected
    }
    for key, roles in expected.items():
        observed = sorted((states[index], slots) for index, slots in enumerate(counts[key]) if slots)
        require(observed == sorted((role, width) for role in roles),
                f"{key}: expected one full set in each of {roles}, found {observed}")
    return {index for index, state in states.items() if state == "started" and any(row[index] for row in counts.values())}


def view(s3, records, receipt):
    observed = receipt["get"] = {}
    for key in KEYS:
        try:
            size, digest = stream_digest(s3.get_object(Bucket=BUCKET, Key=key))
        except ClientError as error:
            if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404 or error.response["Error"]["Code"] != "NoSuchKey":
                raise
            observed[key] = None
        else:
            observed[key] = {"size": size, "sha256": digest}
    listing = s3.list_objects_v2(Bucket=BUCKET, Prefix=PREFIX)
    listed = receipt["list"] = [row["Key"] for row in listing.get("Contents", [])]
    expected = {key: {"size": records[key].size, "sha256": records[key].sha256} if key in records else None for key in KEYS}
    require(observed == expected, f"Unexpected contents after unversioned mutations: {observed}, expected {expected}")
    require(listing.get("IsTruncated") is False and listed == sorted(key for key in KEYS if key in records),
            f"Unexpected unversioned listing: {listed}")


def delete_batch(s3):
    reply = s3.delete_objects(Bucket=BUCKET, Delete={"Objects": [{"Key": key} for key in BATCH_KEYS], "Quiet": False})
    metadata = reply["ResponseMetadata"]
    return {
        "status": metadata["HTTPStatusCode"], "requestId": metadata.get("RequestId"),
        "deleted": sorted(row["Key"] for row in reply.get("Deleted", [])),
        "errors": sorted((row["Key"], row["Code"]) for row in reply.get("Errors", [])),
    }


def delete_single(s3):
    try:
        answer = s3.delete_object(Bucket=BUCKET, Key=SINGLE)
    except ClientError as error:
        answer = error.response
    metadata = answer["ResponseMetadata"]
    return {
        "status": metadata["HTTPStatusCode"], "requestId": metadata.get("RequestId"),
        "code": answer.get("Error", {}).get("Code"),
    }


def check_receipts(receipt, *, active):
    batch, single = receipt["batch"], receipt["single"]
    deleted = (TARGET, MISSING) if active else BATCH_KEYS
    errors = [(key, "SlowDown") for key in (SOURCE, BATCH)] if active else []
    require(batch["status"] == 200 and batch["deleted"] == sorted(deleted) and batch["errors"] == sorted(errors),
            f"Unexpected per-key DeleteObjects results: {batch}")
    require((single["status"], single["code"]) == ((503, "SlowDown") if active else (204, None)),
            f"Unexpected DeleteObject result: {single}")


def exercise(cluster, nodes, allocations, ledger, before, status, operation, timeout):
    records = ledger.plain[BUCKET]
    roots = cluster.disk_roots(allocations)
    width = allocations[0][1].stripe_width
    history = {"before": before}

    def completed():
        document = status()
        return document if rebalance_complete(document, operation) else None

    try:
        with cluster.s3(nodes[0]) as s3:
            require(not s3.get_bucket_versioning(Bucket=BUCKET).get("Status"), f"{BUCKET} became versioned during upgrade")
            initial = {SOURCE: ("started",), SINGLE: ("started",), BATCH: ("started",), TARGET: (), MISSING: ()}
            check_placement(roots, width, before["status"], operation, initial, before)
            for key in (SINGLE, BATCH, TARGET):
                _, records[key] = put(s3, BUCKET, key, payload(key + "/v2", 64 * 1024))
            active = history["active"] = {"beforeDelete": {}}
            view(s3, records, active["beforeDelete"])
            active["status"] = status()
            expected = {**initial, SINGLE: ("started", "none"), BATCH: ("started", "none"), TARGET: ("none",)}
            sources = check_placement(roots, width, active["status"], operation, expected, active)
            active["batch"] = delete_batch(s3)
            del records[TARGET]
            active["beforeSingle"] = {}
            check_placement(roots, width, active["status"], operation, {SINGLE: expected[SINGLE]}, active["beforeSingle"])
            active["single"] = delete_single(s3)
            view(s3, records, active)
            active["after"] = status()
            after = rebalance_entries(active["after"], operation)
            require(sources <= {row["id"] for row in after if row["status"].lower() == "started"},
                    "Unversioned observations missed the active Rebalance window")
            check_receipts(active, active=True)
            history["completed"] = wait_for("completed Rebalance before delete retry", completed, timeout)
            history["beforeRetry"] = {}
            view(s3, records, history["beforeRetry"])
            retry = history["retry"] = {}
            retry["batch"] = delete_batch(s3)
            retry["single"] = delete_single(s3)
            check_receipts(retry, active=False)
            for key in (SOURCE, BATCH, SINGLE):
                del records[key]
            ledger.absent[BUCKET] = list(KEYS)
            view(s3, records, retry)
    finally:
        write_json(cluster.evidence / f"{CASE}.json", history)
