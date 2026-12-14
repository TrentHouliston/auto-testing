"""Verify the first authenticated GETs as each restarting Tier node opens S3."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import time

from . import expansion_gate as pool
from .upgrade_features import TIER_BUCKET
from .upgrade_integrity import record_integrity_failure, stream_digest


def first_ready_tier_reads(cluster, nodes, ledger, label, phases, timeout):
    versions = [version for version in ledger.versions.get(TIER_BUCKET, []) if version.data is not None]
    if not versions:
        return
    requests = [(version.key, version.version_id, version.data) for version in versions]
    requests.extend((version.key, None, version.data) for version in versions if version.latest)
    receipts = {}

    def read_node(node):
        receipt = {"readyAt": None, "verifiedObjectsAndVersions": 0, "attempts": [], "failures": []}
        with record_integrity_failure(receipt["failures"], "first-ready", TIER_BUCKET):
            pool.wait_for(f"node{node} ready for first Tier reads", lambda: cluster.ready(node), timeout, poll_interval=0.10)
            receipt["readyAt"] = datetime.now(timezone.utc).isoformat()
            with cluster.s3(node) as client:
                for key, version, expected in requests:
                    arguments = {"Bucket": TIER_BUCKET, "Key": key}
                    if version is not None:
                        arguments["VersionId"] = version
                    attempt = {"key": key, "requestedVersionId": version, "startedAt": datetime.now(timezone.utc).isoformat()}
                    receipt["attempts"].append(attempt)
                    started = time.monotonic()
                    with record_integrity_failure(receipt["failures"], "get-at-ready", TIER_BUCKET, key=key, versionId=version):
                        reply = client.get_object(**arguments)
                        size, digest = stream_digest(reply)
                        attempt.update(
                            requestId=reply["ResponseMetadata"]["RequestId"],
                            returnedVersionId=reply.get("VersionId"),
                            elapsedMs=round((time.monotonic() - started) * 1000),
                            sha256=digest,
                            size=size,
                        )
                        pool.require((size, digest) == (expected.size, expected.sha256), f"node{node} {key} differs")
                        receipt["verifiedObjectsAndVersions"] += 1
        return node, receipt

    with ThreadPoolExecutor(max_workers=len(nodes)) as workers:
        for node, response in workers.map(read_node, nodes):
            receipts[node] = response
    pool.write_json(cluster.evidence / f"{label}-integrity.json", receipts)
    failed = [node for node, receipt in receipts.items() if receipt["failures"]]
    phases[label] = {
        "pass": not failed, "failedNodes": failed,
        "verified": sum(row["verifiedObjectsAndVersions"] for row in receipts.values()),
    }
    if failed:
        phases[label]["error"] = "; ".join(
            f"node{node}: {failure.get('status', '')} {failure.get('code', '')} {failure.get('key', '')} {failure['error']}"
            for node in failed for failure in receipts[node]["failures"]
        )
