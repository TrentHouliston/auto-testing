"""Replay historical beta.11 replica repairs using the production batch entry point."""

import argparse
from base64 import b64encode
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import md5, sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlencode
from uuid import uuid4
from zlib import crc32

from botocore.exceptions import ClientError

from scripts.validation_pool import expansion_gate as pool
from scripts.validation_pool import legacy_replica_media as media
from scripts.validation_pool.legacy_replica_wire import capture, receipt
from scripts.validation_pool.upgrade_expansion import Plan, verify_binaries
from scripts.validation_pool.upgrade_features import Features
from scripts.validation_pool.upgrade_integrity import local_object_reads, payload, stream_digest, wait_fixture_write_quorum

SOURCE, TARGET = "batch-audit-source", "batch-audit-target"
CASE = "replication-cold-no-rebalance"
NODES = (1, 2)
DRIVES = (1, 2, 3, 4)


@dataclass(frozen=True)
class FixtureCase:
    key: str
    tags: bool = True
    hold: bool = False
    legitimate_crc32: bool = False
    receipts: tuple[str, ...] = ()
    algorithm: str = "CRC32"


CASES = (
    FixtureCase("01-paired", receipts=("tags", "crc32")),
    FixtureCase("02-mapped", receipts=("crc32", "tags")),
    FixtureCase("03-later-tags", receipts=("tags",)),
    FixtureCase("04-mismatched-mapping", receipts=("tags",)),
    FixtureCase("05-no-receipt"),
    FixtureCase("06-protected", hold=True, receipts=("crc32",)),
    FixtureCase("07-legitimate", legitimate_crc32=True, receipts=("crc32",)),
    FixtureCase("08-sha256-inventory", tags=False, algorithm="SHA256"),
)


def drive_paths(cluster, node):
    return [cluster.data(node) / f"rustfs{slot}" for slot in DRIVES]


def meta_paths(cluster, node, bucket, key):
    return [root / bucket / key / "xl.meta" for root in drive_paths(cluster, node)]


def stored_snapshot(cluster, node, bucket, key, version):
    copies = [media.snapshot(path, bucket, version) for path in meta_paths(cluster, node, bucket, key)]
    pool.require(all(copy == copies[0] for copy in copies), f"The physical versions disagree for {key}")
    return copies[0]


def configure(cluster, features):
    for node, bucket, alias in ((1, SOURCE, "source"), (2, TARGET, "peer")):
        with cluster.s3(node) as client:
            client.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
            client.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
        features._cli(cluster, "alias", "set", alias, f"http://node{node}:9000", cluster.credentials.access_key, cluster.secret)
    features._cli(cluster, "bucket", "replication", "add", f"source/{SOURCE}", "--remote-bucket", f"peer/{TARGET}",
                  "--replicate", "delete,delete-marker,existing-objects", "--healthcheck-seconds", "1", "--force")
    with cluster.s3(1) as client:
        return client.get_bucket_replication(Bucket=SOURCE)["ReplicationConfiguration"]["Rules"][0]["Destination"]["Bucket"]


def seed(cluster, fixture, body):
    digest = crc32(body).to_bytes(4, "big") if fixture.algorithm == "CRC32" else sha256(body).digest()
    checksum = b64encode(digest).decode()
    request_witness = str(uuid4())
    metadata = {"fixture": fixture.key, "fixture-request-id": request_witness}
    if fixture.legitimate_crc32:
        metadata["crc32"] = checksum
    options = {"Checksum" + fixture.algorithm: checksum}
    if fixture.tags:
        options["Tagging"] = urlencode({"fixture": "original"})
    if fixture.hold:
        options["ObjectLockLegalHoldStatus"] = "ON"
    authored = []

    def note_authored_request(request, **_):
        def header(name):
            value = request.headers.get(name)
            return value.decode("ascii") if isinstance(value, bytes) else value

        authored.append((header("X-Amz-Date"), header("X-Amz-Meta-Fixture-Request-Id")))

    with cluster.s3(1) as client:
        client.meta.events.register("before-send.s3.PutObject", note_authored_request)
        put = client.put_object(Bucket=SOURCE, Key=fixture.key, Body=body, Metadata=metadata,
                                ContentMD5=b64encode(md5(body, usedforsecurity=False).digest()).decode(),
                                ContentType="application/octet-stream", **options)
    pool.require(len(authored) == 1 and authored[0][0] and authored[0][1] == request_witness,
                 "The source PUT witness was not bound to one signed request")
    version = put["VersionId"]
    with cluster.s3(2) as target, local_object_reads(target):
        def replicated():
            try:
                head = target.head_object(Bucket=TARGET, Key=fixture.key, VersionId=version)
            except ClientError as exc:
                if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
                    return False
                raise
            return head.get("VersionId") == version and head.get("ReplicationStatus") == "REPLICA"
        pool.wait_for(f"beta.11 replica {fixture.key}", replicated, 60)
    with cluster.s3(1) as source, local_object_reads(source):
        pool.wait_for(f"beta.11 recorded replication for {fixture.key}", lambda: (
            source.head_object(Bucket=SOURCE, Key=fixture.key, VersionId=version).get("ReplicationStatus") in ("COMPLETE", "COMPLETED")
        ), 60)
    return {"key": fixture.key, "sourceVersion": version, "targetVersion": version, "checksum": checksum,
            "body": (len(body), sha256(body).hexdigest()), "sourceRequest": put["ResponseMetadata"].get("RequestId") or request_witness, "signedAt": authored[0][0],
            "source": stored_snapshot(cluster, 1, SOURCE, fixture.key, version),
            "target": stored_snapshot(cluster, 2, TARGET, fixture.key, version)}


def inventory(client, bucket):
    entries = []
    for page in client.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for category in ("Versions", "DeleteMarkers"):
            entries.extend((category, row["Key"], row["VersionId"], row["IsLatest"], row.get("Size"))
                           for row in page.get(category, []))
    return sorted(entries)


def readback(cluster, rows):
    report = {"source": {}, "target": {}, "inventories": {}}
    for node, bucket, side in ((1, SOURCE, "source"), (2, TARGET, "target")):
        with cluster.s3(node) as client, local_object_reads(client, include_tagging=True):
            report["inventories"][side] = inventory(client, bucket)
            for name, row in rows.items():
                key, version = row["key"], row[side + "Version"]
                args = dict(Bucket=bucket, Key=key, VersionId=version)
                length, digest = stream_digest(client.get_object(**args))
                pool.require((length, digest) == row["body"], f"{side} {key}@{version} changed full contents")
                head = client.head_object(**args, ChecksumMode="ENABLED")
                tag_result = client.get_object_tagging(**args)
                pool.require(head["VersionId"] == version and tag_result["VersionId"] == version,
                             f"{side} {key} returned a different version")
                report[side][name] = {
                    "version": version, "bytes": length, "sha256": digest,
                    "metadata": head.get("Metadata", {}), "crc32": head.get("ChecksumCRC32"), "sha256Protocol": head.get("ChecksumSHA256"),
                    "checksumType": head.get("ChecksumType"),
                    "tagging": {tag["Key"]: tag["Value"] for tag in tag_result["TagSet"]},
                    "etag": head["ETag"], "hold": head.get("ObjectLockLegalHoldStatus"),
                    "retentionMode": head.get("ObjectLockMode"),
                }
    return report


def make_receipts(rows, source_generation, target_generation, body):
    for case in CASES:
        row = rows[case.key]
        for kind in case.receipts:
            source = dict(row["source"], bucket_incarnation_id=source_generation)
            target = dict(row["target"], bucket_incarnation_id=target_generation)
            if case.key == "04-mismatched-mapping":
                target["version_id"] = str(uuid4())
            if kind == "tags":
                stamp = row["source"]["object_mtime"]
                authored = datetime.strptime(row["signedAt"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
                pool.require(abs((datetime.fromisoformat(stamp) - authored).total_seconds()) < 30,
                             "Stored tag timestamp does not match the authored request")
                repair = {"kind": "tags", "source_tag_request_id": row["sourceRequest"], "source_tagging_timestamp": stamp}
            else:
                has_protocol = row["observedProtocolCrc"] == row["checksum"]
                repair = {"kind": "crc32", "value": row["checksum"], "target_receipt": (
                    "single_put_with_matching_protocol_crc32" if has_protocol else "single_put_without_protocol_checksum"
                )}
            observed = row["transfer"]["request_id"]
            yield dict(key=case.key, source_release="1.0.0-beta.11", source=source, target=target, body_size=len(body),
                       body_sha256=sha256(body).hexdigest(), source_target_receipt_id=observed, target_receipt_id=observed,
                       target_last_category_write_id=observed, repair=repair)


EXIT_AFTER_VERIFIED_REPLY = """
import importlib.util
import os
import sys
spec = importlib.util.spec_from_file_location("batch_fault_target", sys.argv[1])
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)
inspect = batch.Client.inspect

def interrupt(self, key, version, evidence=None):
    reply = inspect(self, key, version, evidence)
    if evidence and reply.get("audited_repair") == "repaired":
        os._exit(77)
    return reply

batch.Client.inspect = interrupt
sys.argv = sys.argv[1:]
raise SystemExit(batch.main())
"""


def run_tool(cluster, tool, state, mode, *options, stdout=None, interrupt=False):
    environment = dict(os.environ, AWS_ACCESS_KEY_ID=cluster.credentials.access_key, AWS_SECRET_ACCESS_KEY=cluster.secret,
                       AWS_EC2_METADATA_DISABLED="true", NO_PROXY="localhost,127.0.0.1")
    for key in ("AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        environment.pop(key, None)
    invocation = ["-c", EXIT_AFTER_VERIFIED_REPLY] if interrupt else []
    result = subprocess.run([sys.executable, "-B", *invocation, str(tool), "--state", str(state), mode, *options],
                            env=environment, stdout=stdout, stderr=subprocess.PIPE, text=True, timeout=480)
    pool.require(result.returncode == (77 if interrupt else 0), f"{mode} exited {result.returncode}: {result.stderr[-1000:]}")


def tool_report(cluster, args, state, stage):
    path = args.evidence / (stage + ".jsonl")
    with path.open("w") as stream:
        run_tool(cluster, args.tool, state, "report", stdout=stream)
    lines = [json.loads(line) for line in path.read_text().splitlines()]
    return lines[0], {(line["key"], line["version_id"]): line for line in lines[1:] if line["type"] == "version"}


def check_outcomes(stages, diagnostics, rows):
    preview, final = stages["preview"], stages["restarted"]
    pool.require(preview["inventories"] == final["inventories"], "Version or delete-marker inventory changed")
    pool.require(preview["source"] == final["source"], "A source version changed during repair")
    pool.require(stages["resumed"] == stages["replayed"] == final, "Resume, replay and restart gave different replica state")
    for key, row in rows.items():
        before, after = preview["target"][key], final["target"][key]
        expected = dict(before)
        if key in ("01-paired", "02-mapped"):
            expected["tagging"] = {"fixture": "original"}
            expected["metadata"] = {name: value for name, value in before["metadata"].items() if name != "crc32"}
            expected["crc32"] = row["checksum"]
            expected["checksumType"] = after["checksumType"]
            pool.require(after["checksumType"] in (None, "FULL_OBJECT"), "Single-PUT repair returned a composite checksum")
            states = {action["kind"]: action["status"] for action in diagnostics[key]["actions"]}
            pool.require(states == {"tags": "verified", "crc32": "verified"}, f"Both repairs must verify for {key}: {states}")
        elif key == "03-later-tags":
            expected["tagging"] = {"fixture": "later-local-change"}
            state = diagnostics[key]["actions"][0]
            pool.require(state["status"] == "manual" and state["detail"] == "target_conflict",
                         f"Newer tag mutation was not reported as a conflict: {state}")
        elif key == "04-mismatched-mapping":
            pool.require(diagnostics[key]["actions"][0]["detail"] == "target_version_mapping_changed", "Wrong target ID was accepted")
        elif key == "05-no-receipt":
            pool.require(set(diagnostics[key]["requires_review"]) >= {"tags", "crc32"}, "Missing evidence was omitted from inventory")
        elif key == "06-protected":
            pool.require(after["hold"] == "ON" and diagnostics[key]["actions"][0]["status"] == "protected",
                         "The Legal Hold version was not reported as protected")
        elif key == "07-legitimate":
            pool.require(after["metadata"].get("crc32") == row["checksum"] and diagnostics[key]["actions"][0]["status"] == "manual",
                         "A legitimate checksum-like user field was not preserved")
        elif key == "08-sha256-inventory":
            pool.require(after["metadata"].get("sha256") == row["checksum"] and "sha256" in diagnostics[key]["requires_review"],
                         "The historical SHA256 field did not remain visible for review")
        pool.require(after == expected, f"Unexpected property change on {key}: {after} != {expected}")


def exercise(args, image, scratch, beta, old, candidate, new, rc, output):
    body = payload("beta11-historical-replica-batch", 3 * 1024 * 1024 + 2050)
    stages, rows = output["stages"], {}
    features = Features(CASE, rc, 2, {})
    modes = dict(RUSTFS_OUTBOUND_ALLOW_ORIGINS="http://node2:9000", RUSTFS_SCANNER_ENABLED="false", RUST_MIN_STACK="8388608")
    with pool.fixture(candidate, image, args.evidence, "legacy-replica-batch", NODES,
                      node_drives=dict.fromkeys(NODES, DRIVES), scratch=scratch, server_env=modes) as cluster:
        for node in NODES:
            cluster.stage((node,), "/data/rustfs{1...4}", 4, 2)
        cluster.start_new((1,), binary=beta)
        cluster.start_new((2,))
        cluster.wait_ready(NODES)
        wait_fixture_write_quorum(cluster, NODES, "legacy-replica-batch-seed")
        verify_binaries(cluster, {1: old["binarySha256"], 2: new["binarySha256"]}, "legacy-seed")
        arn = configure(cluster, features)
        capture_path = scratch / "fixture.pcap"
        with capture(cluster, 2, capture_path) as peer:
            for case in CASES:
                rows[case.key] = seed(cluster, case, body)
            successor = payload("beta11-newer-version-of-first-fixture", len(body))
            rows["first-key-successor"] = seed(cluster, FixtureCase("01-paired", tags=False), successor)
        with cluster.s3(1) as client:
            deleted = client.delete_object(Bucket=SOURCE, Key="09-marker-only")
        pool.require(deleted.get("DeleteMarker") is True, "The original inventory fixture has no delete marker")
        with cluster.s3(2) as peer:
            pool.wait_for("the beta.11 delete marker arrives at the target", lambda: any(
                marker["VersionId"] == deleted["VersionId"]
                for marker in peer.list_object_versions(Bucket=TARGET, Prefix="09-marker-only").get("DeleteMarkers", [])
            ), 45)
        stages["legacy"] = readback(cluster, rows)
        pool.require(any(category == "Versions" and key == "01-paired" and version == rows["01-paired"]["sourceVersion"]
                         and not latest for category, key, version, latest, _ in stages["legacy"]["inventories"]["source"]),
                     "The repaired fixture must be noncurrent")
        for case in CASES:
            key = case.key
            row = rows[key]
            wire = receipt(capture_path, peer, TARGET, key, row["targetVersion"], tags=case.tags)
            field = case.algorithm.lower()
            pool.require(wire["checksum_user_fields"].get(field) == row["checksum"] and not wire["tag_header_present"],
                         f"Missing original beta.11 wire evidence for {key}")
            pool.require(stages["legacy"]["target"][key]["metadata"].get(field) == row["checksum"]
                         and stages["legacy"]["target"][key]["tagging"] == {}, f"Missing stored beta.11 artifacts for {key}")
            row["transfer"] = wire
            row["observedProtocolCrc"] = stages["legacy"]["target"][key]["crc32"]
        capture_path.unlink()

        cluster.replace_binary((1,), candidate, "batch-upgrade")
        cluster.wait_ready(NODES)
        wait_fixture_write_quorum(cluster, NODES, "legacy-replica-batch-upgrade")
        verify_binaries(cluster, dict.fromkeys(NODES, new["binarySha256"]), "upgraded")
        with cluster.s3(1) as client:
            client.put_bucket_tagging(Bucket=SOURCE, Tagging={"TagSet": [{"Key": "fixture", "Value": "legacy"}]})
        source_id = media.bucket_generation(candidate, drive_paths(cluster, 1), SOURCE, scratch / "source-generation", pool.run)
        target_id = media.bucket_generation(candidate, drive_paths(cluster, 2), TARGET, scratch / "target-generation", pool.run)
        stages["upgraded"] = readback(cluster, rows)
        pool.require(stages["legacy"]["inventories"] == stages["upgraded"]["inventories"], "Upgrade changed version inventory")

        # Start from a real legacy replica, then model a receiver-assigned UUID and its trusted ledger mapping.
        key = "02-mapped"
        cluster.stop(NODES)
        mapped = str(uuid4())
        media.assign_target_version(meta_paths(cluster, 1, SOURCE, key), meta_paths(cluster, 2, TARGET, key),
                                    arn, rows[key]["sourceVersion"], mapped)
        rows[key]["targetVersion"] = mapped
        rows[key]["target"]["version_id"] = mapped
        cluster.start(NODES)
        cluster.wait_ready(NODES)
        wait_fixture_write_quorum(cluster, NODES, "legacy-replica-mapped-baseline")
        stages["mapped_baseline"] = readback(cluster, rows)

        receipts = scratch / "trusted.jsonl"
        receipts.write_text("".join(json.dumps(row) + "\n" for row in make_receipts(rows, source_id, target_id, body)))
        state = scratch / "progress.sqlite"
        common = ("--endpoint", cluster.endpoint(1), "--bucket", SOURCE, "--arn", arn, "--page-size", "2", "--rate", "30")
        run_tool(cluster, args.tool, state, "preview", *common, "--receipts", str(receipts), "--max-pages", "1")
        summary, _ = tool_report(cluster, args, state, "inventory-interrupted")
        pool.require(not summary["scan_complete"] and summary["versions"] == 2, "Preview did not stop at one page")
        stages["inventory_interrupted"] = readback(cluster, rows)
        run_tool(cluster, args.tool, state, "preview", *common)
        summary, indexed = tool_report(cluster, args, state, "inventory-complete")
        pool.require(summary["scan_complete"] and summary["versions"] == len(rows) + 1, "Inventory resumed with missing versions")
        marker = indexed[("09-marker-only", deleted["VersionId"])]
        pool.require(marker["preview"]["reason"] == "delete_marker" and not marker["actions"],
                     "Inventory must report delete markers without repair actions")
        mapping = indexed[(key, rows[key]["sourceVersion"])]["preview"]
        pool.require(mapping["version_identity"] == "recorded_target_version"
                     and mapping["target_version_id"] == mapped, "Preview did not use the precise version mapping")
        stages["preview"] = readback(cluster, rows)
        pool.require(stages["mapped_baseline"] == stages["inventory_interrupted"] == stages["preview"], "Read-only inventory changed data")

        first = "03-later-tags"
        with cluster.s3(2) as peer:
            peer.put_object_tagging(Bucket=TARGET, Key=first, VersionId=rows[first]["targetVersion"],
                                    Tagging={"TagSet": [{"Key": "fixture", "Value": "later-local-change"}]})
        stages["before_apply"] = readback(cluster, rows)
        run_tool(cluster, args.tool, state, "apply", "--limit", "1", "--rate", "30", interrupt=True)
        summary, _ = tool_report(cluster, args, state, "apply-interrupted")
        pool.require(summary["actions"].get("in_progress", {}).get("count") == 1
                     and summary["actions"].get("ready", {}).get("count", 0) > 0,
                     f"Process interruption did not preserve the pending acknowledgement: {summary}")
        stages["apply_interrupted"] = readback(cluster, rows)
        pool.require(stages["apply_interrupted"]["target"]["01-paired"]["tagging"] == {"fixture": "original"},
                     "The acknowledged repair had not reached the target before interruption")
        run_tool(cluster, args.tool, state, "apply", "--limit", "100", "--rate", "30")
        _, indexed = tool_report(cluster, args, state, "apply-resumed")
        diagnostics = {name: indexed[(row["key"], row["sourceVersion"])] for name, row in rows.items()}
        stages["resumed"] = readback(cluster, rows)
        run_tool(cluster, args.tool, state, "apply", "--limit", "100", "--rate", "30")
        stages["replayed"] = readback(cluster, rows)
        cluster.stop(NODES)
        cluster.start(NODES)
        cluster.wait_ready(NODES)
        wait_fixture_write_quorum(cluster, NODES, "legacy-replica-batch-restart")
        verify_binaries(cluster, dict.fromkeys(NODES, new["binarySha256"]), "post-restart")
        stages["restarted"] = readback(cluster, rows)
        output["outcomes"] = {name: item["actions"] for name, item in diagnostics.items()}
        output["mapped_fixture"] = {"source_version": rows[key]["sourceVersion"], "target_version": mapped}
        check_outcomes(stages, diagnostics, rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("plan", "tool", "packages", "evidence"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    args.evidence.mkdir(parents=True, exist_ok=True)
    plan = Plan.load(args.plan, [CASE])
    report = {"stages": {}, "pass": False, "tool_sha256": pool.sha256(args.tool)}
    try:
        with TemporaryDirectory(prefix="replica-batch-", dir=args.evidence) as scratch:
            scratch = Path(scratch)
            image = pool.run("docker", "image", "inspect", "--format", "{{.Id}}", plan.fixture_image)
            beta, old = plan.source.prepare(scratch / "source", image, cache=args.packages)
            candidate, new = plan.target.prepare(scratch / "target", image, cache=args.packages)
            rc, _ = plan.rc.prepare(scratch / "rc", image, "rc", cache=args.packages)
            report.update(source=old, target=new)
            exercise(args, image, scratch, beta, old, candidate, new, rc, report)
            report["pass"] = True
    finally:
        report["full_checks"] = sum(len(stage["source"]) + len(stage["target"]) for stage in report["stages"].values())
        pool.write_json(args.evidence / "report.json", report)


if __name__ == "__main__":
    main()
