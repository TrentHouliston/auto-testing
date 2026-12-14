"""Compare signed S3 data and console endpoints on the same upgraded drives."""
from argparse import ArgumentParser
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from . import expansion_gate as pool
from .upgrade_expansion import Plan, verify_binaries
from .upgrade_integrity import Ledger, create_fixture_bucket, payload, put, stream_digest, wait_fixture_write_quorum

BUCKET = "preview-console-s3"
KEY = "before-upgrade"


def request_receipts(cluster, node, expected):
    receipts = {}
    for port in (9000, 9001):
        endpoint = cluster.endpoint(node, port)
        client = boto3.client(
            "s3", endpoint_url=endpoint, region_name="us-east-1",
            aws_access_key_id=cluster.credentials.access_key, aws_secret_access_key=cluster.secret,
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                          retries={"total_max_attempts": 1}, connect_timeout=4, read_timeout=6, proxies={}),
        )
        with closing(client) as s3:
            operations = {}
            try:
                response = s3.list_buckets()
            except ClientError as error:
                operations["ListBuckets"] = error_fields(error)
            else:
                operations["ListBuckets"] = {
                    "status": response["ResponseMetadata"]["HTTPStatusCode"],
                    "bucketPresent": any(bucket["Name"] == BUCKET for bucket in response["Buckets"]),
                }
            try:
                response = s3.get_object(Bucket=BUCKET, Key=KEY)
            except ClientError as error:
                operations["GetObject"] = error_fields(error)
            else:
                size, digest = stream_digest(response)
                operations["GetObject"] = {
                    "status": response["ResponseMetadata"]["HTTPStatusCode"], "size": size, "sha256": digest,
                    "matches": (size, digest) == (expected.size, expected.sha256),
                }
            receipts[port] = operations
    return receipts


def error_fields(error):
    return {"status": error.response["ResponseMetadata"]["HTTPStatusCode"], "code": error.response["Error"]["Code"],
            "requestId": error.response["ResponseMetadata"].get("RequestId")}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    args = parser.parse_args()
    report = {"pass": False}
    args.evidence_dir.mkdir(parents=True, exist_ok=False)
    plan = Plan.load(args.config.resolve(), ("upgrade-only",))
    try:
        pool.run("docker", "pull", plan.fixture_image, timeout=600)
        image = pool.run("docker", "image", "inspect", "--format", "{{.Id}}", plan.fixture_image)
        with TemporaryDirectory(prefix="rustfs-console-proof-", dir=args.scratch) as work:
            source, report["source"] = plan.source.prepare(Path(work) / "source", image)
            target, report["target"] = plan.target.prepare(Path(work) / "target", image)
            start, profile = plan.scenario.pool_allocations()[0]
            nodes = tuple(range(start, start + profile.nodes))
            node_drives = {node: plan.scenario.node_drives()[node] for node in nodes}
            with pool.fixture(target, image, args.evidence_dir, "console-s3", nodes,
                              console=True, node_drives=node_drives, scratch=args.scratch) as cluster:
                cluster.stage(nodes, profile.volumes(start), profile.stripe_width, profile.parity)
                cluster.start_new(nodes, binary=source)
                cluster.wait_ready(nodes)
                wait_fixture_write_quorum(cluster, nodes, "source")
                verify_binaries(cluster, dict.fromkeys(nodes, report["source"]["binarySha256"]), "source")
                with cluster.s3(nodes[0]) as s3:
                    create_fixture_bucket(s3, BUCKET, report, node=nodes[0])
                    _, expected = put(s3, BUCKET, KEY, payload(KEY, 8193))
                ledger = Ledger(plain={BUCKET: {KEY: expected}})
                ledger.checkpoint(cluster, nodes, "source")
                cluster.replace_binary(nodes, target, "upgrade")
                cluster.wait_ready(nodes)
                verify_binaries(cluster, dict.fromkeys(nodes, report["target"]["binarySha256"]), "upgrade")
                ledger.checkpoint(cluster, nodes, "upgrade")
                report["upgraded"] = {
                    node: request_receipts(cluster, node, expected) for node in nodes
                }
                report["pass"] = all(
                    port["ListBuckets"].get("bucketPresent") and port["GetObject"].get("matches")
                    for node in report["upgraded"].values() for port in node.values()
                )
    except Exception as error:
        report.update(error=str(error), errorType=type(error).__name__)
    finally:
        pool.write_json(args.evidence_dir / "console-s3-report.json", report)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
