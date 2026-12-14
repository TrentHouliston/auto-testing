#!/usr/bin/env python3
"""Check regionless replication targets before and after a source upgrade."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import secrets
import tempfile
from types import SimpleNamespace

if __package__:
    from .local_rustfs import HOST, local_rustfs
    from .multi_cluster_replication_chaos import SigV4Client
    from .s3_mixed_replication_delete import wait_for
else:
    from local_rustfs import HOST, local_rustfs
    from multi_cluster_replication_chaos import SigV4Client
    from s3_mixed_replication_delete import wait_for


def register(source, bucket, target, region):
    source.ensure_versioned_bucket(bucket)
    target.ensure_versioned_bucket(bucket)
    payload = {
        "endpoint": target.host_header,
        "credentials": {"accessKey": target.access_key, "secretKey": target.secret_key},
        "targetbucket": bucket, "secure": False, "type": "replication",
    }
    if region is not None:
        payload["region"] = region
    response = source.admin_json("PUT", "set-remote-target", query=f"bucket={bucket}", payload=payload)
    if response.status != 200:
        raise AssertionError(f"set-remote-target for {bucket} returned HTTP {response.status}")
    arn = response.json()
    if not isinstance(arn, str) or not arn:
        raise AssertionError(f"missing target ARN for {bucket}")
    source.put_bucket_replication_rule(bucket, arn, role=arn)
    return arn


def target_online(source, bucket, arn, region):
    response = source.admin_json("GET", "list-remote-targets", query=f"bucket={bucket}")
    if response.status != 200:
        raise AssertionError(f"list-remote-targets for {bucket} returned HTTP {response.status}")
    targets = response.json()
    if len(targets) != 1 or targets[0]["arn"] != arn or targets[0]["region"] != (region or ""):
        raise AssertionError(f"target ARN or stored region changed for {bucket}")
    return targets[0].get("isOnline") is True and bool(targets[0].get("lastOnline"))


def exercise(binary, previous=None):
    credentials = SimpleNamespace(access_key="qa" + secrets.token_hex(8), secret_key=secrets.token_hex(24))

    @contextmanager
    def site(executable, root, region="us-east-1"):
        root.mkdir(exist_ok=True)
        settings = {"RUSTFS_REPLICATION_ALLOW_LOOPBACK_TARGET": "true", "RUSTFS_REGION": region,
                    "RUSTFS_REPL_HEALTH_CHECK_INTERVAL_MS": "200"}
        with local_rustfs(executable, credentials, root, settings) as port:
            yield SigV4Client(f"http://{HOST}:{port}", credentials.access_key, credentials.secret_key, region=region)

    with tempfile.TemporaryDirectory(prefix="rustfs-target-region-") as tmp:
        root = Path(tmp)
        with site(binary, root / "default") as default, site(binary, root / "custom", "eu-west-2") as custom:
            cases = [("region-omitted", default, None), ("region-empty", default, ""), ("region-set", custom, "eu-west-2")]
            with site(previous or binary, root / "source") as source:
                arns = {}
                for bucket, target, region in cases:
                    arns[bucket] = register(source, bucket, target, region)
                    wait_for(f"{bucket} registration", lambda: target_online(source, bucket, arns[bucket], region), bool)
            with site(binary, root / "source") as source:
                for bucket, target, region in cases:
                    wait_for(f"{bucket} heartbeat", lambda: target_online(source, bucket, arns[bucket], region), bool)
                    body = secrets.token_bytes(256)
                    source.put_object(bucket, "after-reload", body)
                    wait_for(f"{bucket} replication", lambda: target.get_object(bucket, "after-reload"),
                             lambda row: row.get("body") == body)
                if previous:
                    register(source, "region-new", default, None)
    return {"case_id": "s3.replication-region-reload", "targets": list(arns), "upgrade": previous is not None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    parser.add_argument("--previous-bin", type=Path, help="Create the source configuration on this older binary")
    args = parser.parse_args()
    print(json.dumps(exercise(args.rustfs_bin, args.previous_bin)))
