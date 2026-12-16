"""Verify a beta.11 scanner baseline and old hard quota on released binaries."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory

from botocore.exceptions import ClientError

from . import expansion_gate as pool
from .upgrade_expansion import Plan, verify_binaries
from .upgrade_integrity import Ledger, create_fixture_bucket, payload, put, wait_fixture_object_reads, wait_fixture_write_quorum

BUCKET = "legacy-usage-quota-check"
SEED = 48 * 1024
GROWTH = 4 * 1024
LIMIT = 128 * 1024
USAGE_FILES = (".usage.json", ".usage.json.bkp", ".bloomcycle.bin", ".usage.v2.json", ".usage.v2.json.bkp")


def media_files(roots):
    return {
        name: sum((root / ".rustfs.sys" / "buckets" / name / "xl.meta").is_file() for _, root in roots)
        for name in USAGE_FILES
    }


def check_stats(cluster, nodes, usage, *, allow_unknown=False):
    receipts = {}
    for node in nodes:
        status, data = cluster.admin(node, "GET", f"/quota-stats/{BUCKET}")
        receipts[node] = {"status": status, "data": data}
    return receipts, all(
        row["status"] == 200
        and isinstance(row["data"], dict)
        and row["data"].get("quota_limit") == LIMIT
        and "current_usage" in row["data"]
        and (row["data"]["current_usage"] == usage or (allow_unknown and row["data"]["current_usage"] is None))
        for row in receipts.values()
    )


def put_with_receipt(s3, key, size, ledger):
    try:
        reply, saved = put(s3, BUCKET, key, payload(key, size))
    except ClientError as error:
        return {
            "status": error.response["ResponseMetadata"]["HTTPStatusCode"],
            "code": error.response["Error"]["Code"],
            "requestId": error.response["ResponseMetadata"].get("RequestId"),
            "message": error.response["Error"].get("Message"),
        }
    ledger.plain[BUCKET][key] = saved
    return {"status": reply["ResponseMetadata"]["HTTPStatusCode"]}


def observe_ready(cluster, nodes, usage, roots):
    snapshots, matched = check_stats(cluster, nodes, usage)
    slots = media_files(roots)
    status, publication = cluster.admin(nodes[0], "GET", "/datausageinfo")
    if status != 200 or not isinstance(publication, dict):
        return None
    scanner = pool.extract_scanner_progress(publication)
    if (
        matched and slots[".usage.v2.json"] > len(roots) // 2
        and scanner["scanner_epoch"] and scanner["scanner_cycle"]
        and not publication.get("usage_snapshot_bootstrap_pending")
    ):
        return snapshots, slots, scanner
    return None


def run_case(plan, source, target, digests, image, evidence, scratch, results, *, intermediate=None, stats_first=False):
    allocation = plan.scenario.pool_allocations()[:1]
    start, profile = allocation[0]
    nodes = tuple(range(start, start + profile.nodes))
    server_env = {"RUSTFS_SCANNER_CYCLE": "5", "RUSTFS_SCANNER_START_DELAY_SECS": "2"}
    ledger = Ledger(plain={BUCKET: {}})
    with pool.fixture(
        target, image, evidence, "legacy-scanner-quota", nodes,
        node_drives={node: plan.scenario.node_drives()[node] for node in nodes},
        scratch=scratch, server_env=server_env,
    ) as cluster:
        cluster.stage(nodes, profile.volumes(start), profile.stripe_width, profile.parity)
        cluster.start_new(nodes, binary=source)
        cluster.wait_ready(nodes)
        wait_fixture_write_quorum(cluster, nodes, "source")
        verify_binaries(cluster, dict.fromkeys(nodes, digests["source"]), "source")
        roots, = cluster.disk_roots(allocation)
        node = nodes[0]
        with cluster.s3(node) as s3:
            create_fixture_bucket(s3, BUCKET, results, node=node)
            results["sourcePut"] = put_with_receipt(s3, "legacy-body", SEED, ledger)
        pool.require(results["sourcePut"]["status"] == 200, "Beta.11 could not write the fixture")
        ledger.checkpoint(cluster, nodes, "source")
        status, document = cluster.admin(
            node, "PUT", f"/set-bucket-quota?bucket={BUCKET}",
            {"quota": LIMIT, "quotatype": "hard"},
        )
        results["quotaSet"] = {"status": status, "data": document}
        pool.require(status == 200, "Beta.11 did not admit the quota configuration")

        # Beta.11 peers may retain cached bucket quota settings after a config write.
        # Restart on the same old drives to verify that the fixture quota is durable.
        cluster.replace_binary(nodes, source, "source-quota-restart")
        cluster.wait_ready(nodes)
        verify_binaries(cluster, dict.fromkeys(nodes, digests["source"]), "source-quota-restart")
        wait_fixture_object_reads(cluster, nodes, "source-quota-restart", BUCKET, "legacy-body", ledger.plain[BUCKET]["legacy-body"])
        ledger.checkpoint(cluster, nodes, "source-quota-restart")

        def legacy_ready():
            statistics, matched = check_stats(cluster, nodes, SEED)
            files = media_files(roots)
            results["sourceBaseline"] = {"stats": statistics, "media": files}
            return matched and files[".usage.json"] > len(roots) // 2 and files[".usage.v2.json"] == 0

        pool.wait_for("beta.11 usage baseline and old on-disk usage", legacy_ready, timeout=130, poll_interval=2)

        if intermediate is not None:
            cluster.replace_binary(nodes, intermediate, "intermediate-start")
            cluster.wait_ready(nodes)
            verify_binaries(cluster, dict.fromkeys(nodes, digests["intermediate"]), "intermediate")
            ledger.checkpoint(cluster, nodes, "intermediate")

            def stalled_bootstrap():
                files = media_files(roots)
                results["intermediateMedia"] = files
                if files[".usage.json"] <= len(roots) // 2 or files[".usage.v2.json"] <= len(roots) // 2:
                    return False
                message = "scanner usage bootstrap conflicts with persisted usage state at buckets/.usage.json"
                for log in cluster.node_logs(nodes).values():
                    if message in log:
                        results["intermediateBootstrapConflict"] = message
                        return True
                return False

            pool.wait_for("intermediate release leaves both usage generations and a bootstrap conflict",
                          stalled_bootstrap, timeout=80, poll_interval=2)

        cluster.server_env["RUSTFS_SCANNER_ENABLED"] = "false"
        cluster.replace_binary(nodes, target, "upgraded-before-v2")
        cluster.wait_ready(nodes)
        verify_binaries(cluster, dict.fromkeys(nodes, digests["target"]), "upgraded-before-v2")
        ledger.checkpoint(cluster, nodes, "upgraded-before-v2")
        results["preV2"] = pre = {"media": media_files(roots), "statsFirst": stats_first}
        if stats_first:
            pre["stats"], pre["statsContract"] = check_stats(cluster, nodes, SEED, allow_unknown=True)
        with cluster.s3(node) as s3:
            results["preV2"]["underLimit"] = put_with_receipt(s3, "under-limit", GROWTH, ledger)
            results["preV2"]["overLimit"] = put_with_receipt(s3, "over-limit", 96 * 1024, ledger)
        ledger.checkpoint(cluster, nodes, "pre-v2-after-quota-writes")
        if not stats_first:
            expected = sum(obj.size for obj in ledger.plain[BUCKET].values())
            pre["stats"], pre["statsContract"] = check_stats(cluster, nodes, expected, allow_unknown=True)
        status, quota = cluster.admin(node, "GET", f"/quota/{BUCKET}")
        pre["quotaProtocol"] = {"status": status, "data": quota}


        cluster.server_env["RUSTFS_SCANNER_ENABLED"] = "true"
        cluster.replace_binary(nodes, target, "target-enable-scanner")
        cluster.wait_ready(nodes)
        expected = sum(obj.size for obj in ledger.plain[BUCKET].values())
        stats, media, publication = pool.wait_for(
            "v2 usage and exact quota accounting",
            lambda: observe_ready(cluster, nodes, expected, roots),
            timeout=180, poll_interval=2,
        )
        ledger.checkpoint(cluster, nodes, "after-v2-converged")
        results["afterV2"] = {"stats": stats, "media": media, "scannerPublication": publication}
        pre = results["preV2"]
        results["pass"] = (
            pre["statsContract"]
            and pre["quotaProtocol"]["status"] == 200
            and isinstance(pre["quotaProtocol"]["data"], dict)
            and pre["quotaProtocol"]["data"].get("reservation_protocol") == 2
            and (pre["media"][".usage.v2.json"] == 0 if intermediate is None
                 else bool(results.get("intermediateBootstrapConflict")))
            and pre["underLimit"]["status"] == 200
            and pre["overLimit"].get("code") == "InvalidRequest"
            and "quota exceeded" in pre["overLimit"].get("message", "").lower()
        )


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--intermediate-plan", type=Path)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--stats-first", action="store_true")
    parser.add_argument("--artifact-cache", type=Path, help="Read verified packages and the cached Docker image")
    args = parser.parse_args()
    plan = Plan.load(args.config.resolve(strict=True), ("upgrade-only",))
    intermediate_plan = Plan.load(args.intermediate_plan.resolve(strict=True), ("upgrade-only",)) if args.intermediate_plan else None
    args.evidence_dir.mkdir(parents=True, exist_ok=False)
    report = {"pass": False, "fixture": "real beta.11 legacy usage before target scanner starts"}
    try:
        cache = args.artifact_cache.resolve(strict=True) if args.artifact_cache else None
        if cache is None:
            pool.run("docker", "pull", plan.fixture_image, timeout=600)
        image = pool.run("docker", "image", "inspect", "--format", "{{.Id}}", plan.fixture_image)
        with TemporaryDirectory(prefix="rustfs-legacy-scanner-artifacts-", dir=args.scratch) as artifact_dir:
            root = Path(artifact_dir)
            source, report["source"] = plan.source.prepare(root / "source", image, cache=cache)
            target, report["target"] = plan.target.prepare(root / "target", image, cache=cache)
            digests = {item: report[item]["binarySha256"] for item in ("source", "target")}
            intermediate = None
            if intermediate_plan is not None:
                pool.require(intermediate_plan.source.sha256 == plan.source.sha256, "Intermediate source differs")
                intermediate, report["intermediate"] = intermediate_plan.target.prepare(root / "intermediate", image, cache=cache)
                digests["intermediate"] = report["intermediate"]["binarySha256"]
                report["fixture"] = "on-disk half-migration produced by the intermediate official release"
            run_case(plan, source, target, digests, image, args.evidence_dir, args.scratch, report,
                     intermediate=intermediate, stats_first=args.stats_first)
    except Exception as error:
        report.update(errorType=type(error).__name__, error=str(error))
    finally:
        pool.write_json(args.evidence_dir / "scanner-quota-report.json", report)
    return 0 if report["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
