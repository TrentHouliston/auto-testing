"""RustFS #10810. Keep a verified first observation visible while new keys arrive."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import math
from pathlib import Path
import secrets
import signal
import tempfile
import time
from types import SimpleNamespace

from scripts.local_rustfs import local_rustfs
from .client import Client, ProbeError, bucket_view, integer, sha256, utc_now
from .hot_bucket_s3 import HotBucketStore

USAGE = "/rustfs/admin/v3/datausageinfo?view=snapshot"
ACCOUNT = "/rustfs/admin/v3/accountinfo?view=snapshot"
LOST_OBSERVATION = "AccountInfo lost or changed the completed observation for an unmeasured bucket"


def require(ok, message):
    if not ok:
        raise ProbeError(message, "FAIL")


def estimate(row):
    clock = row.get("completed_at")
    require(isinstance(clock, dict) and integer(clock.get("secs_since_epoch"))
            and integer(clock.get("nanos_since_epoch")) and clock["nanos_since_epoch"] < 10**9,
            "Malformed observed completion time")
    ms = clock["secs_since_epoch"] * 1000 + clock["nanos_since_epoch"] // 10**6
    require(ms > 0 and integer(row.get("objects")) and integer(row.get("size")),
            "Invalid observed usage")
    return {"objects": row["objects"], "size": row["size"], "completed_at": ms}


def account_row(account, bucket):
    require(isinstance(account, dict), "Malformed account response")
    rows = account.get("buckets")
    require(isinstance(rows, list), "Missing account bucket list")
    found = [r for r in rows if isinstance(r, dict) and r.get("name") == bucket]
    require(len(found) == 1, "Missing or duplicate account bucket")
    return found[0]


def exact(snapshot, bucket, count, size):
    view = bucket_view(snapshot, bucket)
    return (view["state"] in ("certified", "carried") and view["certificate"] is not None
            and (view["count"], view["size"]) == (count, size) and not view["pending"])


def check_totals(snapshot):
    measured = snapshot["buckets_usage"].values()
    require(integer(snapshot.get("objects_total_count")) and integer(snapshot.get("objects_total_size"))
            and snapshot["objects_total_count"] == sum(b["objects_count"] for b in measured)
            and snapshot["objects_total_size"] == sum(b["size"] for b in measured),
            "Observation leaked into certified totals")


def identity(snapshot):
    return snapshot.get("scanner_epoch"), snapshot.get("scanner_cycle")


def usage_snapshot(client):
    """Check the wire shape before comparing either side of a publication."""
    data = client.admin(USAGE)
    require(isinstance(data, dict) and data.get("snapshot_view") is True, "Strict usage snapshot unavailable")
    measured = data.get("buckets_usage")
    require(isinstance(measured, dict) and all(
        isinstance(row, dict) and integer(row.get("objects_count")) and integer(row.get("size"))
        for row in measured.values()), "Malformed or missing buckets_usage")
    observed = data.get("observed_buckets", {})
    require(isinstance(observed, dict) and all(isinstance(row, dict) for row in observed.values()),
            "Malformed observed_buckets")
    for field in ("unmeasured_buckets", "usage_snapshot_pending_buckets"):
        names = data.get(field, [] if field == "usage_snapshot_pending_buckets" else None)
        require(isinstance(names, list) and all(isinstance(name, str) for name in names), f"Malformed {field}")
    return data


def sample(client, hot):
    # The two routes have no shared read transaction. Discard pairs spanning
    # a new publication, including changes to the observed sidecar alone.
    before = usage_snapshot(client)
    if hot in before["buckets_usage"] or hot not in before.get("usage_snapshot_pending_buckets", []):
        return before, None
    row = account_row(client.admin(ACCOUNT), hot)
    after = usage_snapshot(client)
    if (identity(before) != identity(after)
            or hot not in after.get("usage_snapshot_pending_buckets", [])
            or before.get("observed_buckets", {}).get(hot) != after.get("observed_buckets", {}).get(hot)
            or hot in after["buckets_usage"]):
        return None, None
    return before, row


class LiveChecks:
    """Only completed publications with a pending, never-certified hot bucket count."""

    def __init__(self, store, count, size):
        self.store, self.count, self.size = store, count, size
        self.first = self.last = self.regression = self.reset = None
        self.cycles = 0

    def observe(self, snapshot, row):
        hot, cold = self.store.hot, self.store.cold
        if hot in snapshot["buckets_usage"]:
            raise ProbeError("Hot bucket already measured. Start from a cold fixture and increase write overlap",
                             "BLOCKED" if self.first is None else "FAIL")
        epoch, cycle = identity(snapshot)
        if (not integer(cycle) or not integer(epoch) or snapshot.get("usage_snapshot_complete") is not True
                or snapshot.get("usage_snapshot_partial") or snapshot.get("usage_snapshot_observational")
                or hot not in snapshot.get("usage_snapshot_pending_buckets", [])):
            return
        require(hot in snapshot["unmeasured_buckets"] and snapshot.get("usage_snapshot_converged") is False,
                "Pending initial bucket must remain unmeasured and unconverged")
        if hot not in snapshot.get("observed_buckets", {}):
            require(self.first is None, "Previously visible hot bucket observation disappeared")
            return
        if row is None or not exact(snapshot, cold, 1, self.size):
            return
        check_totals(snapshot)
        value = estimate(snapshot["observed_buckets"][hot])
        require(self.count <= value["objects"] <= self.count + self.store.appended
                and value["size"] == value["objects"] * self.size,
                "Observation is outside the append-only inventory bounds")
        require(all(k not in row for k in ("objects", "size", "usage_updated_at", "usage_value_state")),
                "AccountInfo promoted an unmeasured bucket to a measured row")
        progress = row.get("scan_progress", {})
        require(isinstance(progress, dict), "Malformed account scan_progress")
        record = {"epoch": epoch, "cycle": cycle, "appended": self.store.appended, "observed": value,
                  "account_estimate": row.get("observed_usage"), "initial": row.get("initial_scan"),
                  "progress": progress.get("objects"), "stage": progress.get("stage")}
        # Keep collecting after the first mismatch so a red baseline still
        # documents the next publication and the post-write reconciliation.
        supplied = row.get("observed_usage")
        if not (isinstance(supplied, dict) and all(integer(supplied.get(k)) and supplied[k] == v
                                                   for k, v in value.items())):
            self.regression = self.regression or record
        if (progress.get("partial") is True and integer(progress.get("objects"))
                and progress["objects"] < value["objects"]
                and integer(progress.get("updated_at")) and progress["updated_at"] >= value["completed_at"]):
            self.reset = self.reset or record
        if self.last:
            require(epoch == self.last["epoch"] and cycle >= self.last["cycle"], "Unstable scanner identity")
            require(value["objects"] >= self.last["observed"]["objects"], "Append-only observation count regressed")
            require(value["completed_at"] >= self.last["observed"]["completed_at"], "Observation time regressed")
            if (cycle == self.last["cycle"] or value["completed_at"] == self.last["observed"]["completed_at"]
                    or self.store.appended == self.last["appended"]):
                return
        if self.store.appended:
            self.cycles += 1
            self.first = self.first or record
            self.last = record

    def summary(self):
        return {"distinct_cycles": self.cycles, "first": self.first, "last": self.last,
                "first_mismatch": self.regression, "smaller_live_progress": self.reset}


class Diagnostics:
    """Keep only fixture data. Never archive an account response, policy or credentials."""

    def __init__(self, path, store):
        self.path, self.store = path, store

    def save(self, stem, record):
        data = record.get("response")
        info = {k: record[k] for k in ("collected_at", "status", "duration_seconds") if k in record}
        # The client calls this before validating even a non-200 response.
        if isinstance(data, dict):
            hot = self.store.hot
            rows = data.get("buckets")
            if isinstance(rows, list):
                row = next((r for r in rows if isinstance(r, dict) and r.get("name") == hot), {})
                info["account"] = {k: row[k] for k in ("objects", "size", "initial_scan", "observed_usage",
                                                        "scan_progress", "usage_value_state") if k in row}
            else:
                pending = data.get("usage_snapshot_pending_buckets")
                info.update(identity=identity(data), pending=isinstance(pending, list) and hot in pending)
                for field, key in (("observed_buckets", "observed"), ("initial_scan_progress", "progress"),
                                   ("buckets_usage", "measured")):
                    mapping = data.get(field)
                    row = mapping.get(hot) if isinstance(mapping, dict) else None
                    if isinstance(row, dict):
                        info[key] = row.get("objects_count") if key == "measured" else row
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(info) + "\n")
        return self.path.name


def exercise(options, store, endpoint, report, environment=None):
    client = Client([endpoint], [], Diagnostics(options.results / "samples.jsonl", store),
                    region=options.region, environment=environment)
    live = LiveChecks(store, options.count, options.size)
    deadline = time.monotonic() + options.live_timeout
    next_put = 0
    try:
        while time.monotonic() < deadline:
            if time.monotonic() >= next_put:
                store.append(store.appended, options.size)
                next_put = time.monotonic() + options.write_interval
            snapshot, row = sample(client, store.hot)
            if snapshot is not None:
                live.observe(snapshot, row)
            if live.cycles >= 2 and (live.reset or not options.require_reset):
                break
            time.sleep(min(options.poll_interval, max(0, next_put - time.monotonic())))
        else:
            raise ProbeError("Missing two distinct pending observations under writes or required progress reset", "FAIL")
    finally:
        report.update(live.summary(), acknowledged_appends=store.appended)

    inventory = store.verify(options.count, store.appended, options.size)
    report["inventory"] = inventory
    count, size = inventory["hot"]["count"], inventory["hot"]["size"]
    deadline = time.monotonic() + options.quiet_timeout
    while time.monotonic() < deadline:
        snapshot = usage_snapshot(client)
        if (exact(snapshot, store.hot, count, size) and exact(snapshot, store.cold, 1, options.size)
                and store.hot not in snapshot["unmeasured_buckets"]):
            check_totals(snapshot)
            row = account_row(client.admin(ACCOUNT), store.hot)
            require(row.get("usage_value_state") in ("carried", "certified") and row.get("initial_scan") is False
                    and (row.get("objects"), row.get("size")) == (count, size), "AccountInfo did not settle exactly")
            report["quiet_certificate"] = bucket_view(snapshot, store.hot)["certificate"]
            break
        time.sleep(options.poll_interval)
    else:
        raise ProbeError("No exact post-write certificate before deadline", "FAIL")
    require(live.regression is None, LOST_OBSERVATION)


def seed(options, store, report):
    report.update(hot=store.hot, cold=store.cold)
    store.create()
    store.seed(options.count, options.size)


@contextmanager
def disposable_volume(options, report):
    volume = tempfile.TemporaryDirectory(dir=options.scratch)
    try:
        yield volume.name
    finally:
        volume.cleanup()
        require(not Path(volume.name).exists(), "Temporary volume survived cleanup")
        report["cleanup"] = "PASS"


def run_local(options, report):
    credentials = SimpleNamespace(access_key=secrets.token_hex(10), secret_key=secrets.token_hex(24))
    report["binary_sha256"] = sha256(options.binary)
    auth = {"RUSTFS_ACCESS_KEY": credentials.access_key, "RUSTFS_SECRET_KEY": credentials.secret_key}
    with disposable_volume(options, report) as temp:
        root = Path(temp).resolve()
        with local_rustfs(options.binary, credentials, root, {"RUSTFS_SCANNER_ENABLED": "false"}) as port:
            store = HotBucketStore(f"http://127.0.0.1:{port}", options.region, options.workers, root, auth)
            seed(options, store, report)
        env = {"RUSTFS_SCANNER_ENABLED": "true", "RUSTFS_SCANNER_START_DELAY_SECS": "2",
               "RUSTFS_SCANNER_CYCLE": "1", "RUSTFS_SCANNER_CYCLE_MAX_DURATION_SECS": "21600",
               "RUSTFS_SCANNER_SPEED": "fastest", "RUSTFS_SCANNER_DISK_IO_BUDGET_IOPS": str(options.iops),
               "RUSTFS_SCANNER_DISK_IO_BUDGET_BYTES_PER_SEC": "off"}
        with local_rustfs(options.binary, credentials, root, env) as port:
            endpoint = f"http://127.0.0.1:{port}"
            store.reconnect(endpoint)
            exercise(options, store, endpoint, report, auth)


def run_remote(options, report):
    store = HotBucketStore(options.endpoint, options.region, options.workers, options.results)
    try:
        seed(options, store, report)
        exercise(options, store, options.endpoint, report)
    finally:
        store.cleanup()
        report["cleanup"] = "PASS"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("smoke", "soak-million"))
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--binary", type=Path, help="Boot an isolated single-drive server twice")
    target.add_argument("--endpoint", help="Dedicated empty test deployment with a delayed first scan")
    parser.add_argument("--results", required=True, type=Path, help="New evidence directory")
    parser.add_argument("--scratch", type=Path, help="Parent of the disposable local volume")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--size", type=int, default=1024)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--write-interval", type=float)
    parser.add_argument("--poll-interval", type=float)
    parser.add_argument("--live-timeout", type=float)
    parser.add_argument("--quiet-timeout", type=float)
    parser.add_argument("--iops", type=int, help="Local scanner IOPS cap")
    parser.add_argument("--require-reset", action="store_true", help="Require a smaller next-sweep partial sample")
    options = parser.parse_args(argv)
    large = options.case == "soak-million"
    options.count = 1_000_000 if large else 2048
    defaults = {"write_interval": 20 if large else 0.5, "poll_interval": 5 if large else 0.5,
                "live_timeout": 48_600 if large else 300, "quiet_timeout": 25_200 if large else 180,
                "iops": 800 if large else 400}
    for name, default in defaults.items():
        value = getattr(options, name)
        if value is None:
            setattr(options, name, default)
        elif value <= 0 or not math.isfinite(value):
            parser.error(f"{name} must be positive and finite")
    if not 1 <= options.workers <= 128 or not 1 <= options.size <= 1024 * 1024:
        parser.error("Expected 1..128 workers and 1..1048576 bytes per object")
    if options.binary and options.region != "us-east-1":
        parser.error("The local server uses us-east-1")
    return options


def interrupted(signum, _frame):
    signal.signal(signum, signal.SIG_IGN)
    raise ProbeError("Run interrupted")


def main(argv=None):
    options = parse_args(argv)
    signal.signal(signal.SIGTERM, interrupted)
    options.results.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {"case": options.case, "seed_objects": options.count, "object_bytes": options.size,
              "write_interval": options.write_interval, "poll_interval": options.poll_interval,
              "require_reset": options.require_reset, "iops": options.iops if options.binary else None,
              "started": utc_now(), "verdict": "INFRA_ERROR", "cleanup": "PENDING"}
    try:
        if options.binary:
            run_local(options, report)
        else:
            run_remote(options, report)
        report["verdict"] = "PASS"
    except ProbeError as exc:
        report.update(verdict=exc.verdict, reason=str(exc))
        if exc.cleanup_status:
            report["cleanup"] = exc.cleanup_status
    finally:
        report["finished"] = utc_now()
        if report["cleanup"] == "PENDING":
            report["cleanup"] = "CHECK_MANIFEST" if options.endpoint else "CHECK_DISPOSABLE_VOLUME"
        result = json.dumps(report, indent=2)
        (options.results / "result.json").write_text(result + "\n", encoding="utf-8")
        print(result)
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
