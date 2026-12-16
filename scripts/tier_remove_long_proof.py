#!/usr/bin/env python3
"""TIER-116..118: long, stalled and cancelled tier removal proofs (#10514)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from uuid import UUID, uuid4

if __package__:
    from .lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_error, require_status
    from .sts_root_regression import stop_process
else:
    from lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_error, require_status
    from sts_root_regression import stop_process


TIER = "/rustfs/admin/v3/tier"
MUTATIONS = TIER + "/COLD/mutations/"
IDLE_TIMEOUT = 15 * 60
CLEANUP_TIMEOUT = 30
ORIGINAL_TTL = 15 * 60
READ_DELAY = 2
BUCKETS = ORIGINAL_TTL // READ_DELAY + 12
REMOVE_TIMEOUT = ORIGINAL_TTL + 300
PAYLOAD = b"untiered control for rustfs/rustfs#10514"


@contextmanager
def server(binary, directory, credentials, target=None, host="127.0.0.1", barrier_dir=None, lock_acquire_timeout=None):
    directory.mkdir(exist_ok=True)
    data = directory / "data"
    data.mkdir(exist_ok=True)
    with socket.socket() as sock:
        sock.bind((host, 0))
        address = f"{host}:{sock.getsockname()[1]}"
    client = SigV4Client(f"http://{address}", *credentials)
    env = {k: v for k, v in os.environ.items() if not k.startswith("RUSTFS_")}
    env.update(RUSTFS_ACCESS_KEY=client.access_key, RUSTFS_SECRET_KEY=client.secret_key,
               RUSTFS_CONSOLE_ENABLE="false", RUSTFS_SCANNER_ENABLED="false",
               RUSTFS_UNSAFE_BYPASS_DISK_CHECK="true", RUSTFS_OBS_METRICS_EXPORT_ENABLED="false",
               NO_PROXY="*", no_proxy="*")
    if target:
        env["RUSTFS_OUTBOUND_ALLOW_ORIGINS"] = target.endpoint
    if lock_acquire_timeout is not None:
        env["RUSTFS_OBJECT_LOCK_ACQUIRE_TIMEOUT"] = str(lock_acquire_timeout)
    if barrier_dir is not None:
        env["RUSTFS_E2E_TIER_PROOF_BARRIER_DIR"] = str(barrier_dir)
    with (directory / "server.log").open("ab") as log:
        child = subprocess.Popen([binary, "server", "--address", address, str(data)], cwd=directory,
                                 env=env, stdout=log, stderr=log, start_new_session=True)
        try:
            deadline = time.monotonic() + 90
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    if client.request("GET", "/health/ready", sign=False, timeout=2).status == 200:
                        break
                except EndpointUnavailable:
                    pass
                time.sleep(0.2)
            else:
                raise CaseFailed(f"{directory.name} did not become ready (exit={child.poll()})")
            yield client
        finally:
            stop_process(child)


def check_tiers(source, present):
    response = source.request("GET", TIER)
    if response.status != 200:
        raise CaseFailed(f"list tiers returned HTTP {response.status}")
    try:
        tiers = json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CaseFailed("invalid tier list JSON") from error
    if not present and tiers == []:
        return tiers
    if present and isinstance(tiers, list) and len(tiers) == 1 and isinstance(tiers[0], dict):
        provider = tiers[0].get("rustfs")
        if tiers[0].get("type") == "rustfs" and isinstance(provider, dict) and provider.get("name") == "COLD":
            return tiers
    raise CaseFailed(f"unexpected tier list, expected COLD present={present}")


def check_empty(target):
    response = target.request("GET", "/cold-bucket", query={"list-type": "2"})
    require_status(response, 200, "list remote objects")
    root = response.xml()
    if (root.findtext("{*}KeyCount") != "0" or root.findtext("{*}IsTruncated") != "false"
            or root.findall("{*}Contents")):
        raise CaseFailed("expected an empty remote bucket")


@contextmanager
def hold_reads(paths):
    # A Linux write lease notifies its owner on a conflicting open. Never write
    # metadata. Closing the descriptor releases even a pending lease break.
    with ExitStack() as stack:
        previous = signal.signal(signal.SIGIO, signal.SIG_IGN)
        stack.callback(signal.signal, signal.SIGIO, previous)
        pending = []
        for path in paths:
            stream = stack.enter_context(path.open("r+b"))
            fcntl.fcntl(stream, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            pending.append(stream)
        yield pending


def pace_walk(pending, removal, probe):
    # Each bucket is walked separately. Delay only observed opens, well below
    # the per-drive stall budget. No process suspension or clock adjustment.
    first = None
    still_locked = None
    deadline = time.monotonic() + 30
    while pending and not removal.done():
        now = time.monotonic()
        if first is not None and now - first > ORIGINAL_TTL and still_locked is None:
            # Exclude opens already queued before the threshold. Require a
            # future write-to-read lease downgrade on a different control.
            still_locked = {s for s in pending if fcntl.fcntl(s, fcntl.F_GETLEASE) == fcntl.F_WRLCK}
        stream = next((s for s in pending if fcntl.fcntl(s, fcntl.F_GETLEASE) == fcntl.F_RDLCK), None)
        if stream is None:
            if now >= deadline:
                raise CaseFailed("no progress opening leased source metadata")
            time.sleep(0.05)
            continue
        if first is None:
            require_error(probe(), 409, ["XMinioAdminTierBackendInUse"], "update during proof")
            first = time.monotonic()
            print("TIER-116: proof active, concurrent tier update blocked", flush=True)
        elif still_locked and stream in still_locked:
            print(f"TIER-116: observed another metadata open after {now - first:.1f}s", flush=True)
            return probe()
        time.sleep(READ_DELAY)
        stream.close()
        pending.remove(stream)
        deadline = time.monotonic() + 30
    return None


def remove_once(source, paths, config, executor):
    def probe():
        # A second configuration update enters recovery before validation.
        # While the remove owns Prepared, it must see the admission fence.
        return source.request("PUT", TIER, body=config, timeout=2)

    with hold_reads(paths) as pending:
        removal = executor.submit(source.request, "DELETE", TIER + "/COLD", timeout=REMOVE_TIMEOUT)
        late_probe = pace_walk(pending, removal, probe)
    try:
        result = removal.result(timeout=60)
    except TimeoutError as error:
        raise CaseFailed("tier remove did not finish after releasing metadata leases") from error
    require_status(result, 200, "first non-force tier remove")
    if late_probe is None:
        raise CaseFailed("no proof of a live walk spanning the original Prepared TTL")
    require_error(late_probe, 409, ["XMinioAdminTierBackendInUse"], "update after original TTL")


def check_controls(source, buckets):
    for bucket in buckets:
        response = source.request("GET", f"/{bucket}/control")
        require_status(response, 200, "read control")
        if response.body != PAYLOAD:
            raise CaseFailed(f"control bytes changed in {bucket}")


def mutation(source, state, expected_id=None, *, cancel=False):
    method = "DELETE" if cancel else "GET"
    path = MUTATIONS + expected_id if expected_id else TIER + "/COLD/mutation"
    response = source.request(method, path, timeout=2)
    require_status(response, 202 if cancel and state == "cancelling" else 200, f"{method} {path}")
    data = response.json()
    if (not isinstance(data, dict) or data.get("tier") != "COLD" or data.get("kind") != "remove"
            or data.get("state") != state):
        raise CaseFailed(f"expected COLD removal in state {state}")
    identity = data.get("mutationId")
    try:
        parsed = UUID(identity) if isinstance(identity, str) else None
    except ValueError:
        parsed = None
    if not parsed or not parsed.int or str(parsed) != identity or (expected_id and identity != expected_id):
        raise CaseFailed("missing, invalid or unexpected mutation ID")
    for field in ("progressSeq", "idleMillis"):
        if type(data.get(field)) is not int or data[field] < 0:
            raise CaseFailed(f"invalid {field}")
    return data


def wait_for_progress(source, removal, directory, nonce, index, bucket):
    marker = directory / f"reached.{nonce}.{index}.json"
    deadline = time.monotonic() + 30
    while not marker.exists():
        if removal.done():
            result, _ = removal.result()
            raise CaseFailed(f"DELETE returned HTTP {result.status} before barrier {index}, check test hooks")
        if time.monotonic() >= deadline:
            raise CaseFailed(f"missing proof barrier {index}")
        time.sleep(0.05)
    try:
        event = json.loads(marker.read_bytes())
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CaseFailed("invalid proof barrier JSON") from error
    active = mutation(source, "scanning")
    observed = time.monotonic()
    if (not isinstance(event, dict) or event.get("nonce") != nonce or event.get("bucket") != bucket
            or event.get("mutationId") != active["mutationId"] or type(event.get("progressSeq")) is not int
            or event["progressSeq"] != active["progressSeq"] or not active["progressSeq"]):
        raise CaseFailed("proof barrier does not match live progress")
    return active, observed


def expect_scanning(source, removal, start, duration, baseline):
    remaining = start + duration - time.monotonic()
    if remaining <= 0:
        raise CaseFailed("missed the live proof observation window")
    try:
        result, _ = removal.result(timeout=remaining)
    except TimeoutError:
        if removal.done():
            raise CaseFailed("client timed out during proof")
    else:
        raise CaseFailed(f"DELETE returned HTTP {result.status} before the idle deadline")
    current = mutation(source, "scanning")
    if (current["mutationId"] != baseline["mutationId"] or current["progressSeq"] != baseline["progressSeq"]
            or current["idleMillis"] < duration * 1000):
        raise CaseFailed("stalled proof changed identity, reported progress or reset its idle clock")


def stall_proof(source, buckets, directory, executor):
    # The hook pauses only the scan, after a completed bucket. Both the
    # supervisor and the real monotonic clock must keep running.
    def timed_remove():
        result = source.request("DELETE", TIER + "/COLD", timeout=REMOVE_TIMEOUT)
        return result, time.monotonic()

    nonce = secrets.token_hex(16)
    pending = directory / "pending.json"
    arm = directory / "arm.json"
    pending.write_text(json.dumps({"nonce": nonce, "tier": "COLD", "buckets": buckets[:2]}))
    pending.replace(arm)
    release_first = directory / f"release.{nonce}.1"
    release_second = directory / f"release.{nonce}.2"
    try:
        removal = executor.submit(timed_remove)
        first, _ = wait_for_progress(source, removal, directory, nonce, 1, buckets[0])
        started = time.monotonic()
        expect_scanning(source, removal, started, 15, first)
        released = time.monotonic()
        release_first.touch()
        second, paused = wait_for_progress(source, removal, directory, nonce, 2, buckets[1])
        if (second["mutationId"] != first["mutationId"] or second["progressSeq"] <= first["progressSeq"]
                or second["idleMillis"] >= 5000):
            raise CaseFailed("second bucket did not advance the same proof and reset its idle clock")
        # The server sampled idleMillis before the client received the complete response.
        # Subtract its whole milliseconds from response completion to bound
        # the latest possible progress time and avoid accepting an early exit.
        last_progress = max(released, paused - second["idleMillis"] / 1000)
        print("TIER-117: progress advanced, waiting for 900 seconds of inactivity", flush=True)
        # Sample past the original absolute deadline but before the idle deadline.
        expect_scanning(source, removal, paused, IDLE_TIMEOUT - 10, second)
        try:
            result, finished = removal.result(timeout=paused + IDLE_TIMEOUT + CLEANUP_TIMEOUT - time.monotonic())
        except TimeoutError as error:
            raise CaseFailed("stalled proof did not exit within the cleanup budget") from error
        elapsed = finished - last_progress
        require_error(result, 504, ["TierProofStalled"], "idle timeout")
        final = mutation(source, "timed_out", first["mutationId"])
        if (elapsed < IDLE_TIMEOUT or final["idleMillis"] < IDLE_TIMEOUT * 1000
                or final["progressSeq"] != second["progressSeq"]):
            raise CaseFailed("no evidence of 900 seconds without progress after the second bucket")
        require_error(source.request("DELETE", MUTATIONS + final["mutationId"], timeout=2), 409,
                      ["TierMutationNotCancelable"], "cancel after idle timeout")
        print(f"TIER-117: observed TierProofStalled after {elapsed:.1f}s of inactivity", flush=True)
    finally:
        arm.unlink(missing_ok=True)
        release_first.touch()
        release_second.touch()


@contextmanager
def paused_remove(source, paths, executor):
    with hold_reads(paths[:1]) as streams:
        removal = executor.submit(source.request, "DELETE", TIER + "/COLD", timeout=60)
        deadline = time.monotonic() + 10
        while fcntl.fcntl(streams[0], fcntl.F_GETLEASE) != fcntl.F_RDLCK:
            if removal.done():
                result = removal.result()
                raise CaseFailed(f"DELETE returned HTTP {result.status} before opening a control")
            if time.monotonic() >= deadline:
                raise CaseFailed("no read observed during removal")
            time.sleep(0.05)
        yield removal, mutation(source, "scanning")["mutationId"]


def cancel_proof(source, paths, executor):
    with paused_remove(source, paths, executor) as (removal, identity):
        unknown = source.request("DELETE", MUTATIONS + str(uuid4()), timeout=2)
        require_error(unknown, 404, ["TierMutationNotFound"], "cancel unknown mutation")
        if mutation(source, "scanning")["mutationId"] != identity:
            raise CaseFailed("unknown cancellation changed the active removal")
        mutation(source, "cancelling", identity, cancel=True)
    require_error(removal.result(timeout=CLEANUP_TIMEOUT), 409, ["TierMutationCancelled"], "cancelled remove")
    mutation(source, "cancelled", identity)
    print("TIER-118: original removal cancelled, checking cleanup and stale cancellation", flush=True)
    return identity


def replay_cancel(source, paths, executor, previous):
    with paused_remove(source, paths, executor) as (removal, current):
        if current == previous:
            raise CaseFailed("retry reused the cancelled mutation ID")
        mutation(source, "cancelled", previous, cancel=True)
        if mutation(source, "scanning")["mutationId"] != current:
            raise CaseFailed("stale cancellation changed the active removal")
    require_status(removal.result(timeout=CLEANUP_TIMEOUT), 200, "retry after cancellation")
    mutation(source, "committed", current)
    require_error(source.request("DELETE", MUTATIONS + current, timeout=2), 409,
                  ["TierMutationNotCancelable"], "cancel after commit")


def check_aborted(source, target, buckets, original_tiers):
    require_error(source.request("GET", TIER + "/COLD/mutation", timeout=2), 404,
                  ["TierMutationNotFound"], "active mutation after cleanup")
    if check_tiers(source, True) != original_tiers:
        raise CaseFailed("tier configuration changed after aborted removal")
    check_controls(source, buckets)
    check_empty(target)


def run(binary, root, target_host, case_id="TIER-116"):
    source_dir = root / "source"
    source_keys = (secrets.token_hex(10), secrets.token_hex(24))
    target_keys = (secrets.token_hex(10), secrets.token_hex(24))
    with ThreadPoolExecutor(max_workers=1) as executor, server(binary, root / "target", target_keys, host=target_host) as target:
        require_status(target.request("PUT", "/cold-bucket"), 200, "create remote bucket")
        config = json.dumps({"type": "rustfs", "rustfs": {
            "name": "COLD", "endpoint": target.endpoint, "bucket": "cold-bucket", "prefix": "archive/",
            "accessKey": target.access_key, "secretKey": target.secret_key, "region": "us-east-1",
            "storageClass": "",
        }}).encode()
        bucket_count = BUCKETS if case_id == "TIER-116" else 3
        buckets = [f"proof-{i:04d}" for i in range(bucket_count)]
        # Give the server time to return an admission conflict before either
        # TIER-116 probe hits the two-second client deadline.
        source_options = {"lock_acquire_timeout": 1} if case_id == "TIER-116" else {}
        hooks = {}
        if case_id == "TIER-117":
            hooks["barrier_dir"] = root / "proof-barrier"
            hooks["barrier_dir"].mkdir()
        with server(binary, source_dir, source_keys, target, **source_options, **hooks) as source:
            require_status(source.request("PUT", TIER, body=config), 200, "add COLD")
            original_tiers = check_tiers(source, True)
            check_empty(target)
            for bucket in buckets:
                require_status(source.request("PUT", f"/{bucket}"), 200, "create source bucket")
                require_status(source.request("PUT", f"/{bucket}/control", body=PAYLOAD), 200, "put control")
            print(f"{case_id}: seeded {len(buckets)} buckets", flush=True)
            paths = [source_dir / "data" / bucket / "control" / "xl.meta" for bucket in buckets]
            if case_id == "TIER-116":
                remove_once(source, paths, config, executor)
            elif case_id == "TIER-117":
                stall_proof(source, buckets, hooks["barrier_dir"], executor)
                check_aborted(source, target, buckets, original_tiers)
                require_status(source.request("DELETE", TIER + "/COLD"), 200, "retry after idle timeout")
            elif case_id == "TIER-118":
                previous = cancel_proof(source, paths, executor)
                check_aborted(source, target, buckets, original_tiers)
                replay_cancel(source, paths, executor, previous)
            else:
                raise CaseFailed(f"unknown tier removal case {case_id}")
            check_tiers(source, False)
        with server(binary, source_dir, source_keys, target, **source_options) as source:
            check_tiers(source, False)
            check_controls(source, buckets)
        check_empty(target)


def preserve_failure_logs(root, case_id):
    logs = {}
    for role in ("source", "target"):
        path = root / role / "server.log"
        if path.is_file() and not path.is_symlink():
            logs[role] = path
    if not logs:
        return
    destination = Path(tempfile.mkdtemp(prefix=f"{case_id.lower()}-failure-logs-"))
    print(f"{case_id}: private server diagnostics directory {destination}", file=sys.stderr)
    for role, path in logs.items():
        try:
            with (
                path.open("rb") as source,
                open(destination / f"{role}.log", "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as target,
            ):
                shutil.copyfileobj(source, target)
        except OSError:
            print(f"{case_id}: could not save the {role} server log", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=("TIER-116", "TIER-117", "TIER-118"), default="TIER-116")
    parser.add_argument("--rustfs-binary", default="rustfs")
    parser.add_argument("--target-host", type=ipaddress.IPv4Address, required=True,
                        help="private IPv4 address on this isolated host for the temporary remote server")
    args = parser.parse_args()
    if not any(args.target_host in ipaddress.ip_network(block)
               for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        parser.error("--target-host must be a local RFC 1918 address")
    binary = shutil.which(args.rustfs_binary)
    if sys.platform != "linux" or not hasattr(fcntl, "F_SETLEASE") or not binary:
        parser.error("requires Linux file leases and an executable RustFS binary")
    try:
        with tempfile.TemporaryDirectory(prefix=args.case.lower() + "-") as temp:
            root = Path(temp)
            try:
                run(str(Path(binary).resolve()), root, str(args.target_host), args.case)
            except Exception:
                try:
                    preserve_failure_logs(root, args.case)
                except OSError:
                    print(f"{args.case}: could not create the private diagnostics directory", file=sys.stderr)
                raise
    except (CaseFailed, OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL {args.case}: {error}", file=sys.stderr)
        return 1
    print(f"PASS {args.case}: tier absent and controls intact after restart")
    return 0


def terminate(signum, _frame):
    # Unwind the lease stack and stop both owned servers on CI cancellation.
    signal.signal(signum, signal.SIG_IGN)
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    sys.exit(main())
