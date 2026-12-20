#!/usr/bin/env python3
"""Check TBL-114: table-bucket enablement with ordinary writes in flight.

Wait phase: for each serving endpoint, an ordinary PutObject into a plain bucket starts on
that endpoint and keeps sending its body. The bucket is then enabled as a table bucket
through the primary endpoint. Enablement must not answer before the server has received the
last body byte of that write, because the write was admitted as an ordinary-bucket write and
may still publish. After enablement, every endpoint must reject a plain write into the
reserved catalog prefix.

Pending phase: the ordinary write, through a peer when one is configured, outlasts the
server's drain timeout. Enablement must answer 202 with `enablement-pending: true`, later
writes must not wait, namespace creation must return 503 while the earlier write is in
flight, and every endpoint must reject reserved-prefix writes. Once the write finishes, the
server must finish enablement on its own, after which namespace creation succeeds.
"""

import argparse
import json
import os
import sys
import threading
import time

from lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_error, require_status

RESERVED_PROBE_KEY = ".rustfs-table/warehouses/default/tbl114-probe"
INFLIGHT_KEY = "tbl114/inflight"
AFTER_KEY = "tbl115/after"
NAMESPACE = "tbl115"
PENDING_FIELD = "enablement-pending"
# A write admitted after the marker must not wait for the in-flight one; a lock wait would
# take the server's 5 s acquire timeout.
UNDELAYED_WRITE_SECONDS = 2.0
RESERVED_REJECTION_CODES = ("AccessDenied", "InvalidRequest", "ReservedCatalogObject")
CHUNK = 64 * 1024


class SlowPut(threading.Thread):
    """Send one PutObject whose body arrives over a fixed duration."""

    def __init__(self, client, bucket, key, chunks, hold_s):
        super().__init__(daemon=True)
        self.client, self.bucket, self.key = client, bucket, key
        self.chunks, self.hold_s = chunks, hold_s
        self.first_byte_sent = threading.Event()
        self.last_byte_sent_at = None
        self.response = None
        self.error = None

    def body(self):
        pause = self.hold_s / max(1, self.chunks - 1)
        for index in range(self.chunks):
            if index:
                time.sleep(pause)
            yield bytes([index % 251]) * CHUNK
            if index == 0:
                self.first_byte_sent.set()
        self.last_byte_sent_at = time.monotonic()

    def run(self):
        try:
            self.response = self.client.request(
                "PUT", f"/{self.bucket}/{self.key}", body=self.body(), payload_hash="UNSIGNED-PAYLOAD",
                headers={"Content-Length": str(self.chunks * CHUNK)}, timeout=self.hold_s + 30)
        except Exception as exc:  # reported by the main thread
            self.error = exc
        finally:
            self.first_byte_sent.set()


def enable_while_write_in_flight(primary, writer, bucket, rest_path, enable_delay_s, hold_s):
    """Return the enable response and the finished write for one serving endpoint."""
    require_status(primary.request("PUT", f"/{bucket}"), 200, f"CreateBucket {bucket}")
    chunks = max(2, int(hold_s / 0.25) + 1)
    put = SlowPut(writer, bucket, INFLIGHT_KEY, chunks, hold_s)
    put.start()
    if not put.first_byte_sent.wait(10):
        raise CaseFailed("the in-flight PutObject did not start sending its body")
    time.sleep(enable_delay_s)
    if put.error is not None or put.response is not None:
        raise CaseFailed(f"the in-flight PutObject ended before enablement started: {put.error or put.response.status}")
    enable = primary.request("PUT", f"{rest_path}/v1/buckets/{bucket}")
    enabled_at = time.monotonic()
    put.join(hold_s + 40)
    if put.is_alive():
        raise CaseFailed("the in-flight PutObject did not finish")
    if put.error is not None:
        raise CaseFailed(f"the in-flight PutObject failed: {put.error}")
    return enable, enabled_at, put


def check_endpoint(primary, writer, endpoints, label, bucket, rest_path, enable_delay_s, hold_s):
    enable, enabled_at, put = enable_while_write_in_flight(primary, writer, bucket, rest_path, enable_delay_s, hold_s)
    require_status(put.response, 200, f"{label}: ordinary PutObject admitted before enablement")
    require_status(enable, 200, f"{label}: enable table bucket while an ordinary write is in flight")
    if put.last_byte_sent_at is None or enabled_at <= put.last_byte_sent_at:
        early = (put.last_byte_sent_at or enabled_at) - enabled_at
        raise CaseFailed(f"{label}: enablement answered {early:.2f}s before the in-flight ordinary write "
                         "finished sending its body")
    head = primary.request("HEAD", f"/{bucket}/{INFLIGHT_KEY}")
    require_status(head, 200, f"{label}: HEAD the write admitted before enablement")
    if head.header("content-length") != str(put.chunks * CHUNK):
        raise CaseFailed(f"{label}: the write admitted before enablement has {head.header('content-length')} bytes")
    for name, client in endpoints:
        probe = client.request("PUT", f"/{bucket}/{RESERVED_PROBE_KEY}", body=b"x")
        require_error(probe, (400, 403), RESERVED_REJECTION_CODES,
                      f"{label}: reserved-prefix write through {name} right after enablement")
    return enabled_at - put.last_byte_sent_at


def cleanup(primary, bucket, rest_path):
    # A wrongly accepted reserved-prefix probe would block catalog disablement, so remove it first.
    for request in (("DELETE", f"/{bucket}/{INFLIGHT_KEY}"), ("DELETE", f"/{bucket}/{AFTER_KEY}"),
                    ("DELETE", f"/{bucket}/{RESERVED_PROBE_KEY}"),
                    ("DELETE", f"{rest_path}/v1/{bucket}/namespaces/{NAMESPACE}"),
                    ("DELETE", f"{rest_path}/v1/buckets/{bucket}"), ("DELETE", f"/{bucket}")):
        try:
            primary.request(*request)
        except EndpointUnavailable:
            pass


def run(primary, peer, rest_path, bucket_prefix, enable_delay_s, hold_s):
    endpoints = [("primary", primary)] + ([("peer", peer)] if peer is not None else [])
    failures = []
    for index, (label, writer) in enumerate(endpoints):
        bucket = f"{bucket_prefix}-{index}"
        try:
            margin = check_endpoint(primary, writer, endpoints, f"write via {label}", bucket, rest_path,
                                    enable_delay_s, hold_s)
        except CaseFailed as exc:
            failures.append(str(exc))
            continue
        finally:
            cleanup(primary, bucket, rest_path)
        print(f"write via {label}: enablement answered {margin:.2f}s after the ordinary write's last byte; "
              f"reserved-prefix writes were rejected on {len(endpoints)} endpoint(s)", flush=True)
    if failures:
        raise CaseFailed("\n".join(failures))


def table_bucket(client, rest_path, bucket, label):
    response = client.request("GET", f"{rest_path}/v1/buckets/{bucket}")
    require_status(response, 200, label)
    try:
        return response.json()
    except (CaseFailed, ValueError):
        raise CaseFailed(f"{label}: the table-bucket response is not JSON") from None


def create_namespace(client, rest_path, bucket):
    return client.request("POST", f"{rest_path}/v1/{bucket}/namespaces", headers={"Content-Type": "application/json"},
                          body=json.dumps({"namespace": [NAMESPACE]}).encode())


def check_pending(primary, writer, endpoints, bucket, rest_path, enable_delay_s, hold_s, settle_s, started_puts):
    require_status(primary.request("PUT", f"/{bucket}"), 200, f"CreateBucket {bucket}")
    if PENDING_FIELD not in table_bucket(primary, rest_path, bucket, "GET a plain bucket's table configuration"):
        raise CaseFailed(f"the table-bucket response has no {PENDING_FIELD!r} field")
    put = SlowPut(writer, bucket, INFLIGHT_KEY, max(2, int(hold_s / 0.25) + 1), hold_s)
    started_puts.append(put)
    put.start()
    if not put.first_byte_sent.wait(10):
        raise CaseFailed("the in-flight PutObject did not start sending its body")
    time.sleep(enable_delay_s)
    enable = primary.request("PUT", f"{rest_path}/v1/buckets/{bucket}")
    require_status(enable, 202, "enable table bucket while an ordinary write outlasts the drain")
    body = enable.json()
    if body.get("enabled") is not True or body.get(PENDING_FIELD) is not True:
        raise CaseFailed(f"a pending enablement must report enabled and {PENDING_FIELD}: {body}")
    if put.last_byte_sent_at is not None:
        raise CaseFailed("the in-flight write finished before the pending checks; raise --hold-seconds")

    started = time.monotonic()
    require_status(writer.request("PUT", f"/{bucket}/{AFTER_KEY}", body=b"x"), 200, "PutObject during pending enablement")
    waited = time.monotonic() - started
    if waited > UNDELAYED_WRITE_SECONDS:
        raise CaseFailed(f"a write during pending enablement took {waited:.2f}s; it must not wait for the earlier write")
    # A catalog operation tries to finish enablement itself, waiting up to the server's drain
    # timeout, so it may succeed only once the earlier write has finished.
    namespace = create_namespace(primary, rest_path, bucket)
    answered_at = time.monotonic()
    if namespace.status != 503 and (put.last_byte_sent_at is None or put.last_byte_sent_at >= answered_at):
        raise CaseFailed(f"CreateNamespace during pending enablement returned {namespace.status} while the earlier "
                         "write was still in flight; it must return 503 until enablement finishes")
    for name, client in endpoints:
        probe = client.request("PUT", f"/{bucket}/{RESERVED_PROBE_KEY}", body=b"x")
        require_error(probe, (400, 403), RESERVED_REJECTION_CODES,
                      f"reserved-prefix write through {name} during pending enablement")
    if put.last_byte_sent_at is not None or namespace.status != 503:
        raise CaseFailed("the in-flight write finished during the pending checks; raise --hold-seconds")

    put.join(hold_s + 40)
    if put.is_alive() or put.error is not None:
        raise CaseFailed(f"the in-flight PutObject did not finish: {put.error}")
    require_status(put.response, 200, "ordinary PutObject admitted before enablement")
    deadline = time.monotonic() + settle_s
    while table_bucket(primary, rest_path, bucket, "GET table bucket").get(PENDING_FIELD) is not False:
        if time.monotonic() >= deadline:
            raise CaseFailed(f"enablement was still pending {settle_s:.0f}s after the in-flight write finished")
        time.sleep(0.25)
    finished = time.monotonic() - put.last_byte_sent_at
    created = create_namespace(primary, rest_path, bucket)
    require_status(created, 200, "CreateNamespace after enablement finished")
    return finished


def run_pending(primary, peer, rest_path, bucket_prefix, enable_delay_s, hold_s, settle_s):
    endpoints = [("primary", primary)] + ([("peer", peer)] if peer is not None else [])
    # With a peer, finishing enablement also needs the peer's drain.
    label, writer = endpoints[-1]
    bucket = f"{bucket_prefix}-pending"
    started_puts = []
    try:
        finished = check_pending(primary, writer, endpoints, bucket, rest_path, enable_delay_s, hold_s, settle_s,
                                 started_puts)
    finally:
        # Let a failed check's in-flight write land before cleanup removes it.
        for put in started_puts:
            put.join(hold_s + 40)
        cleanup(primary, bucket, rest_path)
    print(f"write via {label}: enablement answered 202 pending, a later write did not wait, namespace creation "
          f"returned 503, and the server finished enablement {finished:.2f}s after the write's last byte", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--peer-endpoint", default="")
    parser.add_argument("--region", required=True)
    parser.add_argument("--rest-path", required=True)
    parser.add_argument("--bucket-prefix", required=True)
    parser.add_argument("--mode", choices=("all", "wait", "pending"), default="all")
    parser.add_argument("--enable-delay", type=float, default=1.0)
    parser.add_argument("--hold-seconds", type=float, default=3.0, help="wait phase: how long the write sends its body")
    parser.add_argument("--pending-hold-seconds", type=float, default=25.0,
                        help="pending phase: how long the write sends its body; it must outlast enablement's waits")
    # The server retries a busy peer with backoff capped at 30 s, plus one 5 s drain window.
    parser.add_argument("--settle-seconds", type=float, default=40.0,
                        help="pending phase: how long the server may take to finish enablement after the write")
    args = parser.parse_args()
    if not 0 < args.enable_delay < args.hold_seconds <= 4.0:
        sys.exit("need 0 < --enable-delay < --hold-seconds <= 4 so enablement drains within the 5s lock timeout")
    if not args.enable_delay < args.pending_hold_seconds:
        sys.exit("need --enable-delay < --pending-hold-seconds")
    keys = (os.environ["RUSTFS_ACCESS_KEY"], os.environ["RUSTFS_SECRET_KEY"], args.region)
    peer = SigV4Client(args.peer_endpoint, *keys) if args.peer_endpoint and args.peer_endpoint != args.endpoint else None
    primary = SigV4Client(args.endpoint, *keys)
    try:
        if args.mode in ("all", "wait"):
            run(primary, peer, args.rest_path, args.bucket_prefix, args.enable_delay, args.hold_seconds)
        if args.mode in ("all", "pending"):
            run_pending(primary, peer, args.rest_path, args.bucket_prefix, args.enable_delay, args.pending_hold_seconds,
                        args.settle_seconds)
    except (CaseFailed, ValueError) as exc:
        sys.exit(str(exc))
