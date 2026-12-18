#!/usr/bin/env python3
"""Check TBL-114: table-bucket enablement waits for ordinary writes already in flight.

For each serving endpoint, an ordinary PutObject into a plain bucket starts on that
endpoint and keeps sending its body. The bucket is then enabled as a table bucket
through the primary endpoint. Enablement must not answer before the server has
received the last body byte of that write, because the write was admitted as an
ordinary-bucket write and may still publish. After enablement, every endpoint
must reject a plain write into the reserved catalog prefix.
"""

import argparse
import os
import sys
import threading
import time

from lib.s3_sigv4 import CaseFailed, EndpointUnavailable, SigV4Client, require_error, require_status

RESERVED_PROBE_KEY = ".rustfs-table/warehouses/default/tbl114-probe"
INFLIGHT_KEY = "tbl114/inflight"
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
    for request in (("DELETE", f"/{bucket}/{INFLIGHT_KEY}"), ("DELETE", f"/{bucket}/{RESERVED_PROBE_KEY}"),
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--peer-endpoint", default="")
    parser.add_argument("--region", required=True)
    parser.add_argument("--rest-path", required=True)
    parser.add_argument("--bucket-prefix", required=True)
    parser.add_argument("--enable-delay", type=float, default=1.0)
    parser.add_argument("--hold-seconds", type=float, default=3.0)
    args = parser.parse_args()
    if not 0 < args.enable_delay < args.hold_seconds <= 4.0:
        sys.exit("need 0 < --enable-delay < --hold-seconds <= 4 so enablement drains within the 5s lock timeout")
    keys = (os.environ["RUSTFS_ACCESS_KEY"], os.environ["RUSTFS_SECRET_KEY"], args.region)
    peer = SigV4Client(args.peer_endpoint, *keys) if args.peer_endpoint and args.peer_endpoint != args.endpoint else None
    try:
        run(SigV4Client(args.endpoint, *keys), peer, args.rest_path, args.bucket_prefix, args.enable_delay,
            args.hold_seconds)
    except (CaseFailed, ValueError) as exc:
        sys.exit(str(exc))
