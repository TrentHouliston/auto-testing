#!/usr/bin/env python3
"""Check TBL-114: table-bucket enablement with ordinary writes in flight.

Wait phase, through each serving endpoint: the server admits an ordinary PutObject (it answers
the request's `Expect: 100-continue`), whose body then arrives over 3 s; 0.2 s after admission
the bucket is enabled through the primary. Enablement must answer 200 only after the write's
last body byte, the write must land whole, and every endpoint must then reject a write into the
reserved catalog prefix.

Pending phase, through the peer when one is configured: the write's body arrives over 25 s,
past the server's 5 s drain. Enablement must answer 202 with `enablement-pending: true`, a
later write must not wait, CreateNamespace must answer 503 while the write is in flight, and
the server must finish enablement on its own within 40 s after the write, after which
CreateNamespace succeeds. The servers run with RUSTFS_TABLE_BUCKET_WRITE_GATE_FLEET_CONFIRMED.
"""

import argparse
import http.client
import json
import os
import sys
import threading
import time

from lib.s3_sigv4 import (
    UNSIGNED_PAYLOAD,
    CaseFailed,
    EndpointUnavailable,
    Response,
    SigV4Client,
    require_error,
    require_status,
    sign_v4_headers,
    uri_encode,
)

# The offline tests shrink every duration with TBL114_TIME_SCALE.
_SCALE = float(os.environ.get("TBL114_TIME_SCALE", "1"))
ENABLE_DELAY, WAIT_HOLD, PENDING_HOLD, SETTLE = (seconds * _SCALE for seconds in (0.2, 3.0, 25.0, 40.0))
# A later write must not wait for the earlier one; a lock wait would take the 5 s acquire timeout.
UNDELAYED_WRITE = 2.0
INFLIGHT_KEY, AFTER_KEY, NAMESPACE = "tbl114/inflight", "tbl114/after", "tbl114"
RESERVED_PROBE_KEY = ".rustfs-table/warehouses/default/tbl114-probe"
RESERVED_REJECTION_CODES = ("AccessDenied", "InvalidRequest", "ReservedCatalogObject")
PENDING_FIELD = "enablement-pending"
CHUNK = 64 * 1024
# Strict servers accept catalog requests only when they are signed for this service.
CATALOG_SERVICE = "s3tables"


def chunk(index):
    return bytes([index % 251]) * CHUNK


class SlowPut(threading.Thread):
    """One PutObject whose body arrives over `hold_s`, sent once the server has admitted it."""

    def __init__(self, client, bucket, hold_s):
        super().__init__(daemon=True)
        self.client, self.path, self.hold_s = client, f"/{bucket}/{INFLIGHT_KEY}", hold_s
        self.chunks = max(2, int(hold_s / 0.25) + 1)
        self.admitted = threading.Event()
        self.last_byte_sent_at = self.response = self.error = None

    def run(self):
        try:
            self.response = self.put()
        except Exception as exc:  # reported by the main thread
            self.error = exc
        finally:
            self.admitted.set()

    def put(self):
        client = self.client
        signed = sign_v4_headers(
            "PUT", client.host_header, self.path, [], {"Content-Length": str(self.chunks * CHUNK)}, client.access_key,
            client.secret_key, region=client.region, payload_hash=UNSIGNED_PAYLOAD, session_token=client.session_token)
        conn = client._connection(timeout=self.hold_s + 30)
        try:
            conn.connect()
            sock = conn.sock
            head = f"PUT {uri_encode(self.path, encode_slash=False)} HTTP/1.1\r\n"
            head += "".join(f"{name}: {value}\r\n" for name, value in {**signed, "expect": "100-continue"}.items())
            sock.sendall((head + "\r\n").encode())
            # The server answers 100 Continue only when its handler reads the body, after authorization.
            interim = b""
            while not interim.endswith(b"\r\n\r\n"):
                byte = sock.recv(1)
                if not byte:
                    raise CaseFailed("the server closed the connection before reading the PutObject body")
                interim += byte
            if interim.split()[1:2] != [b"100"]:
                raise CaseFailed(f"the server answered {interim.splitlines()[0]!r} before reading the PutObject body")
            self.admitted.set()
            for index in range(self.chunks):
                if index:
                    time.sleep(self.hold_s / (self.chunks - 1))
                sock.sendall(chunk(index))
            self.last_byte_sent_at = time.monotonic()
            reply = http.client.HTTPResponse(sock, method="PUT")
            reply.begin()
            headers = reply.getheaders()
            return Response(status=reply.status, reason=reply.reason, headers={k.lower(): v for k, v in headers},
                            raw_headers=headers, body=reply.read(), elapsed_ms=0.0)
        finally:
            conn.close()


def start_put(writer, bucket, hold_s, puts):
    put = SlowPut(writer, bucket, hold_s)
    puts.append(put)
    put.start()
    if not put.admitted.wait(10) or put.error is not None:
        raise CaseFailed(f"the server did not admit the in-flight PutObject: {put.error}")
    time.sleep(ENABLE_DELAY)
    return put


def finish(put, label):
    put.join(put.hold_s + 40)
    if put.is_alive() or put.error is not None:
        raise CaseFailed(f"{label}: the in-flight PutObject did not finish: {put.error}")
    require_status(put.response, 200, f"{label}: ordinary PutObject admitted before enablement")


def check_reserved(endpoints, bucket, label):
    for name, client in endpoints:
        probe = client.request("PUT", f"/{bucket}/{RESERVED_PROBE_KEY}", body=b"x")
        require_error(probe, (400, 403), RESERVED_REJECTION_CODES, f"{label}: reserved-prefix write through {name}")


def wait_phase(primary, writer, endpoints, rest, bucket, label, puts):
    put = start_put(writer, bucket, WAIT_HOLD, puts)
    enable_started_at = time.monotonic()
    enable = primary.request("PUT", f"{rest}/v1/buckets/{bucket}", service=CATALOG_SERVICE)
    enabled_at = time.monotonic()
    finish(put, label)
    require_status(enable, 200, f"{label}: enable table bucket while an ordinary write is in flight")
    if put.last_byte_sent_at <= enable_started_at:
        raise CaseFailed(f"{label}: the ordinary write finished before enablement started")
    if put.last_byte_sent_at >= enabled_at:
        raise CaseFailed(f"{label}: enablement answered {put.last_byte_sent_at - enabled_at:.2f}s before the in-flight "
                         "ordinary write finished sending its body")
    landed = primary.request("GET", f"/{bucket}/{INFLIGHT_KEY}")
    if landed.status != 200 or landed.body != b"".join(chunk(index) for index in range(put.chunks)):
        raise CaseFailed(f"{label}: the write admitted before enablement did not land whole: HTTP {landed.status}")
    check_reserved(endpoints, bucket, label)
    return f"enablement answered {enabled_at - put.last_byte_sent_at:.2f}s after the ordinary write's last byte"


def pending_phase(primary, writer, endpoints, rest, bucket, label, puts):
    def pending():
        response = primary.request("GET", f"{rest}/v1/buckets/{bucket}", service=CATALOG_SERVICE)
        require_status(response, 200, "GET table bucket")
        if PENDING_FIELD not in response.json():
            raise CaseFailed(f"the table-bucket response has no {PENDING_FIELD!r} field")
        return response.json()[PENDING_FIELD]

    def create_namespace():
        return primary.request("POST", f"{rest}/v1/{bucket}/namespaces", headers={"Content-Type": "application/json"},
                               body=json.dumps({"namespace": [NAMESPACE]}).encode(), service=CATALOG_SERVICE)

    put = start_put(writer, bucket, PENDING_HOLD, puts)
    enable = primary.request("PUT", f"{rest}/v1/buckets/{bucket}", service=CATALOG_SERVICE)
    require_status(enable, 202, f"{label}: enable table bucket while an ordinary write outlasts the drain")
    if pending() is not True:
        raise CaseFailed(f"the table bucket must report {PENDING_FIELD}: true while the earlier write is in flight")
    if enable.json().get("enabled") is not True or enable.json().get(PENDING_FIELD) is not True:
        raise CaseFailed(f"a pending enablement must report enabled and {PENDING_FIELD}: {enable.text()[:200]}")
    started = time.monotonic()
    require_status(writer.request("PUT", f"/{bucket}/{AFTER_KEY}", body=b"x"), 200, "PutObject during pending enablement")
    if time.monotonic() - started > UNDELAYED_WRITE:
        raise CaseFailed("a write during pending enablement must not wait for the earlier write")
    require_status(create_namespace(), 503, "CreateNamespace while the earlier write is in flight")
    check_reserved(endpoints, bucket, label)
    if put.last_byte_sent_at is not None:
        raise CaseFailed("the in-flight write finished before the pending checks")
    finish(put, label)
    # Only GET is polled, so only the server's background completion can finish the enablement.
    while pending() is not False:
        if time.monotonic() - put.last_byte_sent_at > SETTLE:
            raise CaseFailed(f"enablement was still pending {SETTLE:.0f}s after the in-flight write finished")
        time.sleep(0.25)
    finished = time.monotonic() - put.last_byte_sent_at
    if finished > SETTLE:
        raise CaseFailed(f"enablement finished {finished:.0f}s after the in-flight write, past {SETTLE:.0f}s")
    require_status(create_namespace(), 200, "CreateNamespace after enablement finished")
    return (f"enablement answered 202 pending, a later write did not wait, namespace creation returned 503, and "
            f"the server finished enablement {finished:.2f}s after the write's last byte")


def run(primary, peer, rest, bucket_prefix):
    endpoints = [("primary", primary)] + ([("peer", peer)] if peer is not None else [])
    phases = [(wait_phase, *endpoint) for endpoint in endpoints] + [(pending_phase, *endpoints[-1])]
    failures = []
    for index, (phase, label, writer) in enumerate(phases):
        bucket, puts, created = f"{bucket_prefix}-{index}", [], False
        try:
            # RustFS answers a repeated CreateBucket with 200, so a bucket that exists is someone else's.
            require_status(primary.request("HEAD", f"/{bucket}"), 404, f"bucket {bucket} must not exist yet")
            require_status(primary.request("PUT", f"/{bucket}"), 200, f"CreateBucket {bucket}")
            created = True
            print(f"write via {label}: {phase(primary, writer, endpoints, rest, bucket, f'write via {label}', puts)}",
                  flush=True)
        except CaseFailed as exc:
            failures.append(str(exc))
        finally:
            for put in puts:  # let a failed check's write land before cleanup removes it
                put.join(put.hold_s + 40)
            # Only this run's bucket is torn down. A wrongly accepted reserved-prefix probe would
            # block disablement, so objects go first; the bucket itself must be gone at the end.
            paths = [f"/{bucket}/{key}" for key in (INFLIGHT_KEY, AFTER_KEY, RESERVED_PROBE_KEY)]
            paths += [f"{rest}/v1/{bucket}/namespaces/{NAMESPACE}", f"{rest}/v1/buckets/{bucket}", f"/{bucket}"]
            for path in paths if created else []:
                try:
                    service = CATALOG_SERVICE if path.startswith(f"{rest}/") else None
                    status = primary.request("DELETE", path, service=service).status
                except EndpointUnavailable as exc:
                    status = exc
                if path == f"/{bucket}" and status not in (204, 404):
                    failures.append(f"DeleteBucket {bucket} during cleanup: {status}")
    if failures:
        sys.exit("\n".join(failures))


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # The suites read exit status 2 as UNSUPPORTED; a wrong command line exits 64.
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(64)


if __name__ == "__main__":
    parser = _Parser(description=__doc__)
    for option in ("--endpoint", "--region", "--rest-path", "--bucket-prefix"):
        parser.add_argument(option, required=True)
    parser.add_argument("--peer-endpoint", default="")
    args = parser.parse_args()
    keys = (os.environ["RUSTFS_ACCESS_KEY"], os.environ["RUSTFS_SECRET_KEY"], args.region)
    peer = SigV4Client(args.peer_endpoint, *keys) if args.peer_endpoint not in ("", args.endpoint) else None
    run(SigV4Client(args.endpoint, *keys), peer, args.rest_path, args.bucket_prefix)
