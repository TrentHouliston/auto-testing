"""Record S3 transfer receipts on one disposable Docker bridge."""

from bisect import bisect_right
from collections import defaultdict
from contextlib import contextmanager
import json
import re
import select
from signal import SIGINT
from socket import inet_ntoa
import subprocess
import time
from urllib.parse import parse_qs, urlsplit

import dpkt

from scripts.validation_pool import expansion_gate as pool


@contextmanager
def capture(cluster, peer, path):
    peer_name = cluster.name(peer)
    pod_pid = pool.run("docker", "inspect", "--format", "{{.State.Pid}}", peer_name)
    networks = json.loads(pool.run("docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", peer_name))
    address = networks[cluster.network]["IPAddress"]
    with path.open("xb") as output, subprocess.Popen([
        "nsenter", "--target", pod_pid, "--net", "tcpdump", "-n", "-U", "-Z", "root", "-B", "4096",
        "-i", "eth0", "-w", "-", "tcp", "and", "host", address, "and", "port", "9000",
    ], stdout=output, stderr=subprocess.PIPE) as proc:
        started = False
        diagnostics = bytearray()
        try:
            deadline = time.monotonic() + 8
            while not started and time.monotonic() < deadline:
                ready, _, _ = select.select([proc.stderr], [], [], max(0, deadline - time.monotonic()))
                line = proc.stderr.readline() if ready else b""
                if not line:
                    break
                diagnostics.extend(line)
                started = b"listening on" in line
            pool.require(started, f"Capture did not bind the fixture receiver: {diagnostics.decode(errors='replace')}")
            yield address
        finally:
            if proc.poll() is None:
                proc.send_signal(SIGINT)
            _, remainder = proc.communicate(timeout=10)
            diagnostics.extend(remainder)
            if started:
                pool.require(proc.returncode == 0, f"The isolated capture did not stop cleanly: {diagnostics.decode(errors='replace')}")
                pool.require(re.search(rb"(?m)^0 packets dropped by kernel$", diagnostics) is not None,
                             "The isolated capture lost packets")


def fragments(path):
    connections = defaultdict(dict)
    starts = {}
    with path.open("rb") as data:
        for observed, raw in dpkt.pcap.Reader(data):
            ip = dpkt.ethernet.Ethernet(raw).data
            if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.tcp.TCP):
                continue
            tcp = ip.data
            if not tcp.data:
                continue
            direction = (inet_ntoa(ip.src), tcp.sport, inet_ntoa(ip.dst), tcp.dport)
            delta = (tcp.seq - starts.setdefault(direction, tcp.seq) + 2**31) % 2**32 - 2**31
            previous = connections[direction].get(delta)
            if previous is None or len(tcp.data) > len(previous[1]):
                connections[direction][delta] = (observed, tcp.data)
    return connections


def streams(segments):
    end = None
    body = bytearray()
    offsets = []
    times = []
    for seq, (observed, data) in sorted(segments.items()):
        if end is None or seq > end:
            if body:
                yield body, offsets, times
            end, body, offsets, times = seq, bytearray(), [], []
        remaining = data[end - seq:]
        if remaining:
            offsets.append(len(body))
            times.append(observed)
            body.extend(remaining)
            end += len(remaining)
    if body:
        yield body, offsets, times


def headers(path, peer):
    for direction, segments in fragments(path).items():
        inbound = direction[2] == peer
        pattern = rb"\b(?:PUT|POST|DELETE|HEAD|GET) /[^\s\r\n]+ HTTP/1\.1\r\n" if inbound else rb"HTTP/1\.1 [1-5][0-9]{2} [^\r\n]*\r\n"
        for body, offsets, times in streams(segments):
            for match in re.finditer(pattern, body):
                end = body.find(b"\r\n\r\n", match.start())
                if end < match.end():
                    continue
                lines = bytes(body[match.end():end]).split(b"\r\n")
                fields = {}
                for line in lines:
                    name, sep, value = line.partition(b":")
                    if sep:
                        fields[name.decode("ascii", errors="replace").lower()] = value.strip().decode("latin1")
                observed = times[bisect_right(offsets, match.start()) - 1]
                yield direction, observed, match[0].decode("ascii", errors="replace").strip(), fields


def receipt(path, peer, target_bucket, key, version, *, tags=False):
    packets = list(headers(path, peer))
    writes = []
    for direction, started, line, request in packets:
        if not line.startswith(("PUT ", "POST ", "DELETE ")):
            continue
        method, path, _ = line.split()
        parsed = urlsplit(path)
        if parsed.path != f"/{target_bucket}/{key}":
            continue
        next_request = min((ts for flow, ts, _, _ in packets if flow == direction and ts > started), default=float("inf"))
        answer = direction[2:] + direction[:2]
        replies = [
            (ts, fields) for peer_flow, ts, status, fields in packets
            if peer_flow == answer and started <= ts < next_request and status.startswith(("HTTP/1.1 200 ", "HTTP/1.1 204 "))
            and fields.get("x-amz-version-id") == version and fields.get("x-amz-request-id")
        ]
        pool.require(len(replies) <= 1, f"Ambiguous destination responses for {key}")
        if replies:
            query = parse_qs(parsed.query, keep_blank_values=True)
            operation = query.get("x-id", [None])[0]
            put = method == "PUT" and operation in (None, "PutObject") and set(query) <= {"x-id", "versionId"}
            category_write = put or (tags and "tagging" in query) or method in ("POST", "DELETE")
            if category_write:
                writes.append((replies[0][0], put, request, replies[0][1], (method, operation, sorted(query))))
    pool.require(writes, f"No matching destination write receipt for {key}")
    _, put, request, response, operation = max(writes, key=lambda write: write[0])
    pool.require(put, f"A category write after the replicated PUT changed {key}: {operation}")
    return {
        "request_id": response["x-amz-request-id"],
        "version_id": response["x-amz-version-id"],
        "writes_observed": len(writes),
        "checksum_user_fields": {key: request["x-amz-meta-" + key] for key in ("crc32", "sha256")
                                 if "x-amz-meta-" + key in request},
        "checksum_headers": {name: value for name, value in request.items() if name.startswith("x-amz-checksum-")},
        "checksum_trailer": request.get("x-amz-trailer"),
        "checksum_selection": request.get("x-amz-sdk-checksum-algorithm"),
        "confirmed_crc32": response.get("x-amz-checksum-crc32"),
        "tag_header_present": "x-amz-tagging" in request,
    }
