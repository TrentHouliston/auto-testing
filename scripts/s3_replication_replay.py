#!/usr/bin/env python3
"""Drop the first successful replica PUT reply on a target with independent version IDs."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import tempfile
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

if __package__:
    from .local_rustfs import HOST, local_rustfs
    from .multi_cluster_replication_chaos import SigV4Client
    from .s3_mixed_replication_delete import wait_for
else:
    from local_rustfs import HOST, local_rustfs
    from multi_cluster_replication_chaos import SigV4Client
    from s3_mixed_replication_delete import wait_for

SRC, DST, KEY = "replay-source", "replay-target", "replay.bin"


@contextmanager
def lost_reply(target):
    puts, deletes = [], []

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, *_):
            pass

        def forward(self):
            url = urlsplit(self.path)
            if url.path not in (f"/{DST}", f"/{DST}/", f"/{DST}/probe", f"/{DST}/{KEY}"):
                self.send_error(404)
                return
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            # An ordinary S3 PUT keeps user metadata but ignores replication
            # extensions, so the backing store allocates a fresh version ID.
            metadata = {k: v for k, v in self.headers.items() if k.lower().startswith("x-amz-meta-")}
            query = "" if self.command == "PUT" else url.query
            result = target.request(self.command, url.path, query=query, body=body, headers=metadata)
            if url.path == f"/{DST}/{KEY}":
                if self.command == "PUT" and result.status == 200:
                    puts.append(result.headers["x-amz-version-id"])
                    if len(puts) == 1:
                        self.close_connection = True
                        return
                if self.command == "DELETE":
                    deletes.append(parse_qs(url.query).get("versionId", [""])[0])
            self.send_response_only(result.status)
            for key, value in result.headers.items():
                if key not in ("transfer-encoding", "connection"):
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(result.body)

        do_GET = do_HEAD = do_PUT = do_DELETE = forward

    with HTTPServer((HOST, 0), Handler) as relay:
        thread = Thread(target=relay.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{HOST}:{relay.server_port}", puts, deletes
        finally:
            relay.shutdown()
            thread.join()


def check_versions(target, expected):
    listing = target.list_object_versions(DST, prefix=KEY)
    versions = [v["version_id"] for v in listing["versions"]]
    if sorted(versions) != sorted(expected) or listing["delete_markers"]:
        raise AssertionError(f"expected {expected} and no delete markers, got {listing}")


def check_trace(puts, deletes, replica):
    if puts != [replica]:
        raise AssertionError(f"expected one committed PUT for {replica}, got {puts}")
    # A version-specific DELETE may be retried after a lost acknowledgement.
    if set(deletes) != {replica}:
        raise AssertionError(f"expected at least one DELETE and only for {replica}, got {deletes}")


def exercise(binary):
    credentials = SimpleNamespace(access_key="qa" + secrets.token_hex(8), secret_key=secrets.token_hex(24))
    settings = {"RUSTFS_REPLICATION_ALLOW_LOOPBACK_TARGET": "true", "RUSTFS_REPL_HEALTH_CHECK_INTERVAL_MS": "200",
                "RUSTFS_REPL_MRF_FLUSH_INTERVAL_MS": "100", "RUSTFS_SCANNER_ENABLED": "false"}
    with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dst, \
            local_rustfs(binary, credentials, Path(src), settings) as source_port, \
            local_rustfs(binary, credentials, Path(dst), settings) as target_port:
        source = SigV4Client(f"http://{HOST}:{source_port}", credentials.access_key, credentials.secret_key)
        target = SigV4Client(f"http://{HOST}:{target_port}", credentials.access_key, credentials.secret_key)
        source.ensure_versioned_bucket(SRC)
        target.ensure_versioned_bucket(DST)
        with lost_reply(target) as (endpoint, puts, deletes):
            arn = source.register_bucket_replication_target(SRC, endpoint, DST, credentials.access_key, credentials.secret_key)
            source.put_bucket_replication_rule(SRC, arn, role=arn, version_deletes=True)

            def replicate(key, data):
                version = source.put_object(SRC, key, data)["version_id"]
                wait_for(f"replication of {key}", lambda: source.head_object(SRC, key, version_id=version),
                         lambda head: head.get("replication_status") == "COMPLETED")
                return version

            probe = replicate("probe", b"probe")
            if target.head_object(DST, "probe")["version_id"] in ("", "null", probe):
                raise AssertionError("the target adopted source version IDs")
            body = secrets.token_bytes(8192)
            seed = target.put_object(DST, KEY, body)["version_id"]
            version = replicate(KEY, body)
            ids = {seed, version, *puts}
            if len(puts) != 1 or len(ids) != 3 or ids.intersection(("", "null")):
                raise AssertionError(f"expected one independent replica, got {puts}, seed={seed}, source={version}")
            replica = puts[0]
            check_versions(target, [seed, replica])
            if target.get_object(DST, KEY, version_id=replica)["body"] != body:
                raise AssertionError("replica bytes changed")
            source.delete_object(SRC, KEY, version_id=version)
            wait_for("replica DELETE", lambda: deletes, bool)
            check_trace(puts, deletes, replica)
            wait_for("replica purge", lambda: target.head_object(DST, KEY, version_id=replica),
                     lambda head: not head["found"])
            check_versions(target, [seed])
            if target.get_object(DST, KEY, version_id=seed)["body"] != body:
                raise AssertionError("independent version bytes changed")
        check_trace(puts, deletes, replica)
        return {"case_id": "s3.replication-lost-put-reply", "source": version, "seed": seed,
                "committed": puts, "deletes": deletes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", type=Path, required=True)
    print(json.dumps(exercise(parser.parse_args().rustfs_bin)))
