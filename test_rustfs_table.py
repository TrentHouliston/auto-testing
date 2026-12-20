#!/usr/bin/env python3
"""Check that table-suite privileged commands are decided on the remote host."""

from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from scripts.prepare_table_smoke import prepare, validate


ROOT = Path(__file__).resolve().parent


class TableRemotePrivilegeTests(unittest.TestCase):
    def test_rest_signer_uses_the_suite_credentials_and_region(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                matches = "Credential=table-fixture/" in auth and "/ap-south-1/s3/aws4_request" in auth
                self.send_response(204 if matches else 403)
                self.end_headers()

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                script = f'''source "{ROOT / 'rustfs-table-test.sh'}"
unset RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY RUSTFS_REGION
ACCESS_KEY=table-fixture SECRET_KEY=fixture-secret REGION=ap-south-1
API_ENDPOINT=http://127.0.0.1:{server.server_port}
signed_rest GET /iceberg/v1/config
'''
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10,
                                        env={**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "204")

    def test_warehouse_head_requires_all_peers_and_bounds_correlated_reads(self):
        def event(method, uri, request_id="probe", status=200):
            return json.dumps({"request_id": request_id, "event": "http_request_completed",
                               "method": method, "uri": uri, "status_code": status}) + "\n"

        rpc = "http://peer:9000/node_service.NodeService/ReadVersion"
        batch = "http://peer:9000/node_service.NodeService/BatchReadVersion"
        unrelated = (event("POST", rpc, "probe-other") + event("POST", batch, "probe-other")
                     + event("POST", batch, status=503)
                     + event("POST", "/node_service.NodeService/ReadVersionExtra"))
        script = r'''
source ./rustfs-table-test.sh
NODES=(ingress a b c)
remote_root() { sed "s|/var/log/rustfs/|$LOGS/$1/|g" | bash; }
check_warehouse_read_versions probe
'''
        with tempfile.TemporaryDirectory() as tmp:
            for node in ("ingress", "a", "b", "c"):
                (Path(tmp) / node).mkdir()
            (Path(tmp) / "ingress/rustfs.log").write_text(event("HEAD", "/bucket/tables/id/data/probe"))
            scenarios = [
                ((40, 40, 40), (8, 8, 8), True),
                ((41, 40, 40), (8, 8, 8), False),  # combined budget
                ((30, 30, 30), (0, 0, 0), False),  # unary-only regression
                ((30, 30, 30), (16, 16, 16), False),  # nested checks
                ((30, 30, 30), (7, 9, 8), False),  # wrong per-peer distribution
                ((30, 30, 0), (8, 8, 0), False),
            ]
            for counts, batches, passed in scenarios:
                with self.subTest(counts=counts, batches=batches):
                    for node, count, batched in zip(("a", "b", "c"), counts, batches):
                        (Path(tmp) / node / "rustfs.log").write_text(
                            unrelated + event("POST", rpc) * count + event("POST", batch) * batched
                        )
                    result = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True,
                                            timeout=10, env={**os.environ, "LOGS": tmp})
                    self.assertEqual(result.returncode == 0, passed, result.stdout + result.stderr)
                    if batches == (8, 8, 8):
                        self.assertIn(f"ReadVersion={sum(counts)} BatchReadVersion=24 limit=144", result.stdout)
                    else:
                        self.assertIn("incomplete warehouse HEAD evidence", result.stdout)

    def test_warehouse_head_removes_probe_if_warmup_fails(self):
        script = r'''
source ./rustfs-table-test.sh
bucket=table-test
signed_rest() {
  echo "$1 $2" >&2
  case "$1" in PUT) echo 200 ;; HEAD) echo 403 ;; DELETE) echo 204 ;; esac
}
check_warehouse_head s3://table-test/tables/id/
'''
        result = subprocess.run(["bash", "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr.splitlines(), [
            f"{method} /table-test/tables/id/data/read-version-probe" for method in ("PUT", "HEAD", "DELETE")
        ])

    def test_dry_run_performs_no_remote_or_bucket_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "calls"
            for name in ("aws", "ssh"):
                binary = root / name
                binary.write_text('#!/bin/sh\necho called >> "$TABLE_CALL_LOG"\nexit 1\n')
                binary.chmod(0o755)
            result = subprocess.run(["bash", str(ROOT / "rustfs-table-test.sh"), "--dry-run"], capture_output=True,
                                    env={**os.environ, "PATH": tmp + os.pathsep + os.environ["PATH"], "TABLE_CALL_LOG": str(log)})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(log.exists())

    def test_package_download_uses_data_backed_staging_path(self):
        script = (ROOT / "rustfs-table-test.sh").read_text()
        self.assertIn('pkg_dir="/data/rustfs1"', script)
        self.assertIn('pkg_tmp="\\${pkg_dir}/.rustfs-table-${RUN_ID}.deb"', script)
        self.assertIn("--retry-all-errors", script)

    def test_generated_config_does_not_escape_quotes(self):
        script = (
            f'source "{ROOT / "rustfs-table-test.sh"}"; '
            'ACCESS_KEY=test-access; SECRET_KEY=test-secret; '
            'rustfs_table_config'
        )
        result = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('RUSTFS_ADDRESS=":9000"', result.stdout)
        self.assertIn(
            'RUSTFS_VOLUMES="http://rustfs-node{1...4}:9000/data/rustfs{1...4}/mnmd"',
            result.stdout,
        )
        self.assertNotIn('\\"', result.stdout)

    def test_remote_root_checks_uid_after_ssh(self):
        script = (
            f'source "{ROOT / "rustfs-table-test.sh"}"; '
            'ssh() { printf "%s" "$*"; }; '
            'remote_root vm000 </dev/null'
        )
        result = subprocess.run(
            ["bash", "-c", script], capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('if [ "$(id -u)" -eq 0 ]', result.stdout)
        self.assertIn("sudo -n bash -s", result.stdout)


class TableSmokePreparationTests(unittest.TestCase):
    def test_complete_product_tree_is_staged_and_bound_to_its_sha(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            tree = source / "scripts/table-catalog"
            tree.mkdir(parents=True)
            (tree / "pyiceberg_smoke.py").write_text("import engine_compatibility\nimport failure_coverage\n")
            (tree / "engine_compatibility.py").write_text("VALUE = 1\n")
            (tree / "failure_coverage.py").write_text("VALUE = 2\n")
            (tree / "README.md").write_text("Supporting source documentation\n")
            for command in (["init", "-q"], ["add", "."],
                            ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"]):
                subprocess.run(["git", "-C", str(source), *command], check=True, capture_output=True)
            sha = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            destination = root / "staged"
            entry = prepare(source, destination, sha)
            self.assertEqual(len(validate(entry)), 3)
            self.assertTrue((destination / "README.md").is_file())
            manifest = json.loads((destination / "source-manifest.json").read_text())
            self.assertEqual(manifest["source_sha"], sha)
            self.assertEqual(len(manifest["files"]), 4)
            with self.assertRaises(ValueError):
                prepare(source, root / "wrong", "f" * 40)
            self.assertFalse((root / "wrong").exists())
            (tree / "engine_compatibility.py").write_text("VALUE = 99\n")
            with self.assertRaisesRegex(ValueError, "uncommitted"):
                prepare(source, root / "dirty", sha)
            self.assertFalse((root / "dirty").exists())

    def test_missing_module_fails_before_venv_or_s3_actions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            entry = root / "pyiceberg_smoke.py"
            entry.write_text("import engine_compatibility\n")
            command = f'''source "{ROOT / 'rustfs-table-test.sh'}"
SMOKE_SCRIPT="$SMOKE_FIXTURE"
python3() {{
  if [ "${{1:-}}" = -m ]; then echo "unexpected-venv"; return 99; fi
  command python3 "$@"
}}
test_tbl101
'''
            result = subprocess.run(["bash", "-c", command], capture_output=True, text=True,
                                    env={**os.environ, "SMOKE_FIXTURE": str(entry)}, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("[HARNESS-ERROR]", result.stderr)
            self.assertIn("engine_compatibility.py", result.stderr)
            self.assertNotIn("unexpected-venv", result.stdout)

    def test_tbl102_and_tbl106_reject_5xx(self):
        # TBL-102: 500 on missing bucket must fail
        tbl102_500 = subprocess.run(
            ["bash", "-c", f'''source "{ROOT / 'rustfs-table-test.sh'}"
aws_run() {{ AWS_CODE=0; AWS_OUT=''; }}
signed_rest() {{
  if [[ "$2" == *"-does-not-exist" ]]; then printf '500\\nInternalError'; else printf '200\\n{{}}'; fi
}}
test_tbl102
'''], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(tbl102_500.returncode, 0)

        # TBL-106: 500 on unauthenticated config must fail
        tbl106_500 = subprocess.run(
            ["bash", "-c", f'''source "{ROOT / 'rustfs-table-test.sh'}"
signed_rest() {{ printf '200\\n{{"overrides":{{}}}}'; }}
curl() {{ printf '500'; }}
test_tbl106
'''], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(tbl106_500.returncode, 0)


    def test_tbl105_requires_one_winner_with_persisted_metadata(self):
        def success(writer, location="s3://b/m2.json"):
            return 200, {"metadata-location": location, "metadata": {"properties": {"rustfs-test-writer": writer}}}

        conflict = 409, {"error": {"type": "CommitFailedException"}}
        other_conflict = 409, {"error": {"type": "AlreadyExistsException"}}
        initial_location = "s3://b/m.json"
        scenarios = (
            ("writer a wins with a version token", success("a"), conflict, "token", 409, success("a"), ""),
            ("writer b wins without a version token", conflict, success("b"), None, 409, success("b"), ""),
            ("both commit", success("a"), success("b"), "token", 409, success("a"), "observed 2"),
            ("neither commits", conflict, conflict, "token", 409, success("a"), "observed 0"),
            ("loser has the wrong error", success("a"), other_conflict, "token", 409, success("a"), "did not return CommitFailedException"),
            ("winner returns a different property", success("b"), conflict, "token", 409, success("a"), "did not return its property"),
            ("winner does not advance metadata", success("a", initial_location), conflict, "token", 409, success("a"), "did not advance"),
            ("bogus token gets 500", success("a"), conflict, "token", 500, success("a"), "wrong token returned 500"),
            ("bogus token gets 400", success("a"), conflict, "token", 400, success("a"), "wrong token returned 400"),
            ("loaded metadata has been reverted", success("a"), conflict, "token", 409, success("a", initial_location), "rejected commit changed"),
            ("loaded property differs from the winner", success("a"), conflict, "token", 409, success("b"), "rejected commit changed"),
        )
        for label, writer_a, writer_b, token, bogus_status, load, expected_error in scenarios:
            with self.subTest(scenario=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                initial = {"metadata-location": initial_location, "metadata": {"table-uuid": "u-1"}}
                if token is not None:
                    initial["config"] = {"version-token": token}
                responses = {
                    "create": (200, initial),
                    "writer-a": writer_a,
                    "writer-b": writer_b,
                    "bogus": (bogus_status, conflict[1]),
                    "load": load,
                }
                for name, (status, body) in responses.items():
                    (root / name).write_text(f"{status}\n{json.dumps(body)}\n")
                command = r"""source "$TABLE_SCRIPT"
signed_rest() {
  case "$1:$2" in
    POST:*/namespaces) printf '200\n{}' ;;
    POST:*/tables) cat "$TEST_TMP/create" ;;
    POST:*/tables/cas)
      if jq -e '."expected-version-token" == "bogus-token-000"' <<<"$3" >/dev/null; then
        printf '%s\n' "$3" > "$TEST_TMP/request-bogus"
        cat "$TEST_TMP/bogus"
      else
        local writer
        writer="$(jq -er '.updates[0].updates["rustfs-test-writer"]' <<<"$3")" || return 1
        case "$writer" in a|b) ;; *) return 1 ;; esac
        printf '%s\n' "$3" > "$TEST_TMP/request-$writer"
        # A sequential launcher cannot get either response.
        for _ in {1..100}; do
          if [[ -s "$TEST_TMP/request-a" && -s "$TEST_TMP/request-b" ]]; then
            cat "$TEST_TMP/writer-$writer"
            return
          fi
          sleep 0.02
        done
        return 1
      fi
      ;;
    GET:*/tables/cas) cat "$TEST_TMP/load" ;;
    DELETE:*) printf '204\n' ;;
    *) return 1 ;;
  esac
}
test_tbl105
"""
                result = subprocess.run(
                    ["bash", "-c", command], capture_output=True, text=True, timeout=10,
                    env={**os.environ, "TABLE_SCRIPT": str(ROOT / "rustfs-table-test.sh"), "TEST_TMP": tmp},
                )
                if expected_error:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected_error, result.stdout + result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                for writer in ("a", "b"):
                    payload = json.loads((root / f"request-{writer}").read_text())
                    self.assertEqual(payload["expected-metadata-location"], initial_location)
                    self.assertEqual(payload["requirements"], [{"type": "assert-table-uuid", "uuid": "u-1"}])
                    self.assertEqual(
                        payload["updates"], [{"action": "set-properties", "updates": {"rustfs-test-writer": writer}}],
                    )
                    if token is None:
                        self.assertNotIn("expected-version-token", payload)
                    else:
                        self.assertEqual(payload["expected-version-token"], token)
                bogus = root / "request-bogus"
                if not expected_error or expected_error.startswith(("wrong token", "rejected commit")):
                    rejected = json.loads(bogus.read_text())
                    self.assertEqual(rejected["expected-version-token"], "bogus-token-000")
                    self.assertEqual(rejected["expected-metadata-location"], "s3://b/m2.json")
                    self.assertEqual(rejected["new-metadata-location"], initial_location)
                else:
                    self.assertFalse(bogus.exists())


class TableEnableInflightWriteTests(unittest.TestCase):
    """The TBL-114 wait phase against two fake serving endpoints that share one bucket namespace."""

    def run_case(self, **mode):
        state = {"done": threading.Event(), "objects": {}, "enables": 0}
        mode = {"enable_waits": True, "enable_status": 200, "put_status": 200, "accepts_reserved": (), **mode}

        def handler(name):
            class Handler(BaseHTTPRequestHandler):
                def reply(self, status, body=b"", length=None):
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body) if length is None else length))
                    self.end_headers()
                    if body:
                        self.wfile.write(body)

                def do_PUT(self):
                    data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    parts = self.path.strip("/").split("/", 1)
                    if self.path.startswith("/iceberg/v1/buckets/"):
                        state["enables"] += 1
                        if mode["enable_waits"]:
                            state["done"].wait(5)
                        self.reply(mode["enable_status"], b"{}")
                    elif len(parts) == 1:
                        state["done"].clear()
                        self.reply(200)
                    elif parts[1] == "tbl114/inflight":
                        state["objects"][self.path] = len(data)
                        state["done"].set()
                        self.reply(mode["put_status"])
                    elif name in mode["accepts_reserved"]:
                        state["objects"][self.path] = len(data)
                        self.reply(200)
                    else:
                        self.reply(403, b"<Error><Code>AccessDenied</Code></Error>")

                def do_HEAD(self):
                    size = state["objects"].get(self.path)
                    if size is None:
                        self.reply(404)
                    else:
                        self.reply(200, length=size)

                def do_DELETE(self):
                    state["objects"].pop(self.path, None)
                    self.reply(204)

                def log_message(self, *args):
                    pass
            return Handler

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler(name)) for name in ("primary", "peer")]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            endpoint, peer = (f"http://127.0.0.1:{server.server_port}" for server in servers)
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/table_enable_inflight_write.py"), "--endpoint", endpoint,
                 "--peer-endpoint", peer, "--region", "us-east-1", "--rest-path", "/iceberg",
                 "--bucket-prefix", "tblinfl", "--mode", "wait", "--enable-delay", "0.2", "--hold-seconds", "0.6"],
                capture_output=True, text=True, timeout=60,
                env={**os.environ, "RUSTFS_ACCESS_KEY": "k", "RUSTFS_SECRET_KEY": "s",
                     "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
        return result, state

    def test_enablement_after_the_inflight_write_passes_on_both_endpoints(self):
        result, state = self.run_case()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("write via primary", result.stdout)
        self.assertIn("write via peer", result.stdout)
        self.assertEqual(state["enables"], 2)
        self.assertEqual(state["objects"], {})

    def test_regressions_fail(self):
        scenarios = (
            ("enablement does not wait", {"enable_waits": False}, "before the in-flight ordinary write"),
            ("enablement fails", {"enable_status": 503}, "enable table bucket while an ordinary write is in flight"),
            ("in-flight write fails", {"put_status": 503}, "ordinary PutObject admitted before enablement"),
            ("peer admits a reserved write", {"accepts_reserved": ("peer",)}, "reserved-prefix write through peer"),
            ("primary admits a reserved write", {"accepts_reserved": ("primary",)}, "reserved-prefix write through primary"),
        )
        for label, mode, expected in scenarios:
            with self.subTest(scenario=label):
                result, state = self.run_case(**mode)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn(expected, result.stderr)
                self.assertEqual(state["objects"], {}, "the case must clean up after a failure")

    def test_rejects_timing_that_cannot_drain_within_the_lock_timeout(self):
        for delay, hold in (("1", "1"), ("0", "2"), ("1", "4.5")):
            with self.subTest(delay=delay, hold=hold):
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/table_enable_inflight_write.py"),
                     "--endpoint", "http://127.0.0.1:9", "--region", "us-east-1", "--rest-path", "/iceberg",
                     "--bucket-prefix", "b", "--mode", "wait", "--enable-delay", delay, "--hold-seconds", hold],
                    capture_output=True, text=True, timeout=10,
                    env={**os.environ, "RUSTFS_ACCESS_KEY": "k", "RUSTFS_SECRET_KEY": "s"})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("5s lock timeout", result.stderr)

    def test_shell_case_passes_the_peer_only_outside_single_server_validation(self):
        for validation, expected_peer in (("", "http://peer:9000"), ("source-procedure.table.tbl-114", "")):
            with self.subTest(validation=validation):
                script = (f'source "{ROOT / "rustfs-table-test.sh"}"\n'
                          "python3() { printf '%s\\n' \"$@\"; }\n"
                          f'VALIDATION_CASE="{validation}" PEER_ENDPOINT=http://peer:9000 API_ENDPOINT=http://primary:9000\n'
                          "test_tbl114\n")
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                args = result.stdout.splitlines()
                self.assertTrue(args[0].endswith("scripts/table_enable_inflight_write.py"))
                self.assertEqual(args[args.index("--endpoint") + 1], "http://primary:9000")
                self.assertEqual(args[args.index("--peer-endpoint") + 1], expected_peer)
                self.assertNotIn("--mode", args, "TBL-114 runs both the wait and the pending phase")


class TableEnablePendingTests(unittest.TestCase):
    """The TBL-114 pending phase against two fake serving endpoints that share one bucket namespace."""

    def run_case(self, **mode):
        mode = {"reports_pending": True, "enable_status": 202, "namespace_while_pending": 503, "completes": True,
                "after_delay": 0.0, "accepts_reserved": (), **mode}
        state = {"table": False, "pending": False, "write_done": threading.Event(), "objects": {}}

        def handler(name):
            class Handler(BaseHTTPRequestHandler):
                def reply(self, status, body=b""):
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if body:
                        self.wfile.write(body)

                def bucket_json(self):
                    pending = state["pending"] and not (mode["completes"] and state["write_done"].is_set())
                    body = {"enabled": state["table"]}
                    if mode["reports_pending"]:
                        body["enablement-pending"] = pending
                    return json.dumps(body).encode()

                def do_GET(self):
                    self.reply(200, self.bucket_json())

                def do_POST(self):
                    self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    pending = json.loads(self.bucket_json()).get("enablement-pending")
                    self.reply(mode["namespace_while_pending"] if pending else 200, b"{}")

                def do_PUT(self):
                    data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    parts = self.path.strip("/").split("/", 1)
                    if self.path.startswith("/iceberg/v1/buckets/"):
                        if mode["enable_status"] != 202:
                            self.reply(mode["enable_status"])
                            return
                        state["table"] = state["pending"] = True
                        self.reply(202, self.bucket_json())
                    elif len(parts) == 1:
                        self.reply(200)
                    elif parts[1] == "tbl114/inflight":
                        state["objects"][self.path] = len(data)
                        state["write_done"].set()
                        self.reply(200)
                    elif parts[1] == "tbl115/after":
                        time.sleep(mode["after_delay"])
                        state["objects"][self.path] = len(data)
                        self.reply(200)
                    elif name in mode["accepts_reserved"]:
                        state["objects"][self.path] = len(data)
                        self.reply(200)
                    else:
                        self.reply(403, b"<Error><Code>AccessDenied</Code></Error>")

                def do_DELETE(self):
                    state["objects"].pop(self.path, None)
                    self.reply(204)

                def log_message(self, *args):
                    pass
            return Handler

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), handler(name)) for name in ("primary", "peer")]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            endpoint, peer = (f"http://127.0.0.1:{server.server_port}" for server in servers)
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/table_enable_inflight_write.py"), "--mode", "pending",
                 "--endpoint", endpoint, "--peer-endpoint", peer, "--region", "us-east-1", "--rest-path", "/iceberg",
                 "--bucket-prefix", "tblpend", "--enable-delay", "0.1", "--pending-hold-seconds", "1.5",
                 "--settle-seconds", "1.5"],
                capture_output=True, text=True, timeout=60,
                env={**os.environ, "RUSTFS_ACCESS_KEY": "k", "RUSTFS_SECRET_KEY": "s",
                     "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
        return result, state

    def test_pending_enablement_that_finishes_on_its_own_passes(self):
        result, state = self.run_case()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("write via peer", result.stdout)
        self.assertEqual(state["objects"], {})

    def test_server_without_pending_enablement_fails(self):
        result, state = self.run_case(reports_pending=False)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("no 'enablement-pending' field", result.stderr)
        self.assertEqual(state["objects"], {})

    def test_regressions_fail(self):
        scenarios = (
            ("enablement fails", {"enable_status": 503}, "while an ordinary write outlasts the drain"),
            ("catalog usable while pending", {"namespace_while_pending": 200}, "while the earlier write was still in flight"),
            ("never finishes", {"completes": False}, "still pending"),
            ("later write waits", {"after_delay": 2.5}, "must not wait for the earlier write"),
            ("peer admits a reserved write", {"accepts_reserved": ("peer",)}, "reserved-prefix write through peer"),
        )
        for label, mode, expected in scenarios:
            with self.subTest(scenario=label):
                result, state = self.run_case(**mode)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(expected, result.stderr)
                self.assertEqual(state["objects"], {}, "the case must clean up after a failure")


if __name__ == "__main__":
    unittest.main()
