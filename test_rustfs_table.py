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
import unittest

from scripts.prepare_table_smoke import prepare, validate


ROOT = Path(__file__).resolve().parent


class TableRemotePrivilegeTests(unittest.TestCase):
    def test_rest_signer_uses_the_suite_credentials_and_region(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                service = "s3tables" if self.path.startswith(("/iceberg/", "/_iceberg/")) else "s3"
                matches = "Credential=table-fixture/" in auth and f"/ap-south-1/{service}/aws4_request" in auth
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
aws() {{ printf '%s' "$*"; }}
aws_run s3api list-buckets
[[ "$AWS_CODE" == 0 && "$AWS_OUT" == "--endpoint-url $API_ENDPOINT --region ap-south-1 s3api list-buckets" ]]
signed_rest GET /iceberg/v1/config
signed_rest GET /_iceberg/v1/config
signed_rest GET /ordinary/key
signed_rest GET /iceberg/v1/config "" s3
'''
                result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10,
                                        env={**os.environ, "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
            finally:
                server.shutdown()
                thread.join()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["204", "204", "204", "403"])

    def test_s3_and_table_nodes_match_the_selected_checks(self):
        for script, config in [
            ("rustfs-s3-compat-test.sh", "rustfs_config_body /tmp/s3"),
            ("rustfs-table-test.sh", "rustfs_table_config"),
        ]:
            for value in ["", "paths, region,paths", "regions", "region,,paths", "paths"+chr(10)+"BAD=1"]:
                with self.subTest(script=script, value=value):
                    result = subprocess.run(
                        ["bash", "-c", f'source "{ROOT / script}"; {config}'],
                        capture_output=True, text=True, timeout=10, env={**os.environ, "RUSTFS_S3_STRICT_CHECKS": value},
                    )
                    if value in ("", "paths, region,paths"):
                        self.assertEqual(result.returncode, 0, result.stderr)
                        lines = [line for line in result.stdout.splitlines() if line.startswith("RUSTFS_S3_STRICT_CHECKS=")]
                        self.assertEqual(lines, ["RUSTFS_S3_STRICT_CHECKS=paths,region"] if value else [])
                    else:
                        self.assertNotEqual(result.returncode, 0)

    def test_tbl103_checks_base64_writes_on_both_prefixes(self):
        script = r'''source "$SUITE"
signed_rest() {
  echo "$1 $2 ${4:-} ${5:-}" >>"$LOG"
  case "$1" in
    POST)
      if [[ "$MODE" == accept ]]; then
        printf '200\n{"namespace":["probe"]}'
      elif [[ "$MODE" == unrelated ]]; then
        printf '400\n{"error":{"code":400,"type":"BadRequestException","message":"Invalid namespace"}}'
      else
        printf '400\n{"error":{"code":400,"type":"%s","message":"Invalid x-amz-content-sha256 digest"}}' "$ERROR_TYPE"
      fi ;;
    GET)
      if [[ "$MODE" == accept || "$MODE" == leaked ]]; then
        printf '200\n{"namespace":["probe"]}'
      else
        printf '404\n{"error":{"type":"NoSuchNamespaceException"}}'
      fi ;;
    DELETE) printf '204' ;;
  esac
}
bucket=warehouse
check_catalog_payloads probe
'''
        for checks, mode, error, ok in [
            ("catalog-service", "accept", "BadRequestException", True),
            ("", "reject", "BadRequestException", False),
            ("payload-sha256", "accept", "BadRequestException", False),
            ("catalog-service,payload-sha256", "reject", "BadRequestException", True),
            ("payload-sha256", "reject", "Other", False),
            ("payload-sha256", "unrelated", "BadRequestException", False),
            ("payload-sha256", "leaked", "BadRequestException", False),
        ]:
            with self.subTest(checks=checks, mode=mode, error=error), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "requests"
                result = subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True, timeout=12,
                    env={**os.environ, "SUITE": str(ROOT / "rustfs-table-test.sh"), "MODE": mode,
                         "ERROR_TYPE": error, "LOG": str(log), "RUSTFS_S3_STRICT_CHECKS": checks},
                )
                self.assertEqual(result.returncode == 0, ok, result.stderr + result.stdout)
                if ok:
                    requests = log.read_text().splitlines()
                    for prefix in ("/iceberg", "/_iceberg"):
                        path = f"{prefix}/v1/warehouse/namespaces"
                        self.assertIn(f"POST {path} s3tables base64", requests)
                        self.assertTrue(any(line.startswith(f"GET {path}/probe ") for line in requests))
                    self.assertEqual(sum(line.startswith("DELETE ") for line in requests), 2 if mode == "accept" else 0)

    def test_tbl106_checks_both_catalog_signing_modes(self):
        script = r'''source "$SUITE"
signed_rest() {
  if [[ "${4:-}" == s3 && "${RUSTFS_S3_STRICT_CHECKS:-}" == catalog-service ]]; then
    printf '%s\n{"error":{"code":%s,"type":"%s"}}\n' "$STATUS" "$STATUS" "$CODE"
  else
    printf '200\n{"overrides":{}}'
  fi
}
curl() { printf '401'; }
python3() { return 0; }
test_tbl106
'''
        for checks, status, code, ok in [
            ("", "200", "", True),
            ("catalog-service", "400", "BadRequestException", True),
            ("catalog-service", "400", "InvalidRequest", False),
            ("catalog-service", "200", "", False),
        ]:
            with self.subTest(checks=checks, status=status, code=code):
                result = subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True, timeout=10,
                    env={**os.environ, "SUITE": str(ROOT / "rustfs-table-test.sh"),
                         "RUSTFS_S3_STRICT_CHECKS": checks, "STATUS": status, "CODE": code},
                )
                self.assertEqual(result.returncode == 0, ok, result.stderr)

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
    """TBL-114 against two fake serving endpoints that share one bucket namespace."""

    def run_case(self, enable_waits=True, reports_pending=True, pending_value=None, existing=()):
        state = {"done": threading.Event(), "pending": False, "objects": {}, "buckets": set(existing), "deletes": [],
                 "missigned": []}

        class Handler(BaseHTTPRequestHandler):
            # HTTP/1.1 makes the handler answer Expect: 100-continue before the body.
            protocol_version = "HTTP/1.1"

            def reply(self, status, body=b"", length=None):
                service = "s3tables" if self.path.startswith("/iceberg/") else "s3"
                if f"/{service}/aws4_request" not in self.headers.get("Authorization", ""):
                    state["missigned"].append(f"{self.command} {self.path}")
                self.send_response(status)
                self.send_header("Content-Length", str(len(body) if length is None else length))
                self.end_headers()
                self.wfile.write(body)

            def bucket(self):
                body = {"enabled": True}
                if reports_pending:
                    pending = state["pending"] and not state["done"].is_set()
                    body["enablement-pending"] = pending if pending_value is None else pending_value
                return json.dumps(body).encode()

            def do_GET(self):
                if self.path.startswith("/iceberg/"):
                    self.reply(200, self.bucket())
                else:
                    body = state["objects"].get(self.path)
                    self.reply(404) if body is None else self.reply(200, body)

            def do_HEAD(self):
                self.reply(200 if self.path in state["buckets"] else 404)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.reply(503 if json.loads(self.bucket()).get("enablement-pending") else 200, b"{}")

            def do_PUT(self):
                data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                key = self.path.strip("/").partition("/")[2]
                if self.path.startswith("/iceberg/v1/buckets/"):
                    # A 1 s drain: the scaled wait-phase write fits in it, the pending one does not.
                    state["pending"] = enable_waits and not state["done"].wait(1.0)
                    self.reply(202 if state["pending"] else 200, self.bucket())
                elif not key:
                    state["buckets"].add(self.path)
                    state["done"].clear()
                    self.reply(200)
                elif key.startswith("tbl114/"):
                    state["objects"][self.path] = data
                    if key == "tbl114/inflight":
                        state["done"].set()
                    self.reply(200)
                else:
                    self.reply(403, b"<Error><Code>AccessDenied</Code></Error>")

            def do_DELETE(self):
                state["deletes"].append(self.path)
                state["objects"].pop(self.path, None)
                self.reply(204)

            def log_message(self, *args):
                pass

        servers = [ThreadingHTTPServer(("127.0.0.1", 0), Handler) for _ in range(2)]
        for server in servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            endpoint, peer = (f"http://127.0.0.1:{server.server_port}" for server in servers)
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/table_enable_inflight_write.py"), "--endpoint", endpoint,
                 "--peer-endpoint", peer, "--region", "us-east-1", "--rest-path", "/iceberg", "--bucket-prefix", "t"],
                capture_output=True, text=True, timeout=60,
                env={**os.environ, "RUSTFS_ACCESS_KEY": "k", "RUSTFS_SECRET_KEY": "s", "TBL114_TIME_SCALE": "0.1",
                     "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        finally:
            for server in servers:
                server.shutdown()
                server.server_close()
        self.assertEqual(state["objects"], {}, "the case must clean up")
        self.assertEqual(state["missigned"], [], "catalog requests sign for s3tables, others for s3")
        return result, state["deletes"]

    def test_waiting_and_pending_enablement_passes(self):
        result, _ = self.run_case()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("write via"), 3, result.stdout)

    def test_enablement_that_does_not_wait_fails(self):
        result, _ = self.run_case(enable_waits=False)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("before the in-flight ordinary write finished", result.stderr)

    def test_existing_bucket_is_not_torn_down(self):
        result, deletes = self.run_case(existing=("/t-0",))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("bucket t-0 must not exist yet", result.stderr)
        self.assertFalse([path for path in deletes if path == "/t-0" or path.startswith(("/t-0/", "/iceberg/v1/t-0/"))
                          or path.endswith("/buckets/t-0")], deletes)

    def test_server_without_pending_enablement_fails(self):
        for mode, expected in (({"reports_pending": False}, "no 'enablement-pending' field"),
                               ({"pending_value": False}, "while the earlier write is in flight")):
            with self.subTest(**mode):
                result, _ = self.run_case(**mode)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
