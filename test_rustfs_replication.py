#!/usr/bin/env python3
"""Run the real replicated-delete case without a cluster."""

import hashlib
import hmac
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent


class ReplicationSetupTests(unittest.TestCase):
    @staticmethod
    def executable(directory, name, body):
        path = directory / name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)

    def test_install_passes_noninteractive_to_dpkg_as_root_and_with_sudo(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for command in ("curl", "install", "rm", "systemctl"):
                self.executable(directory, command, "exit 0")
            self.executable(directory, "id", 'echo "$TEST_UID"')
            self.executable(directory, "sudo", '[ "$1" = -n ] || exit 2\nshift\nexec env "$@"')
            self.executable(directory, "dpkg", 'printf "%s %s\\n" "$DEBIAN_FRONTEND" "$*" > "$RECEIPT"')
            package = directory / "fixture.deb"
            package.touch()
            receipt = directory / "receipt"
            script = '''
source "$1/rustfs-replication-test.sh"
run_remote_all() { bash -s; }
PACKAGES_DIR="$2"
PACKAGE_FILE=fixture.deb
PACKAGE_URL=http://127.0.0.1/fixture.deb
install_package_all
'''
            for uid in ("0", "1000"):
                with self.subTest(uid=uid):
                    receipt.unlink(missing_ok=True)
                    env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                           "TEST_UID": uid, "RECEIPT": str(receipt)}
                    result = subprocess.run(["bash", "-c", script, "_", str(ROOT), str(directory)],
                                            env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(receipt.read_text().strip(), f"noninteractive --force-confnew -i {package}")

    def test_failed_install_stops_setup_and_records_teardown_from_every_node(self):
        case = "bucket-replication.source-versioning-required"
        head = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"], text=True).strip()
        for fail_cleanup in (False, True):
            with self.subTest(fail_cleanup=fail_cleanup), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                self.executable(directory, "rc", "exit 0")
                self.executable(directory, "ssh", '''
case "$*" in
  *'bash -s')
    body=$(cat)
    case "$body" in
      *'dpkg --force-confnew'*) touch "$TRACE/failed-install"; exit 48 ;;
      *'systemctl stop '*)
        if [ -f "$TRACE/failed-install" ]; then
          printf '%s\\n' "$*" >> "$TRACE/cleanup"
          case "$FAIL_CLEANUP:$*" in 1:*vm000*) exit 49 ;; esac
        fi ;;
    esac ;;
  *) touch "$TRACE/unexpected-service-command"; exit 47 ;;
esac
''')
                manifest = directory / "candidate.json"
                manifest.write_text(json.dumps({"source_sha": "a" * 40, "binary_sha256": "b" * 64,
                                                "package_sha256": "c" * 64, "package_url": "http://127.0.0.1/test.deb"}))
                artifacts = directory / "results"
                env = {**os.environ, "PATH": f"{directory}:{os.environ['PATH']}", "TRACE": str(directory),
                       "FAIL_CLEANUP": str(int(fail_cleanup)), "PYTHONDONTWRITEBYTECODE": "1"}
                result = subprocess.run(
                    ["bash", ROOT / "scripts/validation_replication/run_case.sh", "--validation-case", case,
                     "--candidate-manifest", manifest, "--testing-commit", head, "--validation-artifacts-dir", artifacts],
                    env=env, capture_output=True, text=True, timeout=20)
                self.assertNotEqual(result.returncode, 0)
                record = json.loads((artifacts / "cases" / f"{case}.json").read_text())
                self.assertEqual(record["verdict"], "INFRA_ERROR")
                self.assertEqual(record["cleanup_status"], "FAIL" if fail_cleanup else "PASS")
                self.assertIsNone(record["provenance"]["binary_sha256"])
                self.assertEqual(record["evidence"], [f"evidence/{case}/{step}.log" for step in ("setup", "teardown")])
                self.assertFalse((directory / "unexpected-service-command").exists())
                cleanups = (directory / "cleanup").read_text().splitlines()
                self.assertEqual(len(cleanups), 4)
                for node in ("vm000", "vm001", "vm002", "vm003"):
                    self.assertTrue(any(node in call for call in cleanups))


class RestrictedMarkerTests(unittest.TestCase):
    def run_marker(self, case, mode):
        script = r'''
source "$1/rustfs-replication-test.sh"
CONVERGE_TIMEOUT=2
CONVERGE_INTERVAL=0
new_versioned_bucket() { :; }
rm_bucket_force() { :; }
bucket_exists() { return 1; }
aws_wait_ep() { [[ "$*" == *"--version-id data"* ]]; }
wait_for_delete_marker() { [ "$CASE_MODE" != missing ]; }
site2_admin_api() {
  case "$2" in
    */add-canned-policy)
      if [ -e "$TEST_TMP/denied" ]; then
        jq -e '.Statement | length == 1' <<<"$4" >/dev/null && echo cleanup-policy >&2
      else
        jq -er '.Statement[1].Action[0]' <<<"$4" >"$TEST_TMP/denied"
      fi ;;
    */remove-user) echo removed-user >&2 ;;
    */remove-canned-policy) echo removed-policy >&2 ;;
  esac
}
signed_code() { echo 200; }
register_replication_target() {
  [[ "$3" == repl* && -n "$4" ]] || return 1
  echo "$3" >"$TEST_TMP/user"
  echo arn:test
}
put_replication_rule() {
  [ "$2" = arn:test ] && [ "$3" = Enabled ] && [ "$(cat "$TEST_TMP/denied")" = "$EXPECTED_DENY" ]
}
aws_run_node1() {
  AWS_CODE=0
  case "$2" in
    put-object) AWS_OUT='{"VersionId":"data"}' ;;
    delete-object) AWS_OUT='{"DeleteMarker":true,"VersionId":"marker"}' ;;
  esac
}
aws_run_site2() {
  AWS_CODE=0
  case "$2" in
    delete-object)
      [[ "$AWS_ACCESS_KEY_ID" == "$(cat "$TEST_TMP/user")" && "$*" == *"--version-id data"* ]] || return 1
      AWS_OUT=AccessDenied
      if [ "$CASE_MODE" != allowed ]; then AWS_CODE=254; fi ;;
    get-object)
      [[ "$*" == *"--version-id data"* ]] || return 1
      cp "$TEST_TMP/rep105-v" "$9"
      if [ "$CASE_MODE" = corrupt ]; then : >"$9"; fi ;;
    list-object-versions)
      AWS_OUT='{"Versions":[{"Key":"m.txt","IsLatest":true}]}'
      if [ "$CASE" = test_rep105 ] || [ "$CASE_MODE" = delivered ]; then
        AWS_OUT='{"DeleteMarkers":[{"Key":"m.txt","VersionId":"marker","IsLatest":true}]}'
        if [ "$CASE_MODE" = wrong_id ]; then AWS_OUT='{"DeleteMarkers":[{"Key":"m.txt","VersionId":"other","IsLatest":true}]}'; fi
      fi ;;
  esac
}
signed_request() {
  if [ "$2:$4" = PUT:replication-reset ]; then
    echo '{"target":[{"arn":"arn:test","resetid":"current"}]}'
    return
  fi
  [ "$2:$4" = GET:replication-reset-status ] || return 1
  local state=Failed success=0 failures=1
  case "$CASE_MODE" in
    false_success) state=Completed; success=1; failures=0 ;;
    both) success=1 ;;
    no_failures) failures=0 ;;
  esac
  printf '{"target":[{"arn":"arn:test","resetid":"old","resyncStatus":"Completed"},{"arn":"arn:test","resetid":"current","resyncStatus":"%s","replicationCount":%s,"failedReplicationCount":%s}]}' "$state" "$success" "$failures"
}
if "$CASE"; then exit 0; else exit 1; fi
'''
        deny = "s3:DeleteObjectVersion" if case == "test_rep105" else "s3:ReplicateDelete"
        result = subprocess.run(
            ["bash", "-c", script, "_", str(ROOT)],
            env={**os.environ, "CASE": case, "CASE_MODE": mode, "EXPECTED_DENY": deny},
            capture_output=True, text=True, timeout=10,
        )
        self.assertIn("cleanup-policy", result.stderr)
        self.assertIn("removed-user", result.stderr)
        self.assertIn("removed-policy", result.stderr)
        self.assertEqual(result.returncode == 0, mode == "valid", result.stdout + result.stderr)

    def test_rep105_requires_denial_marker_and_preserved_data(self):
        for mode in ("valid", "allowed", "missing", "wrong_id", "corrupt"):
            with self.subTest(mode=mode):
                self.run_marker("test_rep105", mode)

    def test_rep115_requires_exact_failed_reset_and_no_marker(self):
        for mode in ("valid", "false_success", "both", "no_failures", "delivered"):
            with self.subTest(mode=mode):
                self.run_marker("test_rep115", mode)


class ReplicatedDeleteTests(unittest.TestCase):
    def run_case(self, mode):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_rep110() {"):source.index("\ntest_rep111() {")]
        harness = r'''
set -u
SITE2_ENDPOINT=http://target:19000
TEST_TMP=/unused
new_versioned_bucket() { :; }
register_replication_target() { echo arn:test; }
put_replication_rule() { :; }
make_test_file() { :; }
rm_bucket_force() { :; }
aws_wait_ep() { [ "$1" = "$SITE2_ENDPOINT" ]; }
wait_for_delete_marker() { [ "$1" = "$SITE2_ENDPOINT" ]; }
assert_aws_ok() { [ "$AWS_CODE" -eq 0 ]; }
aws_run() {
  case "$2" in
    put-object|delete-object) AWS_CODE=0; AWS_OUT='{}' ;;
    *) AWS_CODE=254; AWS_OUT='NoSuchBucket (source endpoint)' ;;
  esac
}
aws_run_site2() {
  case "$2" in
    head-object)
      AWS_CODE=254
      AWS_OUT='Not Found'
      [ "$CASE_MODE" != head_error ] || AWS_OUT='ServiceUnavailable'
      ;;
    list-objects-v2)
      AWS_CODE=0
      AWS_OUT='{}'
      [ "$CASE_MODE" != listed ] || AWS_OUT='{"Contents":[{"Key":"gone.txt"}]}'
      [ "$CASE_MODE" != list_error ] || AWS_CODE=254
      ;;
    *) return 99 ;;
  esac
  return 0
}
'''
        return subprocess.run(["bash", "-c", harness + case + "\ntest_rep110\n"],
                              env={**os.environ, "CASE_MODE": mode}, capture_output=True,
                              text=True, timeout=5)

    def test_checks_the_target_endpoint(self):
        result = self.run_case("deleted")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_rejects_remaining_object(self):
        self.assertNotEqual(self.run_case("listed").returncode, 0)

    def test_rejects_head_failure_other_than_not_found(self):
        self.assertNotEqual(self.run_case("head_error").returncode, 0)

    def test_rejects_failed_listing_even_with_empty_json(self):
        self.assertNotEqual(self.run_case("list_error").returncode, 0)


class ReplicaDeleteMarkerRedeliveryTests(unittest.TestCase):
    def run_case(self, helper_status):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_rep114() {"):source.index("\n# ==================== Site replication test cases")]
        harness = r"""
set -u
SCRIPT_DIR=/suite
API_ENDPOINT=http://source:9000
SITE2_ENDPOINT=http://target:19000
ACCESS_KEY=access
SECRET_KEY=secret
REGION=us-east-1
python3() { printf '%s %s\n' "${RUSTFS_ACCESS_KEY}:${RUSTFS_SECRET_KEY}" "$*"; return "${HELPER_STATUS}"; }
"""
        return subprocess.run(["bash", "-c", harness + case + "\ntest_rep114\n"],
                              env={**os.environ, "HELPER_STATUS": str(helper_status)},
                              capture_output=True, text=True, timeout=5)

    def test_plays_the_replica_request_against_the_target_site(self):
        result = self.run_case(0)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            "access:secret /suite/scripts/replica_delete_marker_redelivery.py "
            "--endpoint http://target:19000 --case REP-114")

    def test_every_helper_failure_is_a_failed_case(self):
        # run_test reads exit status 2 as UNSUPPORTED; 64 is the helper's usage error.
        for helper_status in (1, 2, 64):
            with self.subTest(helper_status=helper_status):
                self.assertEqual(self.run_case(helper_status).returncode, 1)

    def test_the_bucket_suite_runs_the_case(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        suite = source[source.index("run_all_bucket_tests() {"):source.index("\ntest_rep101() {")]
        self.assertIn('run_test REP-114 "ReplicaDeleteMarkerRedelivery"', suite)


class SiteReplicationTests(unittest.TestCase):
    def test_signed_target_body_is_sent_on_stdin(self):
        script = r'''
source "$1/rustfs-replication-test.sh"
ACCESS_KEY=fixture
SECRET_KEY=fixture-secret
curl() {
  [[ "$*" != *fixture-secret* && "$*" == *"--data-binary @-"* ]] || return 1
  [ "$(cat)" = '{"secretKey":"fixture-secret"}' ] || return 1
  printf 200
}
signed_request http://localhost PUT /rustfs/admin/v3/set-remote-target "bucket=b1" '{"secretKey":"fixture-secret"}'
[ "$(signed_code)" = 200 ]
curl() {
  [[ "$*" != *--data-binary* && "$*" == *"-X GET"* ]] || return 1
  printf 200
}
signed_request http://localhost GET /rustfs/admin/v3/list-remote-targets "bucket=b1"
[ "$(signed_code)" = 200 ]
'''
        result = subprocess.run(["bash", "-c", script, "_", str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_combined_target_update_checks_original_ownership_and_readback(self):
        script = r'''
source "$1/rustfs-replication-test.sh"
endpoint_host_prefix() { echo node; }
SITE2_HOSTPORT=peer:19000
SITE2_ENDPOINT=http://peer:19000
ACCESS_KEY=fixture
SECRET_KEY=fixture-secret
new_versioned_bucket() { printf '%s' "$2" > "$TEST_TMP/src"; }
rm_bucket_force() { [ "$2" = "$(cat "$TEST_TMP/src")" ] && echo cleaned; }
node1_admin_api() {
  echo 200 > "$SIGNED_CODE_FILE"
  if [ "$1:$2" = GET:/rustfs/admin/v3/site-replication/info ]; then
    echo '{"sites":[{"deploymentID":"site-b","endpoint":"http://peer:19000"}]}'
    return
  fi
  local src endpoint=peer:19000
  src="$(cat "$TEST_TMP/src")"
  case "$1:$2" in
    PUT:/rustfs/admin/v3/set-remote-target)
      jq -e '.type == "replication" and .targetbucket == "site103-b1" and .secure == false
          and .insecureTLS == false and (has("skipTlsVerify") | not)
          and .credentials == {accessKey:"fixture",secretKey:"fixture-secret"}' <<<"$4" >/dev/null || return 1
      if [ "$3" = "bucket=$src" ]; then
        jq -e '.endpoint == "node2:9000" and (has("arn") | not)' <<<"$4" >/dev/null || return 1
      else
        [ "$3" = "bucket=$src&update=true&creds=true&tls=true" ] || return 1
        if [ -f "$TEST_TMP/updated" ]; then
          jq -e '.arn == "arn:target" and .endpoint == "node2:9000"' <<<"$4" >/dev/null || return 1
          touch "$TEST_TMP/rejected"
          [ "$CASE" != accepted-peer ] || { echo '"arn:target"'; return; }
          echo 400 > "$SIGNED_CODE_FILE"
          [ "$CASE" != malformed ] || { echo 'InvalidRequest fixture-secret'; return; }
          echo 'InvalidRequest: cannot change site-replication peer'
          return
        fi
        jq -e '.arn == "arn:target" and .endpoint == "peer:19000"' <<<"$4" >/dev/null || return 1
        touch "$TEST_TMP/updated"
        [ "$CASE" != rejected-ordinary ] || { echo 400 > "$SIGNED_CODE_FILE"; echo fixture-secret; return; }
        [ "$CASE" != changed-arn ] || { echo '"arn:wrong"'; return; }
      fi
      echo '"arn:target"' ;;
    GET:/rustfs/admin/v3/list-remote-targets)
      [ "$3" = "bucket=$src" ] || return 1
      if [ -f "$TEST_TMP/rejected" ]; then
        [ "$CASE" != persisted-rejection ] || endpoint=node2:9000
      else
        [ "$CASE" != ignored-update ] || endpoint=node2:9000
      fi
      jq -nc --arg ep "$endpoint" '[{arn:"arn:target",targetbucket:"site103-b1",endpoint:$ep,credentials:{accessKey:"fixture"},
          deploymentID:"site-b",secure:false,skipTlsVerify:false}]' ;;
    *) return 1 ;;
  esac
}
check_combined_target_update site103-b1
'''
        for case in ("success", "rejected-ordinary", "changed-arn", "ignored-update",
                     "accepted-peer", "malformed", "persisted-rejection"):
            with self.subTest(case=case):
                result = subprocess.run(["bash", "-c", script, "_", str(ROOT)],
                                        env={**os.environ, "CASE": case}, capture_output=True, text=True, timeout=10)
                self.assertNotIn("fixture-secret", result.stdout + result.stderr)
                self.assertIn("cleaned", result.stdout)
                self.assertEqual(result.returncode == 0, case == "success", result.stdout + result.stderr)

    SITE101_HARNESS = r"""
API_ENDPOINT=http://first
SITE2_ENDPOINT=http://second
SITE1_NAME=site1
SITE2_NAME=site2
endpoint_host_prefix() { echo site; }
site_add_payload() { echo '{}'; }
signed_request() { echo '{"success":true}'; }
signed_code() { echo 200; }
admin_api() { echo "$FIRST"; }
site2_admin_api() { echo "$SECOND"; }
"""
    SITE101_NAMES = ("site1", "site2")

    def run_site101(self, first, second):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        case = source[source.index("test_site101() {"):source.index("\n# admin_wait_user")]
        return subprocess.run(
            ["bash", "-c", self.SITE101_HARNESS + case + "\ntest_site101"],
            env={**os.environ, "FIRST": first, "SECOND": second},
            capture_output=True, text=True, timeout=10,
        )

    def site_info(self, own, ids=("a", "b"), names=SITE101_NAMES):
        sites = [{"deploymentID": value, "name": name} for value, name in zip(ids, names)]
        return json.dumps({"enabled": True, "name": own, "sites": sites})

    def test_both_sites_report_exactly_two_distinct_deployments(self):
        valid = ["a", "b"]
        padded_ids, padded_names = [*valid, ""], [*self.SITE101_NAMES, "site3"]
        cases = (
            (self.site_info("site1"), self.site_info("site2"), True),
            (self.site_info("site1", padded_ids, padded_names), self.site_info("site2"), False),
            (self.site_info("site1"), self.site_info("site2", padded_ids, padded_names), False),
            (self.site_info("site1"), self.site_info("site2", ["a", "a"]), False),
        )
        for first, second, passes in cases:
            with self.subTest(first=first, second=second):
                result = self.run_site101(first, second)
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)

    def test_both_sites_carry_the_names_the_add_request_gave(self):
        # The site that receives `add` kept a name inferred from its endpoint host on itself and on its peer.
        inferred = ("127.0.0.1", "site2")
        cases = (
            ("receiving site keeps an inferred name",
             self.site_info("127.0.0.1", names=inferred), self.site_info("site2", names=inferred)),
            ("only the peer's view lists the inferred name",
             self.site_info("site1"), self.site_info("site2", names=inferred)),
            ("receiving site reports another site's name as its own",
             self.site_info("site2"), self.site_info("site2")),
            ("peer reports another site's name as its own",
             self.site_info("site1"), self.site_info("site1")),
            ("info carries no site names",
             json.dumps({"enabled": True, "sites": [{"deploymentID": "a"}, {"deploymentID": "b"}]}), self.site_info("site2")),
        )
        for label, first, second in cases:
            with self.subTest(label):
                result = self.run_site101(first, second)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("as the add request did", result.stdout)
        swapped = self.site_info("site1", names=("site2", "site1"))
        self.assertEqual(self.run_site101(swapped, self.site_info("site2")).returncode, 0, "site order is not significant")


class SignedEmptyRequestTests(unittest.TestCase):
    """signed_empty_request must sign exactly the headers it sends, over the empty payload."""

    AMZ_DATE = "20261214T010203Z"
    EMPTY = hashlib.sha256(b"").hexdigest()

    def run_helper(self, framing, *headers):
        with tempfile.TemporaryDirectory() as temporary:
            capture = Path(temporary) / "curl-args"
            script = r'''
source "$1/rustfs-replication-test.sh"
date() { echo "$AMZ_DATE"; }
curl() { printf '%s\n' "$@" > "$CAPTURE"; printf 200; }
ACCESS_KEY=access@test
SECRET_KEY=secret@test
signed_empty_request http://target:19000 POST /minio/admin/v3/replication/diff "bucket=b1&prefix=a b" "$2" "${@:3}" >/dev/null
printf 'code=%s\n' "$(signed_code)"
'''
            result = subprocess.run(
                ["bash", "-c", script, "_", str(ROOT), framing, *headers],
                env={**os.environ, "AMZ_DATE": self.AMZ_DATE, "CAPTURE": str(capture)},
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("code=200", result.stdout)
            return capture.read_text().splitlines()

    @staticmethod
    def sent_headers(args):
        headers = {}
        for flag, value in zip(args, args[1:]):
            if flag == "-H":
                name, _, rest = value.partition(":")
                headers[name.strip().lower()] = rest.strip()
        return headers

    def expected_signature(self, signed, headers):
        canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in signed)
        canonical_request = "\n".join([
            "POST", "/minio/admin/v3/replication/diff", "bucket=b1&prefix=a%20b",
            canonical_headers, ";".join(signed), self.EMPTY,
        ])
        scope = f"{self.AMZ_DATE[:8]}/us-east-1/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256", self.AMZ_DATE, scope,
            hashlib.sha256(canonical_request.encode()).hexdigest(),
        ])
        key = ("AWS4" + "secret@test").encode()
        for part in (self.AMZ_DATE[:8], "us-east-1", "s3", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        return hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()

    def test_chunked_request_signs_the_empty_payload_and_sends_no_length(self):
        args = self.run_helper("chunked")
        headers = self.sent_headers(args)
        self.assertEqual(headers["transfer-encoding"], "chunked")
        self.assertEqual(headers["content-type"], "")
        self.assertNotIn("content-length", headers)
        self.assertEqual(headers["x-amz-content-sha256"], self.EMPTY)
        self.assertEqual(args[args.index("--data-binary") + 1], "")
        auth = headers["authorization"]
        self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date,", auth)
        signed = ["host", "x-amz-content-sha256", "x-amz-date"]
        self.assertTrue(auth.endswith("Signature=" + self.expected_signature(signed, headers)), auth)
        # The wire query is the canonical (signed) form, so a space is sent percent-encoded.
        self.assertEqual(args[-1], "http://target:19000/minio/admin/v3/replication/diff?bucket=b1&prefix=a%20b")

    def run_failing_curl(self, framing):
        with tempfile.TemporaryDirectory() as temporary:
            script = r'''
source "$1/rustfs-replication-test.sh"
set -euo pipefail
CAPTURE_DIR="$2"
curl() {
  local out=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "-o" ]; then out="$2"; fi
    shift
  done
  printf 'partial' > "${out}"
  printf '%s\n' "${out}" > "${CAPTURE_DIR}/curl-out"
  return 7
}
printf '200' > "${SIGNED_CODE_FILE}"
signed_empty_request http://target:19000 POST /x "" "$3" >/dev/null || true
printf 'code=%s\n' "$(signed_code)"
printf 'test_tmp=%s\n' "${TEST_TMP}"
printf 'leftover=%s\n' "$(find "${TEST_TMP}" -name 'signed-empty.*' | wc -l | tr -d ' ')"
'''
            result = subprocess.run(
                ["bash", "-c", script, "_", str(ROOT), temporary, framing],
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
            curl_out = Path(temporary, "curl-out")
            return values, (curl_out.read_text().strip() if curl_out.exists() else None)

    def test_curl_failure_keeps_errexit_caller_alive_and_cleans_up(self):
        values, curl_out = self.run_failing_curl("length")
        self.assertEqual(values["code"], "000")
        self.assertEqual(values["leftover"], "0")
        self.assertIsNotNone(curl_out)
        self.assertTrue(curl_out.startswith(values["test_tmp"] + "/"), curl_out)

    def test_rejected_framing_does_not_report_the_previous_code(self):
        values, curl_out = self.run_failing_curl("bogus")
        self.assertEqual(values["code"], "000")
        self.assertIsNone(curl_out)

    def test_extra_headers_are_sent_lowercased_and_signed_in_order(self):
        args = self.run_helper("length", "X-Minio-Source-Mtime:2026-12-14T00:00:00Z",
                               "x-amz-copy-source:b1/k?versionId=v1", "content-type:text/plain")
        headers = self.sent_headers(args)
        self.assertNotIn("transfer-encoding", headers)
        self.assertEqual(headers["content-type"], "text/plain")
        signed = ["content-type", "host", "x-amz-content-sha256", "x-amz-copy-source", "x-amz-date",
                  "x-minio-source-mtime"]
        auth = headers["authorization"]
        self.assertIn("SignedHeaders=" + ";".join(signed) + ",", auth)
        self.assertTrue(auth.endswith("Signature=" + self.expected_signature(signed, headers)), auth)


class InteropRegressionWiringTests(unittest.TestCase):
    def test_suites_run_the_interop_regression_cases(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        bucket = source[source.index("run_all_bucket_tests() {"):source.index("\ntest_rep101() {")]
        for case in range(117, 124):
            self.assertRegex(bucket, rf"run_test REP-{case} \"\w+\" +test_rep{case}\n")
        site = source[source.index("run_all_site_tests() {"):source.index("\ntest_site101() {")]
        self.assertLess(site.index("run_test SITE-110"), site.index("run_test SITE-106"),
                        "SITE-110 needs the site replication group that SITE-106 removes")

    def run_replicator_check(self, body):
        script = r'''
source "$1/rustfs-replication-test.sh"
api() { printf '%s' "$BODY"; }
signed_code() { echo 200; }
site_replicator_reads_object_lock api site2
'''
        return subprocess.run(["bash", "-c", script, "_", str(ROOT)], env={**os.environ, "BODY": body},
                              capture_output=True, text=True, timeout=10)

    def test_replicator_policy_must_allow_reading_object_lock_configuration(self):
        granted = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketObjectLockConfiguration"],
             "Resource": ["arn:aws:s3:::*"]}]}
        missing = {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": ["arn:aws:s3:::*"]},
            {"Effect": "Deny", "Action": ["s3:GetBucketObjectLockConfiguration"], "Resource": ["arn:aws:s3:::*"]}]}
        for policy, passes in ((granted, True), (json.dumps(granted), True), (missing, False), (json.dumps(missing), False)):
            with self.subTest(policy=policy):
                result = self.run_replicator_check(json.dumps({"parentUser": "root", "policy": policy}))
                self.assertEqual(result.returncode == 0, passes, result.stdout + result.stderr)


class ReplicationPollingTests(unittest.TestCase):
    def test_exit_zero_with_false_response_cannot_satisfy_a_predicate(self):
        source = (ROOT / "rustfs-replication-test.sh").read_text()
        wait = source[source.index("aws_wait_ep() {"):source.index("\nwait_for_delete_marker() {")]
        harness = r"""
CONVERGE_TIMEOUT=2
CONVERGE_INTERVAL=1
REGION=us-east-1
timeout() { shift; "$@"; }
aws() { printf '%s\n' "$RESPONSE"; }
"""
        for response, expected in (("False", 1), ("false", 1), ("", 1), ("True", 0), ("true", 0)):
            with self.subTest(response=response):
                result = subprocess.run(
                    ["bash", "-c", harness + wait +
                     '\naws_wait_ep http://target:19000 "predicate" --expect-true s3api fake'],
                    env={**os.environ, "RESPONSE": response}, capture_output=True, text=True, timeout=6,
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)


class JqBatchCompatibilityTests(unittest.TestCase):
    def test_nwise_batches_without_jq_private_builtin(self):
        helper = ROOT / "scripts/lib/jq_nwise.jq"
        result = subprocess.run(
            ["jq", "-nc", "-L", str(helper.parent),
             'include "jq_nwise"; [1,2,3,4,5] | nwise(2)'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "[[1,2],[3,4],[5]]")

    def test_nwise_callers_stream_each_delete_batch(self):
        helper = ROOT / "scripts/lib/jq_nwise.jq"
        result = subprocess.run(
            ["jq", "-nc", "-L", str(helper.parent),
             'include "jq_nwise"; [1,2,3,4,5] | nwise(2)[] | {Objects: .}'],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.splitlines(),
            ['{"Objects":[1,2]}', '{"Objects":[3,4]}', '{"Objects":[5]}'],
        )


if __name__ == "__main__":
    unittest.main()
