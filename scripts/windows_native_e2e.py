#!/usr/bin/env python3
"""Run selected native Windows regressions from a RustFS checkout."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET


# Keep the original profiles. The same disk rebuild runs under two different budgets.
GROUPS = {
    "cas": {
        "ci": [
            "distributed_startup_regression_test::tests::test_fresh_four_node_bootstrap_metadata_cas",
            "distributed_startup_regression_test::tests::test_two_pool_restart_repairs_missing_pool_metadata_via_bootstrap_cas",
        ],
    },
    "proxy": {
        "ci": [
            "common::tests::volume_proxy_rewrites_cluster_volume_endpoint",
        ],
        "e2e-nightly": [
            "cluster_multidrive_pool_test::cluster_volume_fault_proxy_pass_smoke",
        ],
    },
    "disks": {
        "e2e-full": [
            "degraded_read_eof_regression_test::tests::degraded_read_large_objects_with_one_disk_offline_return_full_body",
            "get_codec_streaming_compat_test::tests::codec_streaming_matches_legacy_duplex_body_and_headers",
            "heal_erasure_disk_rebuild_test::tests::test_auto_heal_rebuilds_runtime_wiped_disk_without_restart",
            "reliability_disk_fault_test::tests::test_degraded_read_write_with_one_disk_offline",
        ],
        "e2e-nightly": [
            "heal_erasure_disk_rebuild_test::tests::test_auto_heal_rebuilds_runtime_wiped_disk_without_restart",
        ],
    },
    "quorum": {
        "e2e-nightly": [
            "admin_timeout_regression_test::test_single_admin_timeout_does_not_immediately_mark_peer_offline",
            "degraded_listing_availability_test::tests::ec8_objects_stay_listable_with_half_of_an_ec4_set_offline",
            "namespace_lock_quorum_test::test_cold_start_read_quorum_follows_erasure_layout",
        ],
    },
    "handoff": {
        "e2e-full": [
            "upgrade_compatibility_test::scanner_read_only_handoff_requires_explicit_opt_in",
        ],
    },
    "parity": {
        "e2e-full": [
            "persistence_parity::persistence_byte_parity",
        ],
    },
    "upgrade": {
        "e2e-distributed": [
            "distributed::multipart_fence_acceptance_test::mixed_version_failed_complete_requires_current_coordinator_for_abort",
            "distributed::upgrade_test::four_node_direct_upgrade_preserves_history_and_iam_credentials",
            "distributed::upgrade_test::four_node_rolling_upgrade_preserves_history_and_iam_credentials",
        ],
    },
    "multipart": {
        "e2e-distributed": [
            "distributed::multipart_fence_acceptance_test::native_certified_partial_abort_retry_reclaims_survivors_below_metadata_quorum",
        ],
    },
    "audit": {
        "e2e-distributed": [
            "distributed::observability_test::four_node_health_inventory_metrics_and_audit_delivery_are_consistent",
        ],
    },
    "topology": {
        "e2e-distributed": [
            "distributed::scanner_heal_topology_test::scanner_heal_topology_decommission_kill_after_responsibility_persisted_before_ack_resumes",
            "distributed::scanner_heal_topology_test::scanner_heal_topology_decommission_kill_before_source_cleanup_resumes_without_loss",
            "distributed::scanner_heal_topology_test::scanner_heal_topology_decommission_queue_cancel_resume_and_last_pool_guard",
            "distributed::scanner_heal_topology_test::scanner_heal_topology_expand_one_to_four_pools_preserves_versions_and_placement",
            "distributed::scanner_heal_topology_test::scanner_heal_topology_rebalance_kill_before_source_cleanup_resumes_without_loss",
            "distributed::scanner_heal_topology_test::scanner_heal_topology_rebalance_survives_live_writes_stop_and_restart",
            "distributed::scanner_heal_topology_tier_test::scanner_heal_topology_tier_free_owner_delete_overlaps_rebalance",
        ],
    },
    "scanner": {
        "e2e-distributed": [
            "distributed::scanner_peer_bucket_test::scanner_peer_bucket_ack_after_apply_sigkill_recovers_without_response",
            "distributed::scanner_peer_bucket_test::scanner_peer_bucket_ack_before_apply_sigkill_recovers_unapplied_scope",
            "distributed::scanner_peer_bucket_test::scanner_peer_bucket_logical_duplicate_scoped_acks_clear_cold_once",
            "distributed::scanner_peer_bucket_test::scanner_peer_bucket_reordered_scoped_ack_preserves_newest_cold_generation",
            "distributed::scanner_peer_bucket_test::scanner_peer_bucket_root_before_publish_sigkill_preserves_old_root_and_dirty_scope",
            "distributed::scanner_peer_bucket_test::scanner_peer_bucket_root_durable_sigkill_preserves_committed_root_without_ack",
        ],
    },
    "versioning": {
        "e2e-distributed": [
            "distributed::versioning_test::four_node_s3c_1307_bulk_delete_128_keys_deadline_suspended_null_and_restart_inventory",
            "distributed::versioning_test::four_node_versioned_tagged_get_preserves_tagging_count_after_cluster_restart",
        ],
    },
}

# Digests of the extracted x86_64 Windows executables, not the release archives.
PINS = {
    "upgrade": ("RUSTFS_UPGRADE_SOURCE_BINARY", "1.0.1", "ee29f347d31af358286e096ea481477044e0a6cd590706526c13879a400143d7"),
    "parity": ("RUSTFS_PERSISTENCE_REFERENCE_BINARY", "1.0.5", "ad1a4bd7978e5380824c8e15503784c65043805c24c8a0050fc67b0679410af6"),
}
POOL_ROOTS = "RUSTFS_E2E_POOL_ROOTS"
WRAPPER = [sys.executable, "scripts/e2e_binary.py"]
FEATURES = ["--features", "e2e-test-hooks"]
BUILD = [*WRAPPER, "build", *FEATURES]


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def prerequisites(group, env):
    if group in PINS:
        key, version, digest = PINS[group]
        binary = Path(env.get(key, ""))
        if not binary.is_absolute() or not binary.is_file() or sha256(binary) != digest:
            raise ValueError(f"{key} must be the pinned Windows x86_64 {version} executable")
        return {key: str(binary.resolve())}
    if group == "topology":
        roots = [Path(s) for s in env.get(POOL_ROOTS, "").split(os.pathsep)]
        if (len(roots) != 4 or not all(p.is_absolute() and p.is_dir() for p in roots)
                or len({p.stat().st_dev for p in roots}) != 4):
            raise ValueError(f"{POOL_ROOTS} needs four existing absolute directories on distinct volumes")
        return {POOL_ROOTS: os.pathsep.join(str(p.resolve()) for p in roots)}
    return {}


def check_history(groups, env, blocked, when):
    # Recheck the resolved paths passed to the child, including after a long build.
    for group in groups:
        if group in PINS and group not in blocked:
            try:
                prerequisites(group, env)
            except (OSError, ValueError) as exc:
                blocked[group] = f"{when}: {exc}"
                env.pop(PINS[group][0])


def checkout():
    def git(*args):
        return subprocess.check_output(["git", *args], text=True).strip()

    if git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("startup CAS requires a clean RustFS checkout")
    return {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}"),
            "lock_git_blob": git("hash-object", "Cargo.lock"), "lock_sha256": sha256(Path("Cargo.lock"))}


def cas_environment(before, identity, target, output, env):
    # Match the startup harness's CI build manifest. The ordinary E2E wrapper
    # independently verifies its own sidecar before and after each invocation.
    if before != checkout() or identity["source"]["head"] != before["commit"]:
        raise ValueError("checkout changed during the startup CAS build")
    rustc = identity["rustc"]
    host = next((line[6:] for line in rustc.splitlines() if line.startswith("host: ")), None)
    if not host or "windows" not in host:
        raise ValueError("startup CAS needs a native Windows toolchain")
    manifest = output / "startup-build.json"
    flags = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_TARGET", "CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN")
    write_json(manifest, {**before, "schema": 1, "clean_before": True, "clean_after": True,
                          "argv": BUILD, "profile": "debug", "target": host, "features": [FEATURES[-1]],
                          "rustc_verbose": rustc, "binary_sha256": identity["binary_sha256"],
                          "build_flags": {k: env[k] for k in flags if k in env}})
    return {"RUSTFS_E2E_STARTUP_CAS_BUILD_MANIFEST": str(manifest),
            "RUSTFS_E2E_STARTUP_CAS_BINARY": str(target / "debug" / "rustfs.exe")}


def junit_result(report, expected):
    cases = [case for case in ET.parse(report).iter("testcase") if case.find("skipped") is None]
    actual = Counter(case.attrib["name"] for case in cases)
    wanted = Counter(expected)
    failed = [case.attrib["name"] for case in cases
              if any(node.tag in {"error", "failure", "flakyError", "flakyFailure", "rerunError", "rerunFailure"}
                     for node in case)]
    return {"missing": list((wanted - actual).elements()), "unexpected": list((actual - wanted).elements()),
            "failed": failed}


def stamp(path):
    if path.is_file():
        stat = path.stat()
        return stat.st_ino, stat.st_size, stat.st_mtime_ns
    return None


def invoke(command, env, log):
    with log.open("xb") as stream:
        return subprocess.call(command, env=env, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT)


def run_profile(profile, names, env, target, output):
    directory = output / profile
    directory.mkdir()
    logs = directory / "logs"
    logs.mkdir()
    command = [*WRAPPER, "run", *FEATURES, "--", sys.executable, "-I", "-S", "scripts/e2e_windows_ctrl_c.py", "--run",
               "cargo", "nextest", "run", "-p", "e2e_test", "--lib", "--profile", profile, "--locked",
               "--no-fail-fast", "-j", "1", "--no-tests", "fail", "--retries", "0",
               "-E", " | ".join(f"test(={name})" for name in names)]
    # Nextest may keep its store under the workspace even when Cargo builds elsewhere.
    reports = {base / "nextest" / profile / "junit.xml" for base in (target, Path("target").resolve())}
    previous = {report: stamp(report) for report in reports}
    result = {"command": command, "expected": names}
    env = dict(env, RUSTFS_E2E_LOG_DIR=str(logs), RUSTFS_E2E_STARTUP_CAS_ARTIFACT_DIR=str(logs))
    result["exit"] = invoke(command, env, directory / "output.log")
    fresh = [report for report in reports if report.is_file() and stamp(report) != previous[report]]
    if not fresh:
        result["error"] = "missing or stale JUnit report"
    elif len(fresh) != 1:
        result["error"] = "multiple fresh JUnit reports"
    else:
        copy = directory / "junit.xml"
        shutil.copyfile(fresh[0], copy)
        try:
            result.update(junit_result(copy, names))
        except (ET.ParseError, KeyError) as exc:
            result["error"] = f"invalid JUnit report: {exc}"
    return result


def run(groups, output):
    output = output.resolve()
    if output.is_relative_to(Path.cwd()):
        raise ValueError("choose a new evidence directory outside the RustFS checkout")
    output.mkdir()
    target = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve()
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith("RUSTFS_") and k.upper() not in
           {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "CARGO_BIN_EXE_RUSTFS"}}
    env.update(NO_PROXY="127.0.0.1,localhost,::1", CARGO_TARGET_DIR=str(target), PYTHONDONTWRITEBYTECODE="1")
    planned = defaultdict(list)
    blocked = {}
    summary = {"groups": groups, "blocked": blocked, "profiles": {}, "build": BUILD, "passed": False,
               "historical_sha256": {}}
    before = None
    for group in groups:
        try:
            env.update(prerequisites(group, os.environ))
            if group == "cas":
                before = checkout()
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            blocked[group] = str(exc)
            print(f"Blocked {group}. See summary.json.", file=sys.stderr)
            continue
        for profile in GROUPS[group]:
            planned[profile].append(group)
    record = output / "summary.json"
    write_json(record, summary)
    if not planned:
        return 1
    summary["build_exit"] = invoke(BUILD, env, output / "build.log")
    write_json(record, summary)
    if summary["build_exit"]:
        return 1
    sidecar = output / "identity.json"
    source = target / "debug" / "rustfs.exe.e2e.json"
    shutil.copyfile(source, sidecar)
    if before:
        env.update(cas_environment(before, json.loads(sidecar.read_text()), target, output, env))
    for profile, members in planned.items():
        check_history(members, env, blocked, "before " + profile)
        active = [group for group in members if group not in blocked]
        names = [name for group in active for name in GROUPS[group][profile]]
        if not names:
            continue
        print(f"Running {len(names)} tests in {profile}", flush=True)
        result = run_profile(profile, names, env, target, output)
        check_history(active, env, blocked, "after " + profile)
        for group in active:
            if group in blocked:
                result["history_error"] = blocked[group]
            elif group in PINS:
                _, version, digest = PINS[group]
                summary["historical_sha256"][version] = digest
        if not source.is_file() or source.read_bytes() != sidecar.read_bytes():
            result["error"] = "E2E build identity changed between invocations"
        result["passed"] = not any(result.get(k) for k in ("exit", "error", "failed", "missing", "unexpected", "history_error"))
        summary["profiles"][profile] = result
        write_json(record, summary)
    summary["passed"] = not blocked and all(p["passed"] for p in summary["profiles"].values())
    write_json(record, summary)
    return int(not summary["passed"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory outside the checkout")
    parser.add_argument("groups", nargs="+", choices=["all", *GROUPS])
    args = parser.parse_args()
    if sys.platform != "win32" or not Path(WRAPPER[1]).is_file():
        parser.error("run on native Windows from the RustFS checkout root")
    groups = list(GROUPS) if "all" in args.groups else list(dict.fromkeys(args.groups))
    try:
        return run(groups, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    sys.exit(main())
