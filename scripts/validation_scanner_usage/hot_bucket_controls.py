"""Run #10810 on an old server, a candidate and a response mutant on that candidate."""

import argparse
from contextlib import nullcontext
import json
from pathlib import Path
from unittest.mock import patch

from . import hot_bucket as probe


def drop_on_reset(account):
    """Reintroduce only the lost estimate on a later, smaller partial sample."""
    changes = 0
    for row in account["buckets"]:
        progress = row.get("scan_progress") or {}
        estimate = row.get("observed_usage")
        if (estimate and row.get("initial_scan") is True and progress.get("partial") is True
                and probe.integer(progress.get("objects")) and progress["objects"] < estimate["objects"]
                and probe.integer(progress.get("updated_at")) and progress["updated_at"] >= estimate["completed_at"]):
            del row["observed_usage"]
            changes += 1
    return changes


def accepted(phase, code, result):
    # A crash, unrelated failure or missing post-write measurement never kills a mutant.
    if (result.get("cleanup") != "PASS" or not result.get("quiet_certificate")
            or not result.get("smaller_live_progress") or result.get("distinct_cycles", 0) < 2):
        return False
    mismatch = result.get("first_mismatch")
    if phase == "candidate":
        return code == 0 and result["verdict"] == "PASS" and mismatch is None
    if not (code == 1 and result["verdict"] == "FAIL" and result.get("reason") == probe.LOST_OBSERVATION
            and mismatch and mismatch["account_estimate"] is None):
        return False
    return phase == "baseline" or (phase == "mutant" and mismatch == result["smaller_live_progress"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args(argv)
    args.results.mkdir(parents=True, exist_ok=False, mode=0o700)
    original = probe.Client.admin
    mutations = 0

    def mutate(client, path):
        nonlocal mutations
        response = original(client, path)
        if path == probe.ACCOUNT:
            mutations += drop_on_reset(response)
        return response

    phases = {}
    for phase, binary in (("baseline", args.baseline), ("candidate", args.candidate), ("mutant", args.candidate)):
        directory = args.results / phase
        with patch.object(probe.Client, "admin", mutate) if phase == "mutant" else nullcontext():
            code = probe.main(["smoke", "--binary", str(binary), "--require-reset", "--results", str(directory)])
        report = json.loads((directory / "result.json").read_text())
        ok = accepted(phase, code, report)
        if phase == "mutant":
            ok = ok and mutations > 0 and report["binary_sha256"] == phases["candidate"]["binary_sha256"]
        phases[phase] = {"accepted": ok, "verdict": report["verdict"], "binary_sha256": report["binary_sha256"],
                         "response_mutations": mutations}
        (args.results / "controls.json").write_text(json.dumps(phases, indent=2) + "\n")
        if not ok:
            print(f"Unexpected {phase} outcome. Inspect {directory / 'result.json'}")
            return 1
    print("Verified #10810 baseline failure, candidate success and response-mutant failure")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
