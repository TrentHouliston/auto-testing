"""Check the oracles for rustfs/rustfs#10307 without starting a server."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

from scripts import heal_delete_residue_upgrade as case
from scripts.lib.s3_sigv4 import CaseFailed, Response


def reply(status=200, body=b"", headers=None):
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    return Response(status, "", headers or {}, [], body, 0.0)


class DeleteResidueUpgradeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.metadata = Path(tmp.name)
        self.bucket = "legacy-inspect-versioned"
        self.sidecar = self.metadata / self.bucket / ".bucket-incarnation" / "xl.meta"
        self.identity = str(uuid4())
        common = {"complete": True, "incarnation": self.identity, "bucket": self.bucket}
        self.inspect = {**common, "object": "seed.bin", "pool": 0, "set": 0,
                        "reason": "no_legacy_residue", "transactions": [], "reclaimed": 0}
        self.page = {**common, "sourceStatus": "scanned", "incompleteSources": 0, "nextCursor": None,
                     "candidates": [], "source": {"pool": 0, "set": 0, "drive": 0}}
        self.version = str(uuid4())
        self.seed = reply(body=case.payload(self.bucket), headers={"x-amz-version-id": self.version})
        self.config = reply(body=case.VERSIONING)
        self.refused = reply(412, {"Code": "PreconditionFailed"})
        self.client = Mock()

    def persist(self):
        self.sidecar.parent.mkdir(parents=True)
        self.sidecar.touch()

    def verify(self, first="inspect", previous=None):
        return case.verify_bucket(self.client, self.metadata, self.bucket, first, self.version, previous)

    def test_independent_first_requests(self):
        self.assertEqual(len(case.BUCKETS), 4)
        self.assertEqual(set(case.BUCKETS.values()), {(op, versioned)
                                                     for op in ("list", "inspect") for versioned in (False, True)})
        for operation, suffix in [("list", ""), ("inspect", "/inspect")]:
            with self.subTest(first=operation):
                self.client.reset_mock()
                self.client.request.return_value = reply(500)
                with self.assertRaisesRegex(CaseFailed, f"{operation}.*500"):
                    self.verify(operation)
                self.client.request.assert_called_once()
                self.assertEqual(self.client.request.call_args.args, ("GET", case.BASE + suffix))

    def test_first_request_must_persist_before_the_other_can_help(self):
        self.client.request.return_value = reply(body=self.inspect)
        with self.assertRaisesRegex(CaseFailed, "first inspect did not persist"):
            self.verify()
        self.client.request.assert_called_once()

    def test_existing_sidecar_cannot_mask_regression(self):
        self.persist()
        with self.assertRaisesRegex(CaseFailed, "already initialized"):
            self.verify()
        self.client.request.assert_not_called()

    def test_clean_report_and_identity_are_required(self):
        for change in ({"incarnation": str(UUID(int=0))}, {"incarnation": "invalid"}, {"bucket": "other"},
                       {"complete": False}, {"reason": "incomplete"}, {"fingerprint": "a" * 64}):
            with self.subTest(change=change):
                self.client.request.return_value = reply(body={**self.inspect, **change})
                with self.assertRaises(CaseFailed):
                    case.read_incarnation(self.client, self.bucket, "inspect")

    def test_discard_must_fail_closed(self):
        def requests():
            self.persist()
            yield reply(body=self.inspect)
            yield reply(body=self.page)
            yield reply(200)

        self.client.request.side_effect = requests()
        with self.assertRaisesRegex(CaseFailed, "discard.*412"):
            self.verify()
        call = self.client.request.call_args
        self.assertEqual(call.args, ("POST", case.BASE + "/discard"))
        self.assertEqual(json.loads(call.kwargs["body"]), {**case.target(self.bucket), "expectedFingerprint": "0" * 64})

    def test_upgrade_and_restart(self):
        def requests():
            self.persist()
            yield from [reply(body=self.inspect), reply(body=self.page), self.refused, self.seed, self.config]
            yield from [reply(body=self.inspect), reply(body=self.page), self.seed, self.config]

        self.client.request.side_effect = requests()
        self.assertEqual(self.verify(), self.identity)
        self.assertEqual(self.verify(previous=self.identity), self.identity)
        self.assertEqual(self.client.request.call_count, 9)

    def test_incarnation_must_agree_across_endpoints_and_restart(self):
        self.persist()
        self.client.request.side_effect = [reply(body=self.inspect), reply(body=self.page),
                                           reply(body={**self.inspect, "incarnation": str(uuid4())})]
        with self.assertRaisesRegex(CaseFailed, "changed across restart"):
            self.verify(previous=str(uuid4()))
        with self.assertRaisesRegex(CaseFailed, "different incarnations"):
            self.verify(first="list", previous=self.identity)

    def test_object_and_versioning_must_survive(self):
        for replies, reason in (([reply(body=b"other")], "bytes"), ([reply(body=self.seed.body)], "version ID"),
                                ([self.seed, reply(body=b"<VersioningConfiguration/>")], "versioning state")):
            with self.subTest(reason=reason):
                self.client.request.side_effect = replies
                with self.assertRaisesRegex(CaseFailed, reason):
                    case.check_object(self.client, self.bucket, self.version)

    def test_wrong_fixture_binary(self):
        with patch.object(case.subprocess, "run", return_value=Mock(stdout="rustfs 1.0.7\n")):
            with self.assertRaisesRegex(CaseFailed, "beta.7"):
                case.run(Path("wrong-version"), Path("candidate"))


if __name__ == "__main__":
    unittest.main()
