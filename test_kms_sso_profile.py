import hashlib
import json
import secrets
import unittest

from scripts.kms_sso_profile import ACCOUNT, KEY, ROLE, aws_fixture
from scripts.lib.s3_sigv4 import SigV4Client


class SsoProfileTests(unittest.TestCase):
    def test_only_the_cached_token_can_obtain_credentials(self):
        with aws_fixture(secrets.token_hex(24)) as (endpoint, calls):
            client = SigV4Client(endpoint, "unused", "unused")
            response = client.request("GET", "/federation/credentials", sign=False,
                                      query={"account_id": ACCOUNT, "role_name": ROLE},
                                      headers={"x-amz-sso_bearer_token": "unrelated-token"})
            self.assertEqual(response.status, 403)
            self.assertEqual(calls, [("GetRoleCredentials", False)])

    def test_kms_checks_the_role_signature(self):
        bearer = secrets.token_hex(24)
        with aws_fixture(bearer) as (endpoint, calls):
            client = SigV4Client(endpoint, "unused", "unused")
            response = client.request("GET", "/federation/credentials", sign=False,
                                      query={"account_id": ACCOUNT, "role_name": ROLE},
                                      headers={"x-amz-sso_bearer_token": bearer})
            role = json.loads(response.body)["roleCredentials"]
            body = json.dumps({"KeyId": KEY}).encode()
            for secret, status in ((role["secretAccessKey"], 200), ("unrelated-secret", 403)):
                signer = SigV4Client(endpoint, role["accessKeyId"], secret, session_token=role["sessionToken"])
                result = signer.request("POST", "/", body=body, service="kms", headers={"X-Amz-Target": "TrentService.DescribeKey"},
                                        payload_hash=hashlib.sha256(body).hexdigest())
                self.assertEqual(result.status, status)
            self.assertEqual(calls, [("GetRoleCredentials", True), ("DescribeKey", True), ("DescribeKey", False)])
