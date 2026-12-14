"""Exercise the RustFS AWS KMS backend with an isolated IAM Identity Center session."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import tempfile
from threading import Thread
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

from .lib.s3_sigv4 import SigV4Client, require_status, sign_v4_headers
from .local_rustfs import local_rustfs

REGION = "us-east-1"
KEY = "fixture-kms-key"
ACCOUNT = "012345678901"
ROLE = "FixtureRole"
START_URL = "https://fixture.invalid/start"
SESSION = "kms-test"


@contextmanager
def aws_fixture(bearer):
    access = "ASIA" + secrets.token_hex(8).upper()
    secret, token = secrets.token_hex(20), secrets.token_hex(24)
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, value):
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/x-amz-json-1.1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlsplit(self.path)
            valid = (url.path == "/federation/credentials"
                     and parse_qs(url.query) == {"account_id": [ACCOUNT], "role_name": [ROLE]}
                     and self.headers.get("x-amz-sso_bearer_token") == bearer)
            calls.append(("GetRoleCredentials", valid))
            if not valid:
                return self.respond(403, {})
            self.respond(200, {"roleCredentials": {
                "accessKeyId": access, "secretAccessKey": secret, "sessionToken": token,
                "expiration": int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp() * 1000),
            }})

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            auth = self.headers.get("Authorization", "")
            signed = re.search(r"SignedHeaders=([a-z0-9;-]+)", auth)
            action = self.headers.get("X-Amz-Target", "").split(".")[-1]
            valid = False
            if self.path == "/" and signed:
                headers = {key: self.headers[key] for key in signed[1].split(";")}
                if all(value is not None for value in headers.values()):
                    expected = sign_v4_headers("POST", self.headers["Host"], "/", [], headers, access, secret,
                                               region=REGION, service="kms", payload_hash=hashlib.sha256(body).hexdigest(),
                                               amz_date_override=self.headers["X-Amz-Date"], session_token=token)
                    valid = (secrets.compare_digest(expected["authorization"], auth)
                             and self.headers.get("X-Amz-Security-Token") == token)
            payload = json.loads(body)
            if valid and action == "ListKeys" and isinstance(payload.get("Limit"), int) and 1 <= payload["Limit"] <= 1000:
                if payload["Limit"] == 1:
                    action = "ListKeys(health)"
                response = {"Keys": [], "Truncated": False}
            elif valid and action == "DescribeKey" and payload == {"KeyId": KEY}:
                response = {"KeyMetadata": {"KeyId": payload["KeyId"], "CreationDate": 1609459200, "Enabled": True,
                                            "KeyState": "Enabled", "KeyUsage": "ENCRYPT_DECRYPT"}}
            else:
                calls.append((action, False))
                return self.respond(403, {})
            calls.append((action, True))
            self.respond(200, response)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}", calls
        finally:
            server.shutdown()
            thread.join()


def check(binary, cached):
    with tempfile.TemporaryDirectory(prefix="kms-sso-") as directory:
        home = Path(directory)
        aws = home / ".aws"
        cache = aws / "sso/cache"
        cache.mkdir(parents=True)
        (aws / "config").write_text(
            f"[profile rustfs]\nsso_session = {SESSION}\nsso_account_id = {ACCOUNT}\nsso_role_name = {ROLE}\n"
            f"region = {REGION}\n\n[sso-session {SESSION}]\nsso_region = {REGION}\nsso_start_url = {START_URL}\n")
        bearer = secrets.token_hex(24)
        if cached:
            filename = hashlib.sha1(SESSION.encode()).hexdigest() + ".json"
            expiry = datetime.now(timezone.utc) + timedelta(hours=1)
            (cache / filename).write_text(json.dumps({"startUrl": START_URL, "region": REGION, "accessToken": bearer,
                                                       "expiresAt": expiry.strftime("%Y-%m-%dT%H:%M:%SZ")}))
        credentials = SimpleNamespace(access_key=secrets.token_hex(12), secret_key=secrets.token_hex(24))
        with aws_fixture(bearer) as (endpoint, calls):
            env = {
                "HOME": directory, "AWS_CONFIG_FILE": str(aws / "config"), "AWS_PROFILE": "rustfs",
                "AWS_SHARED_CREDENTIALS_FILE": str(aws / "credentials"), "AWS_EC2_METADATA_DISABLED": "true",
                "AWS_ENDPOINT_URL": endpoint, "AWS_ENDPOINT_URL_SSO": endpoint, "AWS_ENDPOINT_URL_SSO_OIDC": endpoint,
                "HTTP_PROXY": endpoint, "HTTPS_PROXY": endpoint, "NO_PROXY": "127.0.0.1,localhost",
                "RUSTFS_KMS_ENABLE": "true", "RUSTFS_KMS_BACKEND": "aws", "RUSTFS_KMS_AWS_REGION": REGION,
                "RUSTFS_KMS_AWS_ENDPOINT_URL": endpoint, "RUSTFS_KMS_DEFAULT_KEY_ID": KEY,
                "RUSTFS_KMS_ALLOW_INSECURE_DEV_DEFAULTS": "true", "RUSTFS_KMS_PROBE_INTERVAL_SECS": "0",
            }
            try:
                with local_rustfs(binary, credentials, home, env) as port:
                    if not cached:
                        raise AssertionError("RustFS became ready without an SSO token")
                    client = SigV4Client(f"http://127.0.0.1:{port}", credentials.access_key, credentials.secret_key)
                    response = client.request("GET", f"/rustfs/admin/v3/kms/keys/{KEY}")
                    require_status(response, 200, "Describe the fixture KMS key")
                    result = json.loads(response.body)
                    if result.get("success") is not True or result["key_metadata"]["key_id"] != KEY:
                        raise RuntimeError("DescribeKey did not return the fixture key")
            except RuntimeError as error:
                if cached or not re.fullmatch(r"RustFS exited during startup \([1-9]\d*\)", str(error)):
                    raise
                logs = [home / "server.log", *(home / "logs").glob("rustfs.log*")]
                if not any("kms" in line.lower() and any(word in line.lower() for word in ("fail", "error"))
                           for file in logs for line in file.read_text(errors="replace").splitlines()):
                    raise RuntimeError("Missing KMS startup refusal") from error
            required = {"GetRoleCredentials", "ListKeys(health)", "DescribeKey"}
            valid_calls = {action for action, valid in calls if valid}
            if (cached and not required <= valid_calls) or (not cached and calls) or not all(valid for _, valid in calls):
                raise RuntimeError(f"Unexpected AWS requests (cache present={cached}): {calls}")
            print(f"cache present={cached}: " + (", ".join(action for action, _ in calls) if calls else "startup refused; no AWS calls"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs-bin", required=True, type=Path)
    binary = parser.parse_args().rustfs_bin
    check(binary, cached=True)
    check(binary, cached=False)
