"""Check SigV2 DeleteObjects against the object uploaded by S3C-1002."""

import base64
import hashlib
import os
from pathlib import Path
import sys

if __package__:
    from .lib.s3_sigv4 import CaseFailed, Response, SigV4Client, require_error, require_status, xml_find_all, xml_find_text
else:
    from lib.s3_sigv4 import CaseFailed, Response, SigV4Client, require_error, require_status, xml_find_all, xml_find_text


def delete(client: SigV4Client, bucket: str, *, with_md5: bool) -> Response:
    from botocore.auth import HmacV1Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    target = f"/{bucket}?delete"
    body = b"<Delete><Object><Key>f</Key></Object></Delete>"
    headers = {"Content-Type": "application/xml"}
    if with_md5:
        headers["Content-MD5"] = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode("ascii")
    request = AWSRequest(method="POST", url=client.endpoint + target, headers=headers, data=body)
    HmacV1Auth(Credentials(client.access_key, client.secret_key)).add_auth(request)
    return client.raw_request_path("POST", target, headers=dict(request.headers), body=body)


def check(client: SigV4Client, bucket: str, expected: bytes) -> None:
    rejected = delete(client, bucket, with_md5=False)
    require_error(rejected, 400, ["MissingContentMD5"], "SigV2 delete without MD5")
    path = f"/{bucket}/f"
    stored = client.request("GET", path)
    require_status(stored, 200, "read after rejected delete")
    if stored.body != expected:
        raise CaseFailed("rejected SigV2 delete changed the original bytes")

    retry = delete(client, bucket, with_md5=True)
    require_status(retry, 200, "SigV2 delete with MD5")
    result = retry.xml()
    deleted = [xml_find_text(item, "Key") for item in xml_find_all(result, "Deleted")]
    if xml_find_all(result, "Error") or deleted != ["f"]:
        raise CaseFailed("SigV2 retry did not delete exactly the uploaded key")
    require_error(client.request("GET", path), 404, ["NoSuchKey"], "read after successful delete")


if __name__ == "__main__":
    endpoint, region, bucket, source = sys.argv[1:]
    client = SigV4Client(endpoint, os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"], region)
    try:
        check(client, bucket, Path(source).read_bytes())
    except CaseFailed as exc:
        sys.exit(str(exc))
