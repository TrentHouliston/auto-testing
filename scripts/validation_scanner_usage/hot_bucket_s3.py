"""S3 fixture for the first completed traversal of a continuously growing bucket."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import secrets
from threading import Event

from .client import Client, ProbeError, integer


def _s3_client(endpoint, region, workers, environment=None):
    # Use exactly the same endpoint and explicit credentials as the Admin reads.
    auth = Client([endpoint], [], None, region=region, environment=environment)
    try:
        import boto3
        from botocore.config import Config
    except ImportError:
        raise ProbeError("The hot bucket fixture requires boto3>=1.36,<2", "BLOCKED") from None
    try:
        return boto3.client(
            "s3", endpoint_url=auth.endpoints[0], region_name=region,
            aws_access_key_id=auth.access, aws_secret_access_key=auth.secret, aws_session_token=auth.session,
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, proxies={},
                          connect_timeout=5, read_timeout=30, max_pool_connections=workers,
                          retries={"total_max_attempts": 1}, request_checksum_calculation="when_required"),
        )
    except Exception:
        raise ProbeError("Could not configure the hot bucket S3 client", "BLOCKED") from None


class HotBucketStore:
    """Keep this instance across server restarts. Never adopt an existing bucket."""

    def __init__(self, endpoint, region, workers, directory, environment=None):
        if not integer(workers) or workers < 1:
            raise ValueError("workers must be a positive integer")
        self.environment = environment
        self.s3 = _s3_client(endpoint, region, workers, self.environment)
        self.region, self.workers = region, workers
        self.prefix = "usage-10810-" + secrets.token_hex(12)
        self.hot, self.cold = self.prefix + "-hot", self.prefix + "-cold"
        self.owned, self.unconfirmed = set(), set()
        self.manifest = Path(directory) / "owned-buckets.json"
        self.seed_count = None
        self.appended = 0

    def reconnect(self, endpoint):
        """The same local server data may be remounted on a new loopback port."""
        previous = self.s3
        self.s3 = _s3_client(endpoint, self.region, self.workers, self.environment)
        previous.close()

    def _persist(self):
        data = {"prefix": self.prefix, "buckets": sorted(self.owned),
                "unconfirmed_creates": sorted(self.unconfirmed)}
        tmp = self.manifest.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.manifest)

    def _call(self, operation, bucket, **kwargs):
        if operation != "create_bucket" and bucket not in self.owned:
            raise ProbeError("Refusing access to an unowned bucket")
        try:
            response = getattr(self.s3, operation)(Bucket=bucket, **kwargs)
        except Exception as exc:
            # SDK exceptions may contain signed requests or server-provided text.
            response = getattr(exc, "response", None)
            metadata = response.get("ResponseMetadata") if isinstance(response, dict) else None
            status = metadata.get("HTTPStatusCode") if isinstance(metadata, dict) else None
            if integer(status):
                verdict = "BLOCKED" if status in (401, 403) else "FAIL"
                raise ProbeError(f"S3 {operation} returned HTTP {status}", verdict) from None
            raise ProbeError(f"S3 {operation} failed ({type(exc).__name__})") from None
        if not isinstance(response, dict):
            raise ProbeError(f"Invalid S3 {operation} response")
        return response

    def create(self):
        self.manifest.parent.mkdir(parents=True, exist_ok=True)
        self.manifest.touch(exist_ok=False)
        options = {} if self.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": self.region}}
        for bucket in (self.hot, self.cold):
            self.unconfirmed.add(bucket)
            self._persist()
            result = self._call("create_bucket", bucket, **options)
            metadata = result.get("ResponseMetadata")
            status = metadata.get("HTTPStatusCode") if isinstance(metadata, dict) else None
            if not integer(status) or not 200 <= status < 300:
                raise ProbeError("S3 CreateBucket did not confirm ownership")
            self.owned.add(bucket)
            self.unconfirmed.remove(bucket)
            self._persist()

    def _key(self, phase, index):
        # The fixed-width shard and key keep the expected ListObjectsV2 order
        # computable in constant space. Append in the last existing directory
        # so a PUT never creates a new top-level prefix during a sweep.
        shard = (self.seed_count - 1 if phase == "writes" else index) // 1024
        return f"{self.prefix}/{shard:012d}/{phase}-{index:016d}"

    def seed(self, count, size):
        if self.seed_count is not None or not integer(count) or count < 1 or not integer(size):
            raise ValueError("Expected one seed with a positive count and a nonnegative object size")
        self.seed_count = count
        body = b"x" * size
        self._call("put_object", self.cold, Key=self._key("seed", 0), Body=body)
        stop = Event()

        def lane(start):
            for index in range(start, count, self.workers):
                if stop.is_set():
                    break
                self._call("put_object", self.hot, Key=self._key("seed", index), Body=body)

        # One future per worker. An eager map over the full range retains a
        # future per object and can exhaust memory before the first sweep.
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            try:
                futures = [pool.submit(lane, i) for i in range(min(count, self.workers))]
                for result in as_completed(futures):
                    result.result()
            finally:
                stop.set()

    def append(self, index, size):
        if self.seed_count is None or not integer(index) or index != self.appended or not integer(size):
            raise ValueError("Append indexes must start at zero and advance by one after seeding")
        self._call("put_object", self.hot, Key=self._key("writes", index), Body=b"x" * size)
        self.appended += 1

    def _page(self, bucket, **kwargs):
        page = self._call("list_objects_v2", bucket, MaxKeys=1000, **kwargs)
        rows = page.get("Contents", [])
        if (type(page.get("IsTruncated")) is not bool or not isinstance(rows, list) or len(rows) > 1000
                or (page["IsTruncated"] and not rows)
                or any(not isinstance(row, dict) or not isinstance(row.get("Key"), str)
                       or not integer(row.get("Size")) for row in rows)):
            raise ProbeError("Malformed S3 inventory page", "FAIL")
        return rows, page

    def _verify_bucket(self, bucket, count, appended, size):
        offset, continuation = 0, {}
        while True:
            rows, page = self._page(bucket, **continuation)
            for row in rows:
                expected = self._key("seed", offset) if offset < count else self._key("writes", offset - count)
                if offset >= count + appended or row["Key"] != expected or row["Size"] != size:
                    raise ProbeError(f"S3 inventory mismatch for {bucket} at offset {offset}", "FAIL")
                offset += 1
            if not page["IsTruncated"]:
                break
            token = page.get("NextContinuationToken")
            if not isinstance(token, str) or not token or token == continuation.get("ContinuationToken"):
                raise ProbeError("S3 listing repeated or omitted its continuation", "FAIL")
            continuation = {"ContinuationToken": token}
        if offset != count + appended:
            raise ProbeError(f"Incomplete S3 inventory for {bucket}, got {offset} of {count + appended}", "FAIL")
        return {"count": offset, "size": offset * size}

    def verify(self, count, appended, size):
        if self.seed_count is None or not all(integer(n) for n in (count, appended, size)):
            raise ValueError("Invalid expected S3 inventory")
        return {"hot": self._verify_bucket(self.hot, count, appended, size),
                "cold": self._verify_bucket(self.cold, 1, 0, size)}

    def _remove(self, bucket):
        # Drain the first page each time. A continuation can be invalidated
        # by deleting its anchor. Leave unrelated keys untouched.
        previous = ""
        while True:
            rows, _ = self._page(bucket, Prefix=self.prefix + "/")
            if not rows:
                break
            for row in rows:
                if not row["Key"].startswith(self.prefix + "/") or row["Key"] <= previous:
                    raise ProbeError("Cleanup encountered a foreign key or made no progress")
                previous = row["Key"]
            objects = [{"Key": row["Key"]} for row in rows]
            result = self._call("delete_objects", bucket, Delete={"Objects": objects, "Quiet": True})
            if result.get("Errors"):
                raise ProbeError("S3 DeleteObjects reported per-key failures")
        self._call("delete_bucket", bucket)
        self.owned.remove(bucket)
        self._persist()

    def cleanup(self):
        failures = [f"Unconfirmed CreateBucket for {bucket}" for bucket in sorted(self.unconfirmed)]
        for bucket in sorted(self.owned):
            try:
                self._remove(bucket)
            except (ProbeError, OSError) as exc:
                failures.append(f"{bucket} ({exc})")
        if failures:
            raise ProbeError("S3 cleanup failed for " + ", ".join(failures), cleanup_status="FAIL")
