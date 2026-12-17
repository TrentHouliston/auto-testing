"""Read disposable legacy fixture media and model a receiver-assigned version ID."""

from datetime import datetime, timezone
from itertools import islice
from struct import pack
from urllib.parse import parse_qsl
from uuid import UUID

import msgpack
import xxhash

from scripts.validation_pool.expansion_gate import require

INTERNAL = ("x-rustfs-internal-", "x-minio-internal-")
LEDGER_SUFFIX = "replication-target-version-"


def object_versions(path):
    data = path.read_bytes()
    require(data[:4] == b"XL2 " and data[8] == 0xC6, "Expected an indexed XL2 fixture record")
    length = int.from_bytes(data[9:13], "big")
    body = data[13:13 + length]
    trailer = data[13 + length:]
    require(trailer[:1] == b"\xce", "Expected an XL2 checksum")
    require(xxhash.xxh64_intdigest(body) & 0xFFFFFFFF == int.from_bytes(trailer[1:5], "big"), "Corrupt XL2 fixture")
    reader = msgpack.Unpacker(raw=False, strict_map_key=False)
    reader.feed(body)
    header_version, meta_version, count = tuple(islice(reader, 3))
    entries = [(next(reader), msgpack.unpackb(next(reader), raw=False, strict_map_key=False)) for _ in range(count)]
    require(reader.tell() == len(body), "Unexpected trailing metadata")
    return (data[:8], header_version, meta_version), entries, trailer[5:]


def write_fixture(path, header, entries, inline):
    envelope, header_version, meta_version = header
    require(not inline or inline in (b"\x01\x80", b"\x01\xc0"), "Fixture must have no inline payload")
    objects = [part for tag, entry in entries for part in (tag, packed(entry))]
    payload = b"".join(map(packed, (header_version, meta_version, len(entries), *objects)))
    path.write_bytes(envelope + b"\xc6" + pack(">I", len(payload)) + payload
                     + b"\xce" + pack(">I", xxhash.xxh64_intdigest(payload) & 0xFFFFFFFF) + inline)


def packed(value):
    return msgpack.packb(value, use_bin_type=True)


def timestamp(nanos):
    seconds, fraction = divmod(nanos, 1_000_000_000)
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{fraction:09d}Z"


def stored_object(path, version):
    _, entries, _ = object_versions(path)
    identity = UUID(version).bytes
    records = [entry["V2Obj"] for _, entry in entries if entry.get("V2Obj") and entry["V2Obj"]["ID"] == identity]
    require(len(records) == 1, "Expected one exact stored version")
    return records[0]


def snapshot(path, bucket, version):
    obj = stored_object(path, version)
    metadata = {key: value for key, value in (obj["MetaUsr"] or {}).items()
                if not key.lower().startswith(INTERNAL) and key.lower() not in ("x-amz-replication-status", "expires")}
    tag_header = metadata.pop("X-Amz-Tagging", "")
    etag = metadata.pop("etag")
    if metadata.get("x-amz-storage-class") == "STANDARD":
        del metadata["x-amz-storage-class"]
    return dict(bucket=bucket, version_id=version, data_dir=str(UUID(bytes=obj["DDir"])), etag=etag,
                object_mtime=timestamp(obj["MTime"]), user_metadata=metadata,
                tags=[{"key": key, "value": value} for key, value in parse_qsl(tag_header, keep_blank_values=True)])


def bucket_generation(binary, image, roots, bucket, export, run):
    # The inspector is the candidate binary and needs the same pinned userspace as the server.
    isolated_output = export.parent / "bucket-exports"
    isolated_output.mkdir(exist_ok=True)
    mounts = ["--mount", f"type=bind,source={binary.resolve()},target=/opt/rustfs,readonly",
              "--mount", f"type=bind,source={isolated_output.resolve()},target=/out"]
    paths = []
    for index, root in enumerate(roots):
        container_path = f"/drive{index}"
        mounts.extend(("--mount", f"type=bind,source={root.resolve()},target={container_path},readonly"))
        paths.extend(("--path", container_path))
    run("docker", "run", "--rm", "--pull=never", "--network", "none", *mounts, "--entrypoint", "/opt/rustfs", image,
        "inspect", "bucket-meta", "--bucket", bucket, *paths, "--raw", "--out", "/out/" + export.name)
    metadata = msgpack.unpackb((isolated_output / export.name / ".metadata.bin").read_bytes()[4:], raw=False)
    value = UUID(bytes=metadata["BucketIncarnationID"])
    require(value.int, "A current bucket incarnation is required")
    return str(value)


def assign_target_version(source_paths, target_paths, arn, source_version, target_version):
    """Model a ledger-backed mapping on stopped, external-payload fixtures only."""
    original = UUID(source_version).bytes
    mapped = UUID(target_version).bytes
    for path in source_paths:
        header, entries, inline = object_versions(path)
        require(len(entries) == 1 and entries[0][1]["V2Obj"]["ID"] == original, "Unexpected mapped fixture source history")
        obj = entries[0][1]["V2Obj"]
        system = obj["MetaSys"] or {}
        for prefix in INTERNAL:
            system[prefix + LEDGER_SUFFIX + arn] = target_version.encode("ascii")
        obj["MetaSys"] = system
        write_fixture(path, header, entries, inline)
    for path in target_paths:
        header, entries, inline = object_versions(path)
        require(len(entries) == 1 and entries[0][1]["V2Obj"]["ID"] == original, "Unexpected mapped fixture target history")
        version_header, body = entries[0]
        require(version_header.count(original) == 1, "Version header has no unique original ID")
        body["V2Obj"]["ID"] = mapped
        write_fixture(path, header, [(version_header.replace(original, mapped, 1), body)], inline)
