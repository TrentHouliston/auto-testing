"""Use the same S3 compatibility checks for test nodes and their clients."""

import os


def selected_checks() -> tuple[str, ...]:
    value = os.environ.get("RUSTFS_S3_STRICT_CHECKS", "").strip()
    if not value:
        return ()
    checks = tuple(dict.fromkeys(name.strip() for name in value.split(",")))
    if set(checks) - {"region", "payload-sha256", "catalog-service", "paths"}:
        raise ValueError("Invalid RUSTFS_S3_STRICT_CHECKS entry")
    return checks


if __name__ == "__main__":
    print(",".join(selected_checks()))
