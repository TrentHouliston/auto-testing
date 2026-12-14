"""Prepare an isolated copy of the pinned RustFS codec for a read-only fixture probe."""

from argparse import ArgumentParser
from pathlib import Path
import re
import subprocess

from .expansion_gate import sha256, write_json
from .prepare_tier_intent_reader import git

EXAMPLE = Path("crates/ecstore/examples/legacy-origin-proof.rs")
POOLS = Path("crates/ecstore/src/core/pools.rs")
CODEC = POOLS.with_name("pool_meta_recovery_codec.rs")

# Only the private decoder and its native generation check need a bridge.
# Leave all mutation paths and the checkout under test untouched.
BRIDGE = """
impl PoolMeta {
    #[doc(hidden)]
    pub async fn read_legacy_origin_snapshot(
        first: &[bytes::Bytes], second: &[bytes::Bytes],
    ) -> Option<Self> {
        async fn complete_set(heads: &[bytes::Bytes]) -> Option<bytes::Bytes> {
            use pool_meta_recovery_codec::{decode_inline_pool_meta_replicas, parse_inline_info};
            // The recovery codec can reconstruct a majority while ignoring a
            // non-reconstructable minority. This proof requires every head.
            let mut generation = None;
            for raw in heads {
                let mut info = parse_inline_info(raw).ok()?;
                info.erasure.index = 0;
                info.data = None;
                if generation.as_ref().is_some_and(|first| first != &info) {
                    return None;
                }
                generation = Some(info);
            }
            let mut payloads = decode_inline_pool_meta_replicas(heads).await.ok()?;
            if payloads.len() != 1 {
                return None;
            }
            payloads.pop()
        }
        let payload = complete_set(first).await?;
        if payload != complete_set(second).await? {
            return None;
        }
        match decode_pool_meta_replica(payload.to_vec()) {
            PoolMetaReplica::Valid { raw, canonical, meta, committed: true, previous: None, .. }
                if raw == canonical && matches!(meta.version, POOL_META_VERSION | POOL_META_GENERATION_VERSION) => Some(meta),
            _ => None,
        }
    }
}
"""


def main(argv=None):
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--rustfs", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        source = args.rustfs.resolve(strict=True)
        head = git(source, "rev-parse", "HEAD")
        root = Path(git(source, "rev-parse", "--show-toplevel")).resolve(strict=True)
        dirty = git(source, "status", "--porcelain", "--untracked-files=no")
        if source != root or not re.fullmatch(r"[0-9a-f]{40}", args.commit) or args.commit != head or dirty:
            raise ValueError("Reader dependencies require the clean, exact RustFS codec checkout")
        output = args.output.resolve()
        if output.is_relative_to(source):
            raise ValueError("Choose a new output directory outside the input checkout")
        inputs = {name: sha256(source / name) for name in ("Cargo.toml", "Cargo.lock", POOLS, CODEC)}
        output.mkdir(parents=True, exist_ok=False)
        git(output, "init", "--quiet")
        git(output, "fetch", "--quiet", "--depth=1", "--no-tags", str(source), "HEAD")
        if git(output, "rev-parse", "FETCH_HEAD") != head:
            raise ValueError("Source HEAD changed while preparing the codec checkout")
        git(output, "checkout", "--quiet", "--detach", head)
        if inputs != {name: sha256(output / name) for name in inputs}:
            raise ValueError("Disposable checkout differs from the source workspace")

        tools = Path(__file__).with_name("tools")
        test_path = EXAMPLE.parent / "legacy_origin_proof" / "tests.rs"
        (output / test_path.parent).mkdir()
        for src, dst in (("legacy_origin_proof.rs", EXAMPLE), ("legacy_origin_proof/tests.rs", test_path)):
            with (output / dst).open("xb") as example:
                example.write((tools / src).read_bytes())
        with (output / EXAMPLE.with_suffix(".commit")).open("x", encoding="ascii") as revision:
            revision.write(head)
        with (output / POOLS).open("a", encoding="utf-8") as pools:
            pools.write(BRIDGE)
        write_json(output / "source.json", {
            "codecCommit": head,
            "codecLockSha256": inputs["Cargo.lock"],
            "workspaceManifestSha256": inputs["Cargo.toml"],
            "readerSourceSha256": sha256(output / EXAMPLE),
            "readerExample": str(EXAMPLE),
            "readerTestsSha256": sha256(output / test_path),
            "readerPoolsSha256": sha256(output / POOLS),
            "buildCommands": [["cargo", "build", "--locked", "-p", "rustfs-ecstore", "--example", EXAMPLE.stem]],
            "testCommands": [["cargo", "test", "--locked", "-p", "rustfs-ecstore", "--example", EXAMPLE.stem]],
            "built": False,
        })
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
