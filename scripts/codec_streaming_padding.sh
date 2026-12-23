#!/usr/bin/env bash
# rustfs/rustfs#10777: exercise full GET on a fresh 12+4 set.
set -euo pipefail

bin=${1:?Usage: codec_streaming_padding.sh /path/to/rustfs}
[[ -x "$bin" ]] || { echo "Expected an executable RustFS binary" >&2; exit 2; }
work=$(mktemp -d)
port=$((20000 + RANDOM))
url="http://127.0.0.1:$port"
export RUSTFS_ACCESS_KEY="codec$RANDOM$RANDOM"
RUSTFS_SECRET_KEY=$(openssl rand -hex 16)
export RUSTFS_SECRET_KEY
pid=
stop() {
    if [[ -n "$pid" ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
        pid=
    fi
}
trap 'stop; rm -rf "$work"' EXIT
trap 'exit 1' INT TERM

s3() {
    curl --noproxy '*' --silent --show-error --fail --max-time 30 --http1.1 \
        --aws-sigv4 aws:amz:us-east-1:s3 --user "$RUSTFS_ACCESS_KEY:$RUSTFS_SECRET_KEY" -H 'Expect:' "$@"
}
start() {
    env -i RUST_LOG=rustfs=info,rustfs_ecstore=debug PATH="$PATH" HOME="$work" RUSTFS_ACCESS_KEY="$RUSTFS_ACCESS_KEY" RUSTFS_SECRET_KEY="$RUSTFS_SECRET_KEY" \
        RUSTFS_GET_CODEC_STREAMING_ENABLE=true RUSTFS_OBJECT_LOCK_OPTIMIZATION_ENABLE=true \
        RUSTFS_GET_CODEC_STREAMING_BODY_COMPAT_CONFIRMED=true RUSTFS_GET_CODEC_STREAMING_HEADER_COMPAT_CONFIRMED=true \
        RUSTFS_GET_CODEC_STREAMING_ROLLOUT="$1" RUSTFS_GET_CODEC_STREAMING_ROLLOUT_PCT=100 \
        RUSTFS_STORAGE_CLASS_STANDARD=EC:4 RUSTFS_UNSAFE_BYPASS_DISK_CHECK=true \
        RUSTFS_CONSOLE_ENABLE=false "$bin" server --address "127.0.0.1:$port" \
        --console-address "127.0.0.1:$((port + 1))" "$work"/d{1..16} >"$work/server.log" 2>&1 &
    pid=$!
    for _ in {1..100}; do
        kill -0 "$pid" 2>/dev/null || break
        if s3 -o /dev/null "$url/" 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    echo "RustFS did not become ready (rollout $1)" >&2
    return 1
}

mkdir "$work"/d{1..16}
head -c 4194431 /dev/urandom >"$work/input"
object="$url/codec-padding/multiblock"
start off
s3 -X PUT "$url/codec-padding"
s3 -T "$work/input" "$object"
s3 -o "$work/body" "$object"
cmp "$work/input" "$work/body"
stop
marker="Created duplex pipe for object data transfer"
grep -Fq "$marker" "$work/server.log" || { echo "Legacy GET path was not observed" >&2; exit 1; }
start on
s3 -o "$work/body" "$object"
cmp "$work/input" "$work/body"
stop
if grep -Fq "$marker" "$work/server.log"; then
    echo "Streaming GET fell back to the legacy reader" >&2
    exit 1
fi
echo "Codec streaming GET matched all 4194431 bytes"
