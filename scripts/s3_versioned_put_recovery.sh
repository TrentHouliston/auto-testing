#!/usr/bin/env bash
# rustfs/rustfs#10820: repair a single-drive key after truncating xl.meta.
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: $0 <local Linux RustFS candidate image>" >&2
  exit 2
fi

image=$(docker image inspect "$1" --format '{{.Id}}')
access=recovery-fixture
secret=$(openssl rand -hex 24)
work=$(mktemp -d "${TMPDIR:-/tmp}/rustfs-put-recovery.XXXXXXXX")
cleanup() {
  if [[ -n ${container:-} ]]; then
    docker rm -fv "$container" >/dev/null || return 1
  fi
  rm -rf "$work"
}
container=''
trap cleanup EXIT
mkdir "$work/data" "$work/logs"
container=$(docker run --pull never --detach --user "$(id -u):$(id -g)" \
  -p 127.0.0.1::9000 -v "$work/data:/data" -v "$work/logs:/logs" \
  -e RUSTFS_ACCESS_KEY="$access" -e RUSTFS_SECRET_KEY="$secret" \
  -e RUSTFS_CONSOLE_ENABLE=false -e RUSTFS_CHECK_UPDATE=false "$image" /data)
endpoint="http://$(docker port "$container" 9000/tcp)"
fail() {
  echo "$*" >&2
  exit 1
}
deadline=$((SECONDS + 90))
until curl --noproxy '*' -fs --max-time 2 "$endpoint/health/ready" >/dev/null; do
  (( SECONDS < deadline )) || fail "RustFS did not become ready"
  sleep 1
done

expect_status() {
  local expected=$1 actual
  shift
  actual=$(curl --noproxy '*' -sS --max-time 30 --aws-sigv4 aws:amz:us-east-1:s3 \
    --user "$access:$secret" -D "$work/headers" -o "$work/body" -w '%{http_code}' "$@")
  [[ $actual == "$expected" ]] || fail "Expected HTTP $expected, got $actual for $*"
}

version_id() {
  awk 'tolower($1) == "x-amz-version-id:" {sub(/\r$/, "", $2); print $2}' "$work/headers"
}

bucket=versioned-put-recovery
url="$endpoint/$bucket/key"
expect_status 200 -X PUT "$endpoint/$bucket"
versioning='<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>'
checksum=$(printf %s "$versioning" | openssl dgst -md5 -binary | openssl base64 -A)
expect_status 200 -X PUT -H "Content-MD5: $checksum" --data-binary "$versioning" "$endpoint/$bucket?versioning"
openssl rand -out "$work/original" 50000
openssl rand -out "$work/replacement" 50000
expect_status 200 -T "$work/original" "$url"
old=$(version_id)
[[ -n $old && $old != null ]] || fail "Missing initial version ID"
expect_status 200 "$url"
cmp "$work/original" "$work/body"

meta="$work/data/$bucket/key/xl.meta"
[[ -s $meta && ! -L $meta ]] || fail "Expected nonempty xl.meta"
: > "$meta"
sleep 3
expect_status 500 "$url"
grep -q '<Code>InternalError</Code>' "$work/body" || fail "Unexpected S3 read error"
expect_status 200 -T "$work/replacement" "$url"
new=$(version_id)
[[ -n $new && $new != null && $new != "$old" ]] || fail "Expected a fresh version ID"
[[ -s $meta ]] || fail "Metadata was not restored"
for target in "$url" "$url?versionId=$new"; do
  expect_status 200 "$target"
  cmp "$work/replacement" "$work/body"
done
echo "PASS: recovered versioned PUT after empty single-drive xl.meta"
