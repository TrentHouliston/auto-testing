#!/usr/bin/env bash
# Run each native guard separately so a renamed or missing test fails the case.
set -euo pipefail
cd -- "${1:?Usage: run-control-pool-leaf-swap.sh RUSTFS_CHECKOUT}"
export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1
for test in read_version_stream_signed_handshake_and_shutdown \
            read_version_stream_control_pool_redials_after_leaf_swap; do
  cargo nextest run --locked -p rustfs --lib --no-tests fail --retries 0 --stress-count 12 \
    -E "test(=server::http::tests::$test)"
done
