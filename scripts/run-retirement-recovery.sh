#!/usr/bin/env bash
# Run against a RustFS checkout containing both receipt and copy-back retirement.
set -euo pipefail
cd -- "${1:?Usage: run-retirement-recovery.sh RUSTFS_CHECKOUT}"
export NO_PROXY=localhost,127.0.0.1,::1 no_proxy=localhost,127.0.0.1,::1

# Separate selectors ensure a missing negative case cannot silently reduce coverage.
for test in \
    disk::local::test::retired_data_cleanup_keeps_receipt_until_payload_sync \
    set_disk::ops::multipart::tests::crash_consistency::post_commit_crash_preserves_uuid_child_after_restart \
    services::notification_sys::tests::copyback_retirement_requires_support_from_every_peer \
    set_disk::ops::object::transition_upload_integrity_tests::restore_cleanup_skips_shard_deletion_when_retirement_unsupported \
    set_disk::ops::object::transition_upload_integrity_tests::restore_cleanup_retires_copyback_on_degraded_local_set \
    set_disk::ops::object::heterogeneous_pool_put_tests::old_data_cleanup_receipt_reconciles_failed_put_cleanup_idempotently \
    set_disk::ops::object::heterogeneous_pool_put_tests::old_data_cleanup_receipt_noops_after_epoch_mismatch \
    set_disk::ops::multipart::tests::crash_consistency::post_commit_crash_reclaims_old_data_after_restart \
    set_disk::ops::object::transition_commit_failure_tests::failed_restore_cleanup_ignores_replaced_operation_id_with_same_identity \
    set_disk::ops::object::transition_commit_failure_tests::failed_restore_cleanup_does_not_overwrite_concurrent_unversioned_put \
    set_disk::ops::object::transition_upload_integrity_tests::restore_cleanup_reclaims_committed_copyback_data_dir \
    store::init::tests::failed_restore_copyback_reads_remote_bytes_after_restart \
    filemeta::inline_data::tests::restore_cleanup_detaches_only_the_expected_copyback \
    filemeta::inline_data::tests::restore_cleanup_clears_inline_copyback_payload_and_marker \
    filemeta::inline_data::tests::restore_cleanup_retire_copyback_rejects_missing_target_version; do
  cargo nextest run --locked -p rustfs-ecstore -p rustfs-filemeta --lib --features rustfs-ecstore/test-util \
    --no-tests fail --retries 0 -E "test(=$test)"
done
