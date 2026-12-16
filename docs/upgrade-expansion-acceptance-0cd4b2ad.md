# RustFS 1.0.0-beta.11 upgrade and pool expansion acceptance

**Passed on December 16, 2026.** RustFS [`0cd4b2ad`](https://github.com/rustfs/rustfs/commit/0cd4b2ad2993f3c3f415fc55201c1d46bc7450f0) passed three consecutive rounds on native NixOS 24.11. This result covers the Linux x86-64 binary below and the two tested pool layouts. A different binary or layout needs its own validation.

## What ran

Each round used two fresh clusters in sequence. Both started on `1.0.0-beta.11` with four nodes and two drives per node in one eight-drive erasure set with four parity shards. Each data drive held 5 GiB and each system drive held 40 GiB.

Each deployment used one upgrade method and **both** expansion methods on the same cluster.

1. Seed data and exercise IAM access and denial rules on the baseline. Upgrade the original pool, then verify data, permissions and service health before adding capacity.
2. Add the second pool while the original pool stays online. Rebalance during concurrent writes. Start decommissioning, cancel it, clear the canceled state, resume and verify that all data has migrated back.
3. Reset the second pool, stop the cluster, configure both pools and restart. Verify recovery, repeat the expansion checks and run fault injection before the final decommission.

Added pool sizes use nodes × drives per node. Migration counts include each object moved back to the original pool during that decommission.

| Round | Upgrade | Added pool | Stages passed | Hot migrations | Cold migrations | Service journals |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 1 | Rolling | 4 × 2 | 28/28 | 710 | 953 | 9/9 |
| 1 | Rolling | 4 × 4 | 28/28 | 792 | 1,103 | 9/9 |
| 2 | Cold | 4 × 2 | 28/28 | 707 | 980 | 9/9 |
| 2 | Cold | 4 × 4 | 28/28 | 810 | 1,107 | 9/9 |
| 3 | Rolling | 4 × 2 | 28/28 | 667 | 940 | 9/9 |
| 3 | Rolling | 4 × 4 | 28/28 | 809 | 1,100 | 9/9 |

All 168 stages passed. The independent review checked 210 required reports and 54 complete service journals. Cleanup checks found no remaining test instances or disks after each deployment.

## Data integrity and regressions

- Each cluster started with 183 tagged objects across seven content types, totaling 8,589,946,880 bytes. The live inventory included 184 objects with the IAM probe. The verifier compared SHA-256, size, content type and tags after the upgrade, after each expansion and after each decommission. All 5,490 comparisons matched.
- After a delete marker and a successful rewrite, all four original nodes and all eight nodes after each expansion agreed on the latest version. See [RustFS #10332](https://github.com/rustfs/rustfs/pull/10332).
- All 12 decommissions reported zero failed objects, failed bytes and unresolved entries at cancellation and completion. The 64 MiB multipart object implicated in the earlier failure matched its recorded digest and five tags after cold decommission in all three 4 × 4 runs. These readbacks establish the final state. They cannot establish whether every run reproduced the original retry timing. See [RustFS #10378](https://github.com/rustfs/rustfs/pull/10378) and [RustFS #10431](https://github.com/rustfs/rustfs/pull/10431).
- During hot expansion, the original processes kept running and persistent connections continued to accept writes. Cold expansion allowed an outage and required successful writes and readbacks after restart.

## How the acceptance checks changed

The passing rounds used revised checks. Earlier failed runs remain separate from the six deployments above.

- **Write availability during a partition.** The original check expected successful writes through the other pool even with two of four hosts isolated in one pool. That pool loses its lock majority. The revised check requires successful writes and SHA-256 readbacks with one host isolated. When two are isolated, it requires reads to succeed and writes to fail with HTTP 503 `ServiceUnavailable` and a lock or quorum cause. After recovery it checks for stray versions and delete markers, then rewrites and reads the same keys. The result does not establish continuous writes during loss of quorum.
- **Bucket and object operations.** On the baseline only, the disabled-user check also recognizes the specific HTTP 400 `InvalidRequest` response for a disabled account. [S3C-1415](https://github.com/rustfs/auto-testing/pull/318) previously expected a missing or zero marker on a final page. It now checks zero for an empty page and the last part number on every nonempty page, following [RustFS #10447](https://github.com/rustfs/rustfs/pull/10447).
- **Accounting and time limits.** Drive counts use unique physical slots across observers. The harness allows bounded extra time for scheduled scanner catch-up and for a decommission that continues to make progress. Count mismatches, failed migrations and incomplete journals still block acceptance.

## Operational findings and limits

**Allow time for usage counts to converge.** The longest wait was 1,864.6 seconds (about 31 minutes). Both object counts matched the live inventory in all 240 final node observations. Scanner reported fresh data in each observation, and its cycle advanced in all 120 post-write comparisons. Of the 240 observations, 64 still showed a pending full scan and 32 of those showed a backlog warning. No Prometheus alerts were firing at the end of the 18 metrics checks.

**Fault tolerance depends on parity.** Each deployment passed 85 fault-injection checks. The reduced-redundancy object used 7+1 for single-drive loss. Before whole-node loss, the test rewrote the same bytes with 4+4 protection, verified the content and restored 7+1 afterwards. Two-drive loss under 7+1 remains outside this result.

**Encryption and replication started after upgrade.** The checks covered SSE-S3, SSE-C and cross-cluster bucket replication. The external KMS was unconfigured and returned HTTP 500 on the status probe in all six deployments. External KMS operation and site replication remain unverified.

**Suite coverage was selective.** The selected RustFS, Jepsen, DST and auto-testing suites passed 102 local and 198 live test groups. Live auto-testing coverage included S3C-1410, S3C-1415 and the AWS S3 smoke tests. The separate [legacy PUT](https://github.com/rustfs/auto-testing/pull/307) and [multipart cancellation](https://github.com/rustfs/auto-testing/pull/315) regressions were outside that selection. The upstream `rustfs_e2e_storage_metric_ownership_test` was marked ignored and excluded from the pass count. The fleet checked live metrics independently.

**Console diagnostics were classified individually.** The 18 Console runs passed 180 checks. All 804 browser resource errors matched bucket policy status requests returning the expected `404 NoSuchBucketPolicy`. No unexpected HTTP, network or JavaScript errors remained.

## Build and evidence

The tested binary came from a clean checkout of `main` at the tested commit. A Mac Mini cross-compiled it with `cargo zigbuild` for `x86_64-unknown-linux-gnu` with the Console embedded. Each round verified the uploaded artifacts before deployment. During round two, missing local cache files were restored from retained and verified artifacts. All six deployments used the same binary digest.

| Input | Pinned revision or SHA-256 |
| --- | --- |
| RustFS commit | `0cd4b2ad2993f3c3f415fc55201c1d46bc7450f0` |
| Upgraded binary | `c0e2e7187f4c98a802eac82933bcd45a6ac0ac48403ea29dc3b9d90c07522e22` |
| Baseline binary | `1d53fe662e336f12a15c4812ce2a781b4b402f476ac4a39ec70d99d50f8d6854` |
| auto-testing | `277d44da03ede6e07c268ee049e47c9c5c8b238c` |
| Jepsen | `c539decc353a2878409896bb4423e63fca3466ee` |
| DST | `322e1041d3aa86fb92489d0b76a51d276baf79dc` |

The [sign-off record in rustfs/backlog #3482](https://github.com/rustfs/backlog/issues/3482#issuecomment-7757136292) links the six deployment reports and their evidence indexes. Viewing that record requires access to the private backlog repository.
