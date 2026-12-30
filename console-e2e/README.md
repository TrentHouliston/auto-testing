# RustFS Console E2E Tests (Playwright)

Black-box browser E2E tests against a live RustFS Console instance (port `9001`).

## Covered flows

| Case ID | Coverage |
| --- | --- |
| `CONSOLE-BKT-001` | Create a bucket and upload an object |
| `CONSOLE-BKT-002` | Reject a bucket name shorter than three characters |
| `CONSOLE-BKT-003` | Create a bucket with versioning enabled and verify the setting |
| `CONSOLE-BKT-10810` | Keep a completed estimate across progress resets and exclude it from measured totals |
| `P0-BKT-001` | Preserve bucket policy input after a failed save |
| `CONSOLE-IAM-001` | Create an IAM user |
| `P0-IAM-001` | Keep the user form open and report a policy-binding failure |
| `CONSOLE-KMS-001` | Configure Local KMS, start the service, and create a key |
| `CONSOLE-OIDC-001` | Configure and validate a Keycloak OIDC provider through the Console |
| `CONSOLE-SITE-001` | Show the site replication setup state and validate required remote-site fields |
| `CONSOLE-SITE-002` | Add a remote site with ILM expiry replication enabled |
| `CONSOLE-SITE-003` | Show configured peers, health, replicated scope, and controls |
| `CONSOLE-SITE-004` | Validate and submit a peer endpoint change |
| `CONSOLE-SITE-005` | Confirm before removing a peer site |
| `CONSOLE-SITE-006` | Start resync for a remote peer |
| `CONSOLE-SITE-007` | Confirm before disabling group-wide ILM expiry replication |
| `CONSOLE-TIER-001` | Render the tier empty state and toolbar actions |
| `CONSOLE-TIER-002` | List tiers and refresh the configuration request |
| `CONSOLE-TIER-003` | Validate the tier name and create an S3 tier |
| `CONSOLE-TIER-004` | Create a GCS tier from the credentials JSON variant |
| `CONSOLE-TIER-005` | Keep the tier form open and show a backend creation error |
| `CONSOLE-TIER-006` | Validate and submit a tier key update |
| `CONSOLE-TIER-007` | Confirm before deleting a tier |
| `CONSOLE-TABLE-001` | Render the S3 Tables empty state when no buckets exist |
| `CONSOLE-TABLE-002` | Enable an existing bucket as a table bucket |
| `CONSOLE-TABLE-003` | Create a namespace in an enabled table bucket |
| `CONSOLE-TABLE-004` | Create a table in the selected namespace |
| `CONSOLE-TABLE-005` | Create a view in the selected namespace |
| `CONSOLE-TABLE-006` | Report a table catalog configuration failure |
| `CONSOLE-TABLE-007` | Confirm and drop a table from the detail view |

All cases use the `@console` and `@environment:local` Playwright tags. Each test
logs in through a shared fixture and uses unique test data.

The Keycloak settings case mocks OIDC validation and persistence responses, so it
checks the Console form and submitted configuration without requiring a live
Keycloak server. It follows the documented issuer URL, confidential client,
`openid,profile,email` scopes, callback URL, and flat `groups` claim setup; it
does not test the external Keycloak login and callback flow.

The site replication, tiered storage, and S3 Tables cases intercept the admin,
catalog, and S3 ListBuckets responses with Playwright routes. The CI runtime is
a single-node deployment with no remote peers, external tier targets, or
pre-created Iceberg catalog, so interception keeps multi-site, multi-tier, and
catalog states deterministic while the real console UI, routing, validation,
permission checks, and user feedback remain under test.

## Local usage

Start a disposable local RustFS instance with `docker-compose-simple.yml` from
the `rustfs/rustfs` checkout:

```bash
RUSTFS_ACCESS_KEY=rustfs@test RUSTFS_SECRET_KEY=rustfs@test \
  docker compose -f docker-compose-simple.yml up -d --wait
```

Run the Playwright suite:

```bash
cd console-e2e
npm ci
npx playwright install --with-deps chromium
CONSOLE_URL=http://127.0.0.1:9001 \
RUSTFS_ACCESS_KEY=rustfs@test \
RUSTFS_SECRET_KEY=rustfs@test \
RUSTFS_KMS_KEY_DIR=/data/.kms \
  npm test
```

## Console E2E in CI

The workflow runs on Console and scanner usage changes and on manual dispatch.
It starts the disposable server from the RustFS Compose file. Bucket tests use
the static export built from `rustfs/console` main. The job logs the exact commit.
The Console bundled with RustFS 1.1.0 sends an invalid CORS permission action
([#10673](https://github.com/rustfs/rustfs/issues/10673)) and lacks the
[completed estimate display](https://github.com/rustfs/console/pull/356).
Only the bucket tests load the separate UI. Authentication and permission
checks still use the live server. Other suites use the bundled Console.

CI runs [#10810](https://github.com/rustfs/rustfs/issues/10810) automatically.
Before building the UI, Node compares the display helper to the pre-fix revision
and checks that a reset-only regression is detected. The browser test supplies
four ListBuckets and AccountInfo snapshots after login. It checks partial
progress, a completed estimate during a larger sample and a reset, and the
transition to carried usage. It needs no bulk writes or scanner delays.

To reproduce the bucket suite locally, keep the server running and use the same
credentials as above. Set `CONSOLE_SOURCE` to a checkout of `rustfs/console`.
Run these commands from `console-e2e` with Node 22 and the Console's pnpm version.

```bash
(cd "$CONSOLE_SOURCE" && pnpm ci && pnpm build)
BUCKET_CONSOLE_DIST="$CONSOLE_SOURCE/out/rustfs/console" \
RUSTFS_CONSOLE_10810=1 npm test -- tests/specs/bucket
```

Without `BUCKET_CONSOLE_DIST`, bucket tests use the bundled UI. Set
`RUSTFS_CONSOLE_10810=1` to include the estimate test on a local run.
