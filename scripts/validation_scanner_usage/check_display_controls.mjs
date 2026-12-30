// Compare two trusted, local RustFS Console modules. No server or npm packages required.
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const [oldPath, candidatePath] = process.argv.slice(2);
if (!oldPath || !candidatePath) {
  throw new Error("Supply baseline and candidate lib/account-bucket-usage.js paths");
}
const baseline = await import(pathToFileURL(oldPath));
const candidate = await import(pathToFileURL(candidatePath));

function snapshot(objects, progress, completedAt = 1000) {
  return {
    buckets: [
      {
        name: "hot", initial_scan: true,
        observed_usage: { objects, size: objects * 10, completed_at: completedAt },
        scan_progress: {
          stage: "scanning", partial: true, updated_at: completedAt + 100,
          objects: progress, size: progress * 10, sources_observed: 1, sources_total: 1,
        },
      },
      { name: "cold", initial_scan: false, usage_value_state: "certified", objects: 1, size: 10 },
    ],
  };
}

function check(helpers, account) {
  const hot = account.buckets[0];
  const observed = hot.observed_usage;
  const displayed = helpers.getAccountBucketDisplayUsage(account).get("hot");
  assert.equal(displayed?.objectsCount, observed.objects, "complete observation lost");
  assert.equal(displayed.sizeBytes, observed.size);
  assert.equal(displayed.estimated, true);
  assert.equal(displayed.completedAt, observed.completed_at);
  const totals = helpers.summarizeBucketUsage(["hot", "cold"], helpers.getAccountBucketUsage(account));
  assert.deepEqual(totals, { measuredBuckets: 1, objectsCount: 1, sizeBytes: 10 });
}

const reset = snapshot(1000, 7);
assert.equal(baseline.getAccountBucketDisplayUsage(reset).get("hot")?.objectsCount, 7);
assert.throws(() => check(baseline, reset), /complete observation lost/);
for (const sample of [snapshot(1000, 1100), reset, snapshot(840, 3, 2000), snapshot(0, 1, 3000)]) {
  check(candidate, sample);
}

// Reintroduce the old fallback only after a smaller progress sample arrives.
const mutant = {
  ...candidate,
  getAccountBucketDisplayUsage(account) {
    const copy = structuredClone(account);
    const hot = copy.buckets[0];
    if (hot.scan_progress.objects < hot.observed_usage.objects) delete hot.observed_usage;
    return candidate.getAccountBucketDisplayUsage(copy);
  },
};
check(mutant, snapshot(1000, 1100));
assert.throws(() => check(mutant, reset), /complete observation lost/);
console.log("Verified the old progress fallback, candidate estimates and reset-only mutant");
