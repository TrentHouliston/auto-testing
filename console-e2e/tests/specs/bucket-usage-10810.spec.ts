import { expect, bucketTest as test } from "../fixtures";
import { listBucketsXml } from "../helpers/console-mocks";
import { BucketsPage } from "../pages/buckets-page";
import { createTestData } from "../test-data";

// Opt in against a Console with observed_usage support:
// RUSTFS_CONSOLE_10810=1 npm test -- tests/specs/bucket-usage-10810.spec.ts
// Without the flag this file registers no tests. Running it alone then fails discovery.
if (process.env.RUSTFS_CONSOLE_10810 === "1") {
  test(
    "CONSOLE-BKT-10810 keeps a completed estimate across scans without counting it as measured usage",
    { tag: ["@console", "@environment:local", "@issue-10810"] },
    async ({ consolePage: page }) => {
      const { bucketName } = createTestData();
      const hot = `${bucketName}-hot`;
      const cold = `${bucketName}-cold`;
      const completedAt = 1800000000000;
      const observed = { objects: 1000, size: 10000, completed_at: completedAt };
      const snapshots = [
        { progress: 900, sampledAt: completedAt - 1000, coldCount: 41 },
        { progress: 1100, sampledAt: completedAt + 1000, coldCount: 42, observed },
        { progress: 7, sampledAt: completedAt + 2000, coldCount: 43, observed },
        { progress: 1000, sampledAt: completedAt, coldCount: 44, observed, carried: true },
      ];
      let snapshot = snapshots[0];

      // Keep the namespace deterministic without creating, deleting or writing any buckets.
      await page.route((url) => url.searchParams.get("x-id") === "ListBuckets", async (route) => {
        if (route.request().method() !== "GET") return route.fallback();
        await route.fulfill({ contentType: "application/xml", body: listBucketsXml([hot, cold]) });
      });
      await page.route(
        (url) => url.pathname.endsWith("/rustfs/admin/v3/accountinfo") && url.searchParams.get("view") === "snapshot",
        async (route) => {
          if (route.request().method() !== "GET") return route.fallback();
          const { progress, sampledAt, coldCount, observed, carried } = snapshot;
          const response = await route.fetch();
          expect(response.ok()).toBeTruthy();
          const account = await response.json();
          // Preserve the signed-in user's policy and all unrelated account fields.
          const buckets = [
            {
              name: hot,
              initial_scan: !carried,
              observed_usage: observed,
              scan_progress: {
                stage: carried ? "completed" : "scanning",
                objects: progress,
                size: progress * 10,
                updated_at: sampledAt,
                sources_observed: 1,
                sources_total: 1,
                partial: !carried,
                converged: !!carried,
              },
              ...(carried && { objects: 51, size: 510, usage_value_state: "carried", usage_updated_at: 1799999999000 }),
            },
            { name: cold, initial_scan: false, objects: coldCount, size: coldCount * 10, usage_value_state: "certified" },
          ];
          await route.fulfill({ response, json: { ...account, buckets, usage_snapshot_converged: false } });
        },
      );

      const row = (name: string) => page.getByRole("row").filter({ has: page.getByText(name, { exact: true }) });
      const hotRow = row(hot);
      const overview = page.getByRole("region", { name: "Storage Usage Statistics" });
      const measured = (label: string) => overview.getByText(label, { exact: true }).locator("..").locator("dd");
      const initialLabel = "Initial statistics · Partial";
      const checkTotals = async (objects: number, count: number) => {
        await expect(overview).toContainText(`Measured buckets · ${count} / 2`);
        await expect(measured("Measured objects")).toHaveText(String(objects));
        await expect(measured("Measured size")).toHaveText(`${objects * 10} B`);
      };
      const refresh = async (index: number) => {
        snapshot = snapshots[index];
        await page.getByRole("button", { name: "Refresh", exact: true }).click();
        // The cold bucket changes on every response, so stale DOM cannot satisfy a refresh.
        await expect(row(cold).getByRole("cell", { name: String(snapshot.coldCount), exact: true })).toBeVisible();
      };

      await new BucketsPage(page).open();
      await expect(hotRow.getByRole("cell", { name: /^900\s*Initial statistics · Partial$/ })).toBeVisible();
      await checkTotals(41, 1);

      // Both a larger live sample and a reset frontier must yield to the completed traversal.
      for (const index of [1, 2]) {
        await refresh(index);
        await expect(hotRow.getByRole("cell", { name: /^1,000(?:\s*Estimated)?$/ })).toBeVisible();
        await expect(hotRow.getByText(/\bEstimated\b/).first()).toBeVisible();
        await expect(hotRow.getByRole("cell", { name: /^(9\.8 KiB|10\.0 KB)$/ })).toBeVisible();
        await expect(hotRow).not.toContainText(initialLabel);
        await checkTotals(snapshot.coldCount, 1);
      }

      await refresh(3);
      await expect(hotRow.getByRole("cell", { name: "51", exact: true })).toBeVisible();
      await expect(hotRow.getByRole("cell", { name: "510 B", exact: true })).toBeVisible();
      await expect(hotRow).not.toContainText(/Estimated|Initial statistics/);
      await checkTotals(95, 2);
    },
  );
}
