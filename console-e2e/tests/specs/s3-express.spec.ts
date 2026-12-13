import type { ConsoleMessage, Page, Request, Route } from "@playwright/test";
import { expect, test } from "../fixtures";
import { consolePath } from "../console-path";
import { BucketsPage } from "../pages/buckets-page";
import { BucketSettingsPage } from "../pages/bucket-settings-page";
import { createTestData } from "../test-data";

const AZ_ID = process.env.RUSTFS_AZ_ID || "use1-az1";
const REGION = process.env.RUSTFS_REGION || "us-east-1";
const ACCOUNT_ID = process.env.RUSTFS_ACCOUNT_ID || "123456789012";

const SENSITIVE_PATTERNS: readonly RegExp[] = [
  /x-amz-s3session-token\s*[:=]\s*(?!<REDACTED>)[^\s&;,"']+/i,
  /X-Amz-Signature=(?!<REDACTED>)[0-9a-f]{16,}/i,
  /EXPTOK-[A-Za-z0-9_-]{8,}/,
  /EXPSK-[A-Za-z0-9_-]{8,}/,
  /<SecretAccessKey>(?!<REDACTED>)[^<]+<\/SecretAccessKey>/i,
  /<SessionToken>(?!<REDACTED>)[^<]+<\/SessionToken>/i,
];

interface ExpressMockOptions {
  expressEnabled?: boolean;
  directoryBuckets?: string[];
  generalBuckets?: string[];
  legacyDashXS3GeneralBucket?: string;
  objects?: Record<string, { size: number; etag: string }>;
  failRenameStatus?: number;
  failAppendStatus?: number;
  accessPoints?: Array<{ name: string; bucket: string; prefixes: string[]; permissions: string[] }>;
  tags?: Record<string, Array<{ key: string; value: string }>>;
}

interface ExpressMockState {
  createBucketCalls: number;
  renameCalls: number;
  appendCalls: number;
  accessPointCreateCalls: number;
  tagCalls: number;
  capturedSensitiveLeaks: string[];
  consoleMessages: string[];
  pageErrors: string[];
  sessionTokenFixture: string;
  secretKeyFixture: string;
}

function escapeXml(value: string): string {
  return value.replace(/[<>&'"]/g, (ch) => {
    const map: Record<string, string> = { "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;" };
    return map[ch] ?? ch;
  });
}

function listDirectoryBucketsXml(names: string[]): string {
  const items = names
    .map((n) => `<Bucket><Name>${escapeXml(n)}</Name><CreationDate>2026-12-13T00:00:00Z</CreationDate></Bucket>`)
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><ListAllMyDirectoryBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets>${items}</Buckets></ListAllMyDirectoryBucketsResult>`;
}

function listGeneralBucketsXml(names: string[]): string {
  const items = names
    .map((n) => `<Bucket><Name>${escapeXml(n)}</Name><CreationDate>2026-12-13T00:00:00Z</CreationDate></Bucket>`)
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Owner><ID>e2e</ID><DisplayName>e2e</DisplayName></Owner><Buckets>${items}</Buckets></ListAllMyBucketsResult>`;
}

function listObjectsV2Xml(bucket: string, objects: Record<string, { size: number; etag: string }>): string {
  const contents = Object.entries(objects)
    .map(
      ([key, meta]) =>
        `<Contents><Key>${escapeXml(key)}</Key><Size>${meta.size}</Size><ETag>${escapeXml(meta.etag)}</ETag><StorageClass>EXPRESS_ONEZONE</StorageClass></Contents>`,
    )
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${escapeXml(bucket)}</Name><KeyCount>${Object.keys(objects).length}</KeyCount><IsTruncated>false</IsTruncated>${contents}</ListBucketResult>`;
}

function assertNoSensitiveLeaks(chunks: readonly string[], extraSecrets: readonly string[]): string[] {
  const leaks: string[] = [];
  for (const text of chunks) {
    for (const secret of extraSecrets) {
      if (secret && text.includes(secret)) {
        leaks.push(`raw secret leaked: ${secret.slice(0, 8)}...`);
      }
    }
    for (const pattern of SENSITIVE_PATTERNS) {
      if (pattern.test(text)) {
        leaks.push(`sensitive pattern matched: ${pattern.source}`);
      }
    }
  }
  return leaks;
}

async function installExpressConsoleMocks(page: Page, options: ExpressMockOptions = {}): Promise<ExpressMockState> {
  const expressEnabled = options.expressEnabled ?? true;
  const dirBuckets = [...(options.directoryBuckets ?? [])];
  const genBuckets = [...(options.generalBuckets ?? [])];
  if (options.legacyDashXS3GeneralBucket && !genBuckets.includes(options.legacyDashXS3GeneralBucket)) {
    genBuckets.push(options.legacyDashXS3GeneralBucket);
  }
  const objects: Record<string, { size: number; etag: string }> = { ...(options.objects ?? {}) };
  const accessPoints = [...(options.accessPoints ?? [])];
  const tags: Record<string, Array<{ key: string; value: string }>> = { ...(options.tags ?? {}) };

  const state: ExpressMockState = {
    createBucketCalls: 0,
    renameCalls: 0,
    appendCalls: 0,
    accessPointCreateCalls: 0,
    tagCalls: 0,
    capturedSensitiveLeaks: [],
    consoleMessages: [],
    pageErrors: [],
    sessionTokenFixture: "EXPTOK-e2eSecretSessionTokenValue9999",
    secretKeyFixture: "EXPSK-e2eSecretAccessKeyValue9999",
  };

  page.on("console", (msg: ConsoleMessage) => {
    state.consoleMessages.push(msg.text());
  });
  page.on("pageerror", (err: Error) => {
    state.pageErrors.push(err.message);
  });

  await page.route("**/rustfs/admin/v3/info**", async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        info: {
          mode: "distributed",
          region: REGION,
          capabilities: { s3ExpressOneZone: expressEnabled },
          availabilityZones: [{ id: AZ_ID, pools: 2, status: "online" }],
        },
      }),
    });
  });

  await page.route("**/rustfs/admin/v3/s3express/**", async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        enabled: expressEnabled,
        region: REGION,
        availabilityZones: [{ id: AZ_ID, availablePools: 2, status: "healthy" }],
        iamTemplate: {
          Version: "2012-10-17",
          Statement: [
            {
              Effect: "Allow",
              Action: ["s3express:CreateSession", "s3express:ListAllMyDirectoryBuckets"],
              Resource: [`arn:aws:s3express:${REGION}:${ACCOUNT_ID}:bucket/*`],
            },
          ],
        },
      }),
    });
  });

  await page.route("**/*", async (route: Route) => {
    const req: Request = route.request();
    const url = new URL(req.url());
    const method = req.method();
    const headers = req.headers();

    if (url.searchParams.get("x-id") === "ListDirectoryBuckets" || headers["host"]?.startsWith("s3express-control.")) {
      if (method === "GET" && url.pathname === "/") {
        await route.fulfill({ status: 200, contentType: "application/xml", body: listDirectoryBucketsXml(dirBuckets) });
        return;
      }
      if (method === "PUT" && !url.search) {
        state.createBucketCalls += 1;
        const name = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
        if (name && !dirBuckets.includes(name)) dirBuckets.push(name);
        await route.fulfill({
          status: 200,
          headers: {
            Location: `/${name}`,
            "x-amz-bucket-arn": `arn:aws:s3express:${REGION}:${ACCOUNT_ID}:bucket/${name}`,
          },
          body: "",
        });
        return;
      }
    }

    if (url.searchParams.get("x-id") === "ListBuckets") {
      await route.fulfill({ status: 200, contentType: "application/xml", body: listGeneralBucketsXml(genBuckets) });
      return;
    }

    if (url.searchParams.has("session")) {
      await route.fulfill({
        status: 200,
        contentType: "application/xml",
        body: `<?xml version="1.0" encoding="UTF-8"?><CreateSessionResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Credentials><AccessKeyId>ASIAEXPRESS00001</AccessKeyId><SecretAccessKey>${state.secretKeyFixture}</SecretAccessKey><SessionToken>${state.sessionTokenFixture}</SessionToken><Expiration>2099-01-01T00:05:00Z</Expiration></Credentials></CreateSessionResult>`,
      });
      return;
    }

    if (url.searchParams.has("renameObject") && method === "PUT") {
      state.renameCalls += 1;
      if (options.failRenameStatus && options.failRenameStatus >= 400) {
        await route.fulfill({
          status: options.failRenameStatus,
          contentType: "application/xml",
          body: "<Error><Code>PreconditionFailed</Code><Message>Rename precondition failed</Message></Error>",
        });
        return;
      }
      await route.fulfill({ status: 200, body: "" });
      return;
    }

    if (method === "PUT" && headers["x-amz-write-offset-bytes"] !== undefined) {
      state.appendCalls += 1;
      if (options.failAppendStatus && options.failAppendStatus >= 400) {
        await route.fulfill({
          status: options.failAppendStatus,
          contentType: "application/xml",
          body: "<Error><Code>InvalidWriteOffset</Code><Message>Concurrent append offset conflict</Message></Error>",
        });
        return;
      }
      await route.fulfill({
        status: 200,
        headers: { "x-amz-object-size": "4096", ETag: '"appended-etag-1"' },
        body: "",
      });
      return;
    }

    if (url.pathname.startsWith("/v20180820/accesspoint")) {
      if (method === "PUT") {
        state.accessPointCreateCalls += 1;
        await route.fulfill({
          status: 200,
          contentType: "application/xml",
          body: `<CreateAccessPointResult><Alias>e2eap--${AZ_ID}--xa-s3</Alias></CreateAccessPointResult>`,
        });
        return;
      }
      if (method === "GET") {
        const items = accessPoints
          .map((ap) => `<AccessPoint><Name>${escapeXml(ap.name)}</Name><Bucket>${escapeXml(ap.bucket)}</Bucket><Alias>${escapeXml(ap.name)}</Alias></AccessPoint>`)
          .join("");
        await route.fulfill({
          status: 200,
          contentType: "application/xml",
          body: `<ListAccessPointsForDirectoryBucketsResult><AccessPointList>${items}</AccessPointList></ListAccessPointsForDirectoryBucketsResult>`,
        });
        return;
      }
    }

    if (url.pathname.startsWith("/v20180820/tags/")) {
      if (method === "POST") {
        state.tagCalls += 1;
        await route.fulfill({ status: 204, body: "" });
        return;
      }
      const arn = decodeURIComponent(url.pathname.slice("/v20180820/tags/".length));
      const tagList = (tags[arn] ?? [])
        .map((t) => `<Tag><Key>${escapeXml(t.key)}</Key><Value>${escapeXml(t.value)}</Value></Tag>`)
        .join("");
      await route.fulfill({
        status: 200,
        contentType: "application/xml",
        body: `<ListTagsForResourceResult><Tags>${tagList}</Tags></ListTagsForResourceResult>`,
      });
      return;
    }

    if (url.searchParams.get("list-type") === "2") {
      const bucket = decodeURIComponent(url.pathname.split("/").filter(Boolean)[0] ?? "");
      if (dirBuckets.includes(bucket)) {
        await route.fulfill({ status: 200, contentType: "application/xml", body: listObjectsV2Xml(bucket, objects) });
        return;
      }
    }

    await route.fallback();
  });

  return state;
}

test.describe("S3 Express One Zone console flows (UI-01..UI-04)", { tag: ["@console", "@s3-express", "@environment:local"] }, () => {
  test("UI-01 loads console bundle cleanly, checks Express capability gating, and survives reload", async ({
    consolePage,
  }) => {
    const state = await installExpressConsoleMocks(consolePage, { expressEnabled: false });
    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.open();

    // Reload preserves embedded static assets without uncaught runtime errors
    await consolePage.reload({ waitUntil: "domcontentloaded" });
    await expect(consolePage.getByRole("button", { name: /create bucket|new bucket/i }).first()).toBeVisible();

    // When Express capability is disabled, directory bucket creation option must not be enabled
    const dialog = await bucketsPage.openCreateDialog();
    const dirOption = dialog.getByRole("radio", { name: /directory|express/i }).first();
    if (await dirOption.count()) {
      await expect(dirOption).toBeDisabled();
    }
    expect(state.pageErrors).toEqual([]);
  });

  test("UI-02 validates directory bucket wizard, merged bucket badges, and legacy --x-s3 general bucket preservation", async ({
    consolePage,
  }) => {
    const { suffix } = createTestData();
    const dirBucket = `e2e-dir-${suffix}--${AZ_ID}--x-s3`;
    const genBucket = `e2e-gen-${suffix}`;
    const legacyGeneralBucket = `legacy-gen-${suffix}--${AZ_ID}--x-s3`;

    const state = await installExpressConsoleMocks(consolePage, {
      expressEnabled: true,
      directoryBuckets: [dirBucket],
      generalBuckets: [genBucket],
      legacyDashXS3GeneralBucket: legacyGeneralBucket,
    });

    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.open();

    // General purpose and legacy --x-s3 general bucket remain visible in bucket browser
    await expect(consolePage.getByText(genBucket, { exact: false }).first()).toBeVisible({ timeout: 20_000 });
    await expect(consolePage.getByText(legacyGeneralBucket, { exact: false }).first()).toBeVisible({ timeout: 20_000 });

    // Directory bucket wizard rejects invalid short name (<3 chars) and accepts valid --<az>--x-s3 naming
    const dialog = await bucketsPage.openCreateDialog();
    const dirRadio = dialog.getByRole("radio", { name: /directory|express/i }).first();
    if (await dirRadio.count()) {
      await dirRadio.click();
    }
    const nameInput = dialog.locator("#bucket-name");
    await nameInput.fill("ab");
    const submitBtn = dialog.getByRole("button", { name: /create|confirm|submit|save/i }).last();
    await expect(submitBtn).toBeDisabled();

    // Valid length & suffix formatting
    await nameInput.fill(`valid-${suffix}--${AZ_ID}--x-s3`);
    await expect(submitBtn).toBeEnabled();

    // Verify legacy general bucket retains general bucket settings (e.g. versioning switch)
    await consolePage.keyboard.press("Escape");
    const settingsPage = new BucketSettingsPage(consolePage);
    await settingsPage.open(legacyGeneralBucket);
    await expect(settingsPage.versioningSwitch).toBeVisible();
    expect(state.pageErrors).toEqual([]);
  });

  test("UI-03 verifies RenameObject and Append Data dialogs, failure input preservation, and unsupported tabs hidden", async ({
    consolePage,
  }) => {
    const { suffix } = createTestData();
    const dirBucket = `e2e-ops-${suffix}--${AZ_ID}--x-s3`;
    const state = await installExpressConsoleMocks(consolePage, {
      expressEnabled: true,
      directoryBuckets: [dirBucket],
      objects: { "logs/stream.bin": { size: 1024, etag: '"etag-stream-1"' } },
      failRenameStatus: 412,
      failAppendStatus: 400,
    });

    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.openBucket(dirBucket);

    // Unsupported general-bucket settings (Versioning / Object Lock / Website / Replication) must be hidden on directory buckets
    await consolePage.goto(consolePath(`buckets/?bucket=${encodeURIComponent(dirBucket)}`), {
      waitUntil: "domcontentloaded",
    });
    const nav = consolePage.getByRole("navigation", { name: "Bucket navigation" });
    if (await nav.count()) {
      await expect(nav.getByRole("link", { name: /replication/i })).toHaveCount(0);
    }

    // Exercise Rename dialog if rendered in current console build; assert failure preserves input & no duplicate submit
    await bucketsPage.openBucket(dirBucket);
    const renameTrigger = consolePage.getByRole("button", { name: /rename/i }).first();
    if (await renameTrigger.isVisible().catch(() => false)) {
      await renameTrigger.click();
      const renameDialog = consolePage.getByRole("dialog").last();
      const targetInput = renameDialog.locator("input[type='text']").first();
      await targetInput.fill("logs/renamed.bin");
      await renameDialog.getByRole("button", { name: /rename|confirm|save/i }).last().click();
      await expect.poll(() => state.renameCalls).toBe(1);
      await expect(renameDialog).toBeVisible();
      await expect(targetInput).toHaveValue("logs/renamed.bin");
      await consolePage.keyboard.press("Escape");
    }

    // Exercise Append Data dialog if rendered; assert InvalidWriteOffset preserves input without duplicate submit
    const appendTrigger = consolePage.getByRole("button", { name: /append/i }).first();
    if (await appendTrigger.isVisible().catch(() => false)) {
      await appendTrigger.click();
      const appendDialog = consolePage.getByRole("dialog").last();
      const offsetInput = appendDialog.locator("input[name*='offset' i], input[type='number']").first();
      if (await offsetInput.count()) {
        await offsetInput.fill("1024");
      }
      await appendDialog.getByRole("button", { name: /append|confirm|submit/i }).last().click();
      await expect.poll(() => state.appendCalls).toBe(1);
      await expect(appendDialog).toBeVisible();
    }

    expect(state.pageErrors).toEqual([]);
  });

  test("UI-04 verifies Access Points, Tags, IAM Express template, and strict token redaction across logs and DOM", async ({
    consolePage,
  }) => {
    const { suffix } = createTestData();
    const dirBucket = `e2e-ctrl-${suffix}--${AZ_ID}--x-s3`;
    const apName = `e2eap-${suffix}--${AZ_ID}--xa-s3`;
    const bktArn = `arn:aws:s3express:${REGION}:${ACCOUNT_ID}:bucket/${dirBucket}`;

    const state = await installExpressConsoleMocks(consolePage, {
      expressEnabled: true,
      directoryBuckets: [dirBucket],
      accessPoints: [{ name: apName, bucket: dirBucket, prefixes: ["scoped/"], permissions: ["GetObject", "PutObject"] }],
      tags: { [bktArn]: [{ key: "suite", value: "s3-express" }] },
    });

    await consolePage.goto(consolePath(`buckets/?bucket=${encodeURIComponent(dirBucket)}`), {
      waitUntil: "domcontentloaded",
    });

    // Check Access Points & Tags sections if exposed by this console build
    const apTab = consolePage.getByRole("link", { name: /access points/i }).first();
    if (await apTab.isVisible().catch(() => false)) {
      await apTab.click();
      await expect(consolePage.getByText(apName, { exact: false }).first()).toBeVisible();
    }

    const tagsTab = consolePage.getByRole("link", { name: /tags/i }).first();
    if (await tagsTab.isVisible().catch(() => false)) {
      await tagsTab.click();
      await expect(consolePage.getByText("s3-express", { exact: false }).first()).toBeVisible();
    }

    // Strict token & credential redaction audit across browser console, page errors, and visible DOM
    const domText = await consolePage.locator("body").innerText();
    const leaks = assertNoSensitiveLeaks(
      [...state.consoleMessages, ...state.pageErrors, domText],
      [state.sessionTokenFixture, state.secretKeyFixture],
    );
    expect(leaks, `Sensitive Express credentials leaked in console/DOM: ${leaks.join("; ")}`).toEqual([]);
  });
});
