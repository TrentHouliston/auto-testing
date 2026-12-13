import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ConsoleMessage, Page, Request, Route } from "@playwright/test";
import { expect, test } from "../fixtures";
import { consolePath } from "../console-path";
import { BucketsPage } from "../pages/buckets-page";
import { BucketSettingsPage } from "../pages/bucket-settings-page";
import { createTestData } from "../test-data";

const AZ_ID = process.env.RUSTFS_AZ_ID || "use1-az1";
const REGION = process.env.RUSTFS_REGION || "us-east-1";
const ACCOUNT_ID = process.env.RUSTFS_ACCOUNT_ID || "123456789012";

/**
 * Live RustFS + Console mode is activated whenever RUSTFS_CONSOLE_URL, CONSOLE_URL,
 * or CONSOLE_EXPRESS_LIVE=1 is configured (unless CONSOLE_EXPRESS_MOCK=1 explicitly
 * requests offline mock fallback mode). In live mode, no global page.route mocks
 * are installed.
 */
const LIVE_MODE =
  process.env.CONSOLE_EXPRESS_MOCK !== "1" &&
  (process.env.CONSOLE_EXPRESS_LIVE === "1" ||
    Boolean(process.env.RUSTFS_CONSOLE_URL) ||
    Boolean(process.env.CONSOLE_URL));

const SENSITIVE_PATTERNS: readonly RegExp[] = [
  /x-amz-s3session-token\s*[:=]\s*(?!<REDACTED>)[^\s&;,"']+/i,
  /X-Amz-Signature=(?!<REDACTED>)[0-9a-f]{16,}/i,
  /X-Amz-Credential=(?!<REDACTED>)[^\s&;,"']+/i,
  /Authorization\s*:\s*AWS4-HMAC-SHA256\b[^\n\r]*/i,
  /\bASIAX[0-9A-Fa-f]{16,}\b/,
  /\bv1\.[A-Za-z0-9_-]{16,}\b/,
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

interface ExpressAuditState {
  createBucketCalls: number;
  renameCalls: number;
  appendCalls: number;
  accessPointCreateCalls: number;
  tagCalls: number;
  consoleMessages: string[];
  pageErrors: string[];
  sessionTokenFixture: string;
  secretKeyFixture: string;
  accessKeyFixture: string;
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
        `<Contents><Key>${escapeXml(key)}</Key><LastModified>2026-12-13T00:00:00Z</LastModified><Size>${meta.size}</Size><ETag>${escapeXml(meta.etag)}</ETag><StorageClass>EXPRESS_ONEZONE</StorageClass></Contents>`,
    )
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>${escapeXml(bucket)}</Name><KeyCount>${Object.keys(objects).length}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>${contents}</ListBucketResult>`;
}

function buildRuntimeCapabilitiesPayload(expressEnabled: boolean) {
  return {
    s3_express: {
      contract_version: 1,
      status: {
        state: expressEnabled ? "supported" : "unsupported",
        reason: expressEnabled
          ? "S3 Express One Zone directory buckets enabled"
          : "S3 Express One Zone disabled in runtime capabilities",
      },
      directory_read_v1: expressEnabled,
      directory_write_v1: expressEnabled,
      available_zones: expressEnabled ? [AZ_ID] : [],
      zones: expressEnabled
        ? [
            {
              zone_id: AZ_ID,
              pool_indices: [0],
              pool_uuids: ["00000000-0000-0000-0000-000000000001"],
            },
          ]
        : [],
    },
  };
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

function attachExpressAuditListeners(page: Page): ExpressAuditState {
  const state: ExpressAuditState = {
    createBucketCalls: 0,
    renameCalls: 0,
    appendCalls: 0,
    accessPointCreateCalls: 0,
    tagCalls: 0,
    consoleMessages: [],
    pageErrors: [],
    accessKeyFixture: "ASIAX0123456789ABCDEF0123",
    sessionTokenFixture: "v1.e2eSecretSessionTokenPayloadValue9999ABCDEF",
    secretKeyFixture: "EXPSK-e2eSecretAccessKeyValue9999",
  };

  page.on("console", (msg: ConsoleMessage) => {
    state.consoleMessages.push(msg.text());
  });
  page.on("pageerror", (err: Error) => {
    state.pageErrors.push(err.message);
  });
  return state;
}

async function setupExpressTestHarness(
  page: Page,
  options: ExpressMockOptions = {},
): Promise<ExpressAuditState> {
  const state = attachExpressAuditListeners(page);
  if (LIVE_MODE) {
    // Live RustFS + Console mode: do NOT install global page.route mocks.
    return state;
  }

  const expressEnabled = options.expressEnabled ?? true;
  const dirBuckets = [...(options.directoryBuckets ?? [])];
  const genBuckets = [...(options.generalBuckets ?? [])];
  if (options.legacyDashXS3GeneralBucket && !genBuckets.includes(options.legacyDashXS3GeneralBucket)) {
    genBuckets.push(options.legacyDashXS3GeneralBucket);
  }
  const objects: Record<string, { size: number; etag: string }> = { ...(options.objects ?? {}) };
  const accessPoints = [...(options.accessPoints ?? [])];
  const tags: Record<string, Array<{ key: string; value: string }>> = { ...(options.tags ?? {}) };

  // Mock the REAL RustFS runtime capabilities endpoint (no non-existent /v3/s3express/**)
  await page.route("**/rustfs/admin/v4/runtime/capabilities**", async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(buildRuntimeCapabilitiesPayload(expressEnabled)),
    });
  });

  await page.route("**/rustfs/admin/v3/info**", async (route: Route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        mode: "distributed",
        region: REGION,
        servers: [{ state: "online", endpoint: "127.0.0.1:9000", drives: [{ state: "ok" }] }],
      }),
    });
  });

  await page.route("**/*", async (route: Route) => {
    const req: Request = route.request();
    const url = new URL(req.url());
    const method = req.method();
    const headers = req.headers();
    const pathParts = url.pathname.split("/").filter(Boolean).map((p) => decodeURIComponent(p));

    if (url.searchParams.get("x-id") === "ListDirectoryBuckets" || headers["host"]?.startsWith("s3express-control.")) {
      if (method === "GET" && url.pathname === "/") {
        await route.fulfill({ status: 200, contentType: "application/xml", body: listDirectoryBucketsXml(dirBuckets) });
        return;
      }
      if (method === "PUT" && !url.search) {
        state.createBucketCalls += 1;
        const name = pathParts[0] ?? "";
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
        body: `<?xml version="1.0" encoding="UTF-8"?><CreateSessionResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Credentials><AccessKeyId>${state.accessKeyFixture}</AccessKeyId><SecretAccessKey>${state.secretKeyFixture}</SecretAccessKey><SessionToken>${state.sessionTokenFixture}</SessionToken><Expiration>2099-01-01T00:05:00Z</Expiration></Credentials></CreateSessionResult>`,
      });
      return;
    }

    if (method === "HEAD" && pathParts.length === 1 && dirBuckets.includes(pathParts[0])) {
      const bkt = pathParts[0];
      await route.fulfill({
        status: 200,
        headers: {
          "x-amz-bucket-region": REGION,
          "x-amz-bucket-location-name": AZ_ID,
          "x-amz-bucket-location-type": "AvailabilityZone",
          "x-amz-bucket-arn": `arn:aws:s3express:${REGION}:${ACCOUNT_ID}:bucket/${bkt}`,
        },
        body: "",
      });
      return;
    }

    if (method === "HEAD" && pathParts.length >= 2 && dirBuckets.includes(pathParts[0])) {
      const key = pathParts.slice(1).join("/");
      const meta = objects[key];
      if (meta) {
        await route.fulfill({
          status: 200,
          headers: {
            "content-length": String(meta.size),
            etag: meta.etag,
            "x-amz-storage-class": "EXPRESS_ONEZONE",
          },
          body: "",
        });
        return;
      }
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
          .map(
            (ap) =>
              `<AccessPoint><Name>${escapeXml(ap.name)}</Name><Bucket>${escapeXml(ap.bucket)}</Bucket><Alias>${escapeXml(ap.name)}</Alias></AccessPoint>`,
          )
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
      const bucket = pathParts[0] ?? "";
      if (dirBuckets.includes(bucket)) {
        await route.fulfill({ status: 200, contentType: "application/xml", body: listObjectsV2Xml(bucket, objects) });
        return;
      }
    }

    await route.fallback();
  });

  return state;
}

async function createDirectoryBucketViaUi(
  page: Page,
  bucketsPage: BucketsPage,
  baseName: string,
): Promise<string> {
  const fullName = `${baseName}--${AZ_ID}--x-s3`;
  const dialog = await bucketsPage.openCreateDialog();
  const dirRadio = dialog.locator("#bucket-type-directory");
  await expect(dirRadio).toBeVisible();
  await expect(dirRadio).toBeEnabled();
  await dirRadio.click();

  const nameInput = dialog.locator("#bucket-name");
  await expect(nameInput).toBeVisible();
  await nameInput.fill(baseName);
  await expect(dialog.getByText(fullName, { exact: false })).toBeVisible();

  const submitBtn = dialog.getByRole("button", { name: /create|confirm|submit|save/i }).last();
  await expect(submitBtn).toBeEnabled();
  await submitBtn.click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await expect(page.getByText(fullName, { exact: false }).first()).toBeVisible({ timeout: 20_000 });
  return fullName;
}

async function uploadFixtureFile(page: Page, fileName: string, content: string): Promise<void> {
  const tmpFile = path.join(os.tmpdir(), fileName);
  fs.writeFileSync(tmpFile, content, "utf8");
  try {
    const uploadButton = page.getByRole("button", { name: /upload/i }).first();
    await expect(uploadButton).toBeVisible();
    await uploadButton.click();
    await page.locator('input[type="file"]').first().setInputFiles(tmpFile);
    const uploadDialog = page.getByRole("dialog");
    await expect(uploadDialog).toBeVisible();
    const startButton = uploadDialog.getByRole("button", { name: /upload|start|confirm|submit/i }).last();
    await expect(startButton).toBeVisible();
    await startButton.click();
    await expect(page.getByText(fileName, { exact: false }).first()).toBeVisible({ timeout: 30_000 });
  } finally {
    fs.rmSync(tmpFile, { force: true });
  }
}

test.describe("S3 Express One Zone console flows (UI-01..UI-04)", { tag: ["@console", "@s3-express", "@environment:local"] }, () => {
  test("UI-01 loads console bundle cleanly, checks runtime capability gating, and survives reload", async ({
    consolePage,
  }) => {
    const state = await setupExpressTestHarness(consolePage, { expressEnabled: false });
    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.open();

    // Reload preserves embedded static assets without uncaught runtime errors
    await consolePage.reload({ waitUntil: "domcontentloaded" });
    await expect(consolePage.getByRole("button", { name: /create bucket|new bucket/i }).first()).toBeVisible();

    const dialog = await bucketsPage.openCreateDialog();
    const dirRadio = dialog.locator("#bucket-type-directory");
    await expect(dirRadio).toBeVisible();
    if (!LIVE_MODE || process.env.CONSOLE_EXPRESS_EXPECT_DISABLED === "1") {
      await expect(dirRadio).toBeDisabled();
      await expect(dialog.getByText(/S3 Express One Zone is disabled or unavailable/i)).toBeVisible();
    } else {
      await expect(dirRadio).toBeEnabled();
    }
    expect(state.pageErrors).toEqual([]);
  });

  test("UI-02 validates directory bucket base-name wizard, merged list, and general bucket settings", async ({
    consolePage,
  }) => {
    const { suffix } = createTestData();
    const dirBase = `e2e-dir-${suffix}`;
    const dirBucket = `${dirBase}--${AZ_ID}--x-s3`;
    const genBucket = `e2e-gen-${suffix}`;
    const legacyGeneralBucket = `legacy-gen-${suffix}--${AZ_ID}--x-s3`;

    const state = await setupExpressTestHarness(consolePage, {
      expressEnabled: true,
      directoryBuckets: [dirBucket],
      generalBuckets: [genBucket],
      legacyDashXS3GeneralBucket: legacyGeneralBucket,
    });

    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.open();

    // Directory bucket wizard fills BASE NAME ONLY (not full --<az>--x-s3 suffix)
    const dialog = await bucketsPage.openCreateDialog();
    const dirRadio = dialog.locator("#bucket-type-directory");
    await expect(dirRadio).toBeVisible();
    await expect(dirRadio).toBeEnabled();
    await dirRadio.click();

    // Directory mode hides general-purpose Versioning toggle
    await expect(dialog.locator("#bucket-new-version")).toHaveCount(0);

    const nameInput = dialog.locator("#bucket-name");
    await expect(nameInput).toBeVisible();
    const submitBtn = dialog.getByRole("button", { name: /create|confirm|submit|save/i }).last();

    // Rejects invalid short base name (< 3 chars)
    await nameInput.fill("ab");
    await expect(submitBtn).toBeDisabled();

    // Accepts valid base name and renders full --<az>--x-s3 preview
    const validBase = `valid-${suffix}`;
    await nameInput.fill(validBase);
    await expect(dialog.getByText(`${validBase}--${AZ_ID}--x-s3`, { exact: false })).toBeVisible();
    await expect(submitBtn).toBeEnabled();

    if (LIVE_MODE) {
      await submitBtn.click();
      await expect(dialog).toBeHidden({ timeout: 20_000 });
      await expect(consolePage.getByText(`${validBase}--${AZ_ID}--x-s3`, { exact: false }).first()).toBeVisible({
        timeout: 20_000,
      });
      await bucketsPage.createBucket(genBucket);
      const settingsPage = new BucketSettingsPage(consolePage);
      await settingsPage.open(genBucket);
      await expect(settingsPage.versioningSwitch).toBeVisible();
    } else {
      await consolePage.keyboard.press("Escape");
      await expect(consolePage.getByText(dirBucket, { exact: false }).first()).toBeVisible({ timeout: 20_000 });
      await expect(consolePage.getByText(genBucket, { exact: false }).first()).toBeVisible({ timeout: 20_000 });
      await expect(consolePage.getByText(legacyGeneralBucket, { exact: false }).first()).toBeVisible({ timeout: 20_000 });

      // Pre-existing legacy --x-s3 general bucket retains general bucket settings (versioning switch)
      const settingsPage = new BucketSettingsPage(consolePage);
      await settingsPage.open(legacyGeneralBucket);
      await expect(settingsPage.versioningSwitch).toBeVisible();
    }
    expect(state.pageErrors).toEqual([]);
  });

  test("UI-03 verifies RenameObject and Append Data dialogs, failure input preservation, and unsupported settings hidden", async ({
    consolePage,
  }) => {
    const { suffix } = createTestData();
    const dirBase = `e2e-ops-${suffix}`;
    let dirBucket = `${dirBase}--${AZ_ID}--x-s3`;
    const primaryObject = `stream-${suffix}.bin`;
    const conflictObject = `conflict-${suffix}.bin`;

    const state = await setupExpressTestHarness(consolePage, {
      expressEnabled: true,
      directoryBuckets: [dirBucket],
      objects: { [primaryObject]: { size: 1024, etag: '"etag-stream-1"' } },
      failRenameStatus: 412,
      failAppendStatus: 400,
    });

    const bucketsPage = new BucketsPage(consolePage);
    if (LIVE_MODE) {
      await bucketsPage.open();
      dirBucket = await createDirectoryBucketViaUi(consolePage, bucketsPage, dirBase);
      await bucketsPage.openBucket(dirBucket);
      await uploadFixtureFile(consolePage, primaryObject, "initial-stream-bytes\n");
      await uploadFixtureFile(consolePage, conflictObject, "existing-target-bytes\n");
    }

    // Unsupported general-bucket settings must be strictly hidden on directory buckets
    await consolePage.goto(consolePath(`buckets/?bucket=${encodeURIComponent(dirBucket)}`), {
      waitUntil: "domcontentloaded",
    });
    const nav = consolePage.getByRole("navigation", { name: "Bucket navigation" });
    await expect(nav).toBeVisible();
    await expect(nav.getByRole("link", { name: /replication/i })).toHaveCount(0);
    await expect(consolePage.getByText("Bucket CORS", { exact: true })).toHaveCount(0);
    await expect(consolePage.getByRole("switch", { name: /versioning/i })).toHaveCount(0);
    await expect(consolePage.getByText(/Unsupported Directory Bucket Features/i)).toBeVisible();

    // Open directory bucket object browser and exercise native Rename dialog (strict assertions)
    await bucketsPage.openBucket(dirBucket);
    const rowActionBtn = consolePage.getByRole("button", { name: new RegExp(`^Actions:\\s*${primaryObject}`, "i") });
    await expect(rowActionBtn).toBeVisible({ timeout: 20_000 });
    await rowActionBtn.click();

    const renameItem = consolePage.getByRole("menuitem", { name: /^Rename$/i });
    await expect(renameItem).toBeVisible();
    await renameItem.click();

    const renameDialog = consolePage.getByRole("dialog").last();
    await expect(renameDialog).toBeVisible();
    const targetInput = renameDialog.locator("input[name='object-rename-name']");
    await expect(targetInput).toBeVisible();
    const renameTarget = LIVE_MODE ? conflictObject : "renamed.bin";
    await targetInput.fill(renameTarget);
    await renameDialog.getByRole("button", { name: /^Rename$/i }).click();

    if (!LIVE_MODE) {
      await expect.poll(() => state.renameCalls).toBe(1);
    }
    await expect(renameDialog).toBeVisible();
    await expect(renameDialog.getByRole("alert")).toBeVisible();
    await expect(targetInput).toHaveValue(renameTarget);
    await renameDialog.getByRole("button", { name: /^Cancel$/i }).click();
    await expect(renameDialog).toBeHidden();

    // Open Append Data dialog and verify InvalidWriteOffset preserves input without duplicate submit
    await rowActionBtn.click();
    const appendItem = consolePage.getByRole("menuitem", { name: /^Append Data$/i });
    await expect(appendItem).toBeVisible();
    await appendItem.click();

    const appendDialog = consolePage.getByRole("dialog").last();
    await expect(appendDialog).toBeVisible();
    const offsetInput = appendDialog.locator("#append-write-offset");
    const payloadInput = appendDialog.locator("#append-text-payload");
    await expect(offsetInput).toBeVisible();
    await expect(payloadInput).toBeVisible();
    await offsetInput.fill(LIVE_MODE ? "999999" : "1024");
    await payloadInput.fill("append-line-1\n");
    await appendDialog.getByRole("button", { name: /^Append Data$/i }).click();

    if (!LIVE_MODE) {
      await expect.poll(() => state.appendCalls).toBe(1);
    }
    await expect(appendDialog).toBeVisible();
    await expect(appendDialog.getByRole("alert")).toBeVisible();
    await expect(payloadInput).toHaveValue("append-line-1\n");
    expect(state.pageErrors).toEqual([]);
  });

  test("UI-04 verifies Access Points, Resource Tags, Inventory & Metrics, and strict token redaction across logs and DOM", async ({
    consolePage,
  }) => {
    const { suffix } = createTestData();
    const dirBase = `e2e-ctrl-${suffix}`;
    let dirBucket = `${dirBase}--${AZ_ID}--x-s3`;
    const apName = `e2eap-${suffix}--${AZ_ID}--xa-s3`;
    const bktArn = `arn:aws:s3express:${REGION}:${ACCOUNT_ID}:bucket/${dirBucket}`;

    const state = await setupExpressTestHarness(consolePage, {
      expressEnabled: true,
      directoryBuckets: [dirBucket],
      accessPoints: [{ name: apName, bucket: dirBucket, prefixes: ["scoped/"], permissions: ["GetObject", "PutObject"] }],
      tags: { [bktArn]: [{ key: "suite", value: "s3-express" }] },
    });

    if (LIVE_MODE) {
      const bucketsPage = new BucketsPage(consolePage);
      await bucketsPage.open();
      dirBucket = await createDirectoryBucketViaUi(consolePage, bucketsPage, dirBase);
    }

    await consolePage.goto(consolePath(`buckets/?bucket=${encodeURIComponent(dirBucket)}`), {
      waitUntil: "domcontentloaded",
    });

    // Strictly assert real directory bucket settings sections are visible
    const apSection = consolePage.locator("#access-points");
    await expect(apSection).toBeVisible({ timeout: 20_000 });
    const tagsSection = consolePage.locator("#express-tags");
    await expect(tagsSection).toBeVisible({ timeout: 20_000 });
    const invSection = consolePage.locator("#inventory-metrics");
    await expect(invSection).toBeVisible({ timeout: 20_000 });
    await expect(consolePage.locator("#data-protection")).toContainText(/SSE-S3|AES256|SSE-KMS/i);

    if (!LIVE_MODE) {
      await expect(apSection.getByText(apName, { exact: false }).first()).toBeVisible();
      await expect(tagsSection.getByText("s3-express", { exact: false }).first()).toBeVisible();
    }

    // Strict token & credential redaction audit across browser console, page errors, and visible DOM
    const domText = await consolePage.locator("body").innerText();
    const leaks = assertNoSensitiveLeaks(
      [...state.consoleMessages, ...state.pageErrors, domText],
      [state.sessionTokenFixture, state.secretKeyFixture, state.accessKeyFixture],
    );
    expect(leaks, `Sensitive Express credentials leaked in console/DOM: ${leaks.join("; ")}`).toEqual([]);
    expect(state.pageErrors).toEqual([]);
  });
});
