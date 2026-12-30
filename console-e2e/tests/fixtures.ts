import { expect, Page, test as base } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { consolePath } from "./console-path";
import { LoginPage } from "./pages/login-page";

type ConsoleFixtures = {
  consolePage: Page;
};

export const test = base.extend<ConsoleFixtures>({
  consolePage: async ({ page }, use) => {
    await new LoginPage(page).login();
    await use(page);
  },
});

export const bucketTest = test.extend({
  page: async ({ page, baseURL }, use) => {
    // Serve the exported Console on the same origin as RustFS. Login, permissions,
    // Admin and S3 requests still go to the disposable server.
    const dist = process.env.BUCKET_CONSOLE_DIST;
    if (dist) {
      const root = fs.realpathSync(dist);
      if (!baseURL) throw new Error("A Console base URL is required for the static export");
      const origin = new URL(baseURL).origin;
      const prefix = consolePath("");
      await page.route(
        (url) => url.origin === origin && url.pathname.startsWith(prefix) && url.pathname !== consolePath("version"),
        async (route) => {
          if (route.request().method() !== "GET") return route.fallback();
          const name = new URL(route.request().url()).pathname.slice(prefix.length);
          const asset = path.join(root, name, !name || name.endsWith("/") ? "index.html" : "");
          if (!fs.existsSync(asset)) return route.fulfill({ status: 404 });
          const file = fs.realpathSync(asset);
          if (!file.startsWith(root + path.sep) || !fs.statSync(file).isFile()) return route.fulfill({ status: 404 });
          await route.fulfill({ path: file });
        },
      );
    }
    await use(page);
  },
});

export { expect };
