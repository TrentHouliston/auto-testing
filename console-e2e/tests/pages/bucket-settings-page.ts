import { expect, Locator, Page } from "@playwright/test";

export class BucketSettingsPage {
  constructor(private readonly page: Page) {}

  get versioningSwitch(): Locator {
    return this.page.getByRole("switch", { name: /versioning/i });
  }

  async openFromBucketList(bucketName: string): Promise<void> {
    const row = this.page.getByRole("row").filter({ has: this.page.getByText(bucketName, { exact: true }) });
    // Use the Console's own navigation. A full reload starts a new account
    // refresh that can invalidate the settings page's permission checks.
    await row.getByRole("button", { name: "Settings", exact: true }).click();
    await expect(this.page).toHaveURL((url) => url.searchParams.get("bucket") === bucketName);
    await expect(
      this.page.getByRole("navigation", { name: "Bucket navigation" }).getByRole("link", { name: "Bucket Settings" }),
    ).toBeVisible();
  }

  async openCustomPolicyEditor(): Promise<Locator> {
    await this.page.getByRole("button", { name: /edit access policy/i }).click();
    const dialog = this.page.getByRole("dialog").first();
    await expect(dialog.getByRole("heading", { name: /set policy/i })).toBeVisible();
    await dialog.getByRole("combobox").click();
    await this.page.getByRole("option", { name: /^custom$/i }).click();
    return dialog;
  }
}
