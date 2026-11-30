import { beforeEach, describe, expect, it, vi } from "vitest";

const { authMock } = vi.hoisted(() => ({ authMock: vi.fn() }));

vi.unmock("@/lib/report-download-access");
vi.mock("@/auth.config", () => ({ auth: authMock }));

import { isReportDownloadLocked } from "./report-download-access";

const sessionWith = (manageAccount: boolean) => ({
  user: { permissions: { manage_account: manageAccount } },
});

describe("isReportDownloadLocked", () => {
  beforeEach(() => {
    vi.stubEnv("UI_CLOUD_ENABLED", "false");
  });

  it("lets an account administrator download", async () => {
    authMock.mockResolvedValue(sessionWith(true));

    await expect(isReportDownloadLocked()).resolves.toBe(false);
  });

  it("locks downloads for a user without manage_account", async () => {
    authMock.mockResolvedValue(sessionWith(false));

    await expect(isReportDownloadLocked()).resolves.toBe(true);
  });

  it("locks downloads when there is no session", async () => {
    authMock.mockResolvedValue(null);

    await expect(isReportDownloadLocked()).resolves.toBe(true);
  });
});
