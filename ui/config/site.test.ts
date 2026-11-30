import { afterEach, describe, expect, it, vi } from "vitest";

describe("siteConfig", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it("names the self-hosted application Prawler Cloud Scan", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "false");

    // When
    const { siteConfig } = await import("./site");

    // Then
    expect(siteConfig.name).toBe("Prawler Cloud Scan");
  });

  it("keeps the Prowler Cloud name in Cloud", async () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");

    // When
    const { siteConfig } = await import("./site");

    // Then
    expect(siteConfig.name).toBe("Prowler Cloud");
  });
});
