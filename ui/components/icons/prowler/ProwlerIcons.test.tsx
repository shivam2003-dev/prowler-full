import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ProwlerBrand } from "./ProwlerIcons";

describe("ProwlerBrand", () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllEnvs();
  });

  it("should render the Prawler Cloud Scan lockups outside Cloud", () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "false");

    // When
    render(<ProwlerBrand />);

    // Then
    const logo = screen.getByRole("img", { name: "Prawler Cloud Scan" });
    const sources = Array.from(logo.querySelectorAll("img"), (image) =>
      image.getAttribute("src"),
    );

    expect(sources).toEqual([
      "/logos/prawler-cloud-scan-light.svg",
      "/logos/prawler-cloud-scan-dark.svg",
    ]);
  });

  it("should render the Prowler Cloud lockups in Cloud", () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");

    // When
    render(<ProwlerBrand />);

    // Then
    const logo = screen.getByRole("img", { name: "Prowler Cloud" });
    const sources = Array.from(logo.querySelectorAll("img"), (image) =>
      image.getAttribute("src"),
    );

    expect(sources).toEqual([
      "/logos/prowler-cloud-light.svg",
      "/logos/prowler-cloud-dark.svg",
    ]);
  });
});
