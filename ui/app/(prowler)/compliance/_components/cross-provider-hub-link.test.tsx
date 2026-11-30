import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { CrossProviderHubLink } from "./cross-provider-hub-link";

describe("CrossProviderHubLink", () => {
  it("links nowhere outside Cloud", () => {
    // Given / When
    const { container } = render(
      <CrossProviderHubLink complianceId="cis_controls_8.1" />,
    );

    // Then
    expect(container).toBeEmptyDOMElement();
  });

  it("opens the framework page in Prowler Hub safely in Cloud", () => {
    // Given / When
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    render(<CrossProviderHubLink complianceId="cis_controls_8.1" />);

    // Then
    const link = screen.getByRole("link", { name: /view on prowler hub/i });
    expect(link).toHaveAttribute(
      "href",
      "https://hub.prowler.com/compliance/cis_controls_8.1",
    );
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
  });
});
