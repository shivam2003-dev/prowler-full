import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

const { cancelScanMock, toastMock, refreshMock } = vi.hoisted(() => ({
  cancelScanMock: vi.fn(),
  toastMock: vi.fn(),
  refreshMock: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: refreshMock }),
}));
vi.mock("@/actions/scans", () => ({ cancelScan: cancelScanMock }));
vi.mock("@/components/shadcn", () => ({
  useToast: () => ({ toast: toastMock }),
}));

import { CancelScanDialog } from "./cancel-scan-dialog";

const renderDialog = (onOpenChange = vi.fn()) => {
  render(
    <CancelScanDialog
      open
      onOpenChange={onOpenChange}
      scanId="scan-1"
      scanLabel="Aggregator"
    />,
  );
  return onOpenChange;
};

describe("CancelScanDialog", () => {
  it("cancels the scan after confirmation and reloads the list", async () => {
    // Given
    cancelScanMock.mockResolvedValue({ success: true });
    const user = userEvent.setup();
    const onOpenChange = renderDialog();

    // When
    await user.click(screen.getByRole("button", { name: "Cancel scan" }));

    // Then
    expect(cancelScanMock).toHaveBeenCalledWith("scan-1");
    expect(onOpenChange).toHaveBeenCalledWith(false);
    expect(refreshMock).toHaveBeenCalled();
    expect(toastMock).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Scan cancelled" }),
    );
  });

  it("leaves the scan alone when the user keeps it", async () => {
    // Given
    const user = userEvent.setup();
    renderDialog();

    // When
    await user.click(screen.getByRole("button", { name: "Keep scan" }));

    // Then
    expect(cancelScanMock).not.toHaveBeenCalled();
  });

  it("reports why a scan could not be cancelled", async () => {
    // Given
    cancelScanMock.mockResolvedValue({
      error: "This scan has already finished.",
    });
    const user = userEvent.setup();
    renderDialog();

    // When
    await user.click(screen.getByRole("button", { name: "Cancel scan" }));

    // Then
    expect(toastMock).toHaveBeenCalledWith(
      expect.objectContaining({
        variant: "destructive",
        description: "This scan has already finished.",
      }),
    );
    expect(refreshMock).not.toHaveBeenCalled();
  });
});
