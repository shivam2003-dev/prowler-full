import { renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { PAID_PLAN_UPGRADE_FEATURE } from "@/types/cloud-upgrade";

const { toastMock, openCloudUpgradeMock } = vi.hoisted(() => ({
  toastMock: vi.fn(),
  openCloudUpgradeMock: vi.fn(),
}));

vi.mock("@/components/shadcn/toast", () => ({ toast: toastMock }));
vi.mock("@/store", () => ({
  useCloudUpgradeStore: (
    selector: (state: {
      openCloudUpgrade: typeof openCloudUpgradeMock;
    }) => unknown,
  ) => selector({ openCloudUpgrade: openCloudUpgradeMock }),
}));

import {
  REPORT_DOWNLOAD_ADMIN_ONLY_MESSAGE,
  useReportDownload,
} from "./use-report-download";

describe("useReportDownload", () => {
  it("downloads when the user is allowed to", () => {
    // Given
    const download = vi.fn();
    const { result } = renderHook(() => useReportDownload(false));

    // When
    result.current(download);

    // Then
    expect(download).toHaveBeenCalledOnce();
    expect(toastMock).not.toHaveBeenCalled();
  });

  it("tells a self-hosted non-administrator why nothing downloads", () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "false");
    const download = vi.fn();
    const { result } = renderHook(() => useReportDownload(true));

    // When
    result.current(download);

    // Then
    expect(download).not.toHaveBeenCalled();
    expect(openCloudUpgradeMock).not.toHaveBeenCalled();
    expect(toastMock).toHaveBeenCalledWith(
      expect.objectContaining({
        description: REPORT_DOWNLOAD_ADMIN_ONLY_MESSAGE,
      }),
    );
  });

  it("offers the paid plan in Cloud", () => {
    // Given
    vi.stubEnv("UI_CLOUD_ENABLED", "true");
    const download = vi.fn();
    const { result } = renderHook(() => useReportDownload(true));

    // When
    result.current(download);

    // Then
    expect(download).not.toHaveBeenCalled();
    expect(openCloudUpgradeMock).toHaveBeenCalledWith(
      PAID_PLAN_UPGRADE_FEATURE.REPORT_DOWNLOAD,
    );
  });
});
