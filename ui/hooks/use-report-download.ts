import { toast } from "@/components/shadcn/toast";
import { isCloud } from "@/lib/shared/env";
import { useCloudUpgradeStore } from "@/store";
import { PAID_PLAN_UPGRADE_FEATURE } from "@/types/cloud-upgrade";

export const REPORT_DOWNLOAD_ADMIN_ONLY_MESSAGE =
  "Only administrators can download reports.";

/**
 * Wraps report downloads for users who may not download.
 * Cloud: subscription-only tenants get the paid plan upgrade.
 * Self-hosted: non-administrators are told why nothing downloads.
 */
export const useReportDownload = (subscriptionOnly = false) => {
  const openCloudUpgrade = useCloudUpgradeStore(
    (state) => state.openCloudUpgrade,
  );

  return (download: () => void | Promise<void>) => {
    if (subscriptionOnly) {
      if (isCloud()) {
        openCloudUpgrade(PAID_PLAN_UPGRADE_FEATURE.REPORT_DOWNLOAD);
      } else {
        toast({
          variant: "destructive",
          title: "Administrators only",
          description: REPORT_DOWNLOAD_ADMIN_ONLY_MESSAGE,
        });
      }
      return;
    }

    return download();
  };
};
