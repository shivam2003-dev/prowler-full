import { isCloud } from "@/lib/shared/env";

const ADMIN_ONLY_ERROR = "Only administrators can download reports.";
const SUBSCRIPTION_ERROR = "Report downloads require an active subscription.";

export const REPORT_DOWNLOAD_LOCKED_ERROR = isCloud()
  ? SUBSCRIPTION_ERROR
  : ADMIN_ONLY_ERROR;

/**
 * Whether the signed-in user may not download reports.
 *
 * Self-hosted: downloads are for account administrators (`manage_account`),
 * and the API enforces the same rule. The Prowler Cloud overlay replaces this
 * body with its billing lookup.
 */
export const isReportDownloadLocked = async (): Promise<boolean> => {
  if (isCloud()) return false;
  // Loaded on demand: next-auth must not be pulled into every importer.
  const { auth } = await import("@/auth.config");
  const session = await auth();
  return session?.user?.permissions?.manage_account !== true;
};
