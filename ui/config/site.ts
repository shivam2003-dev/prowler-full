import { isCloud } from "@/lib/shared/env";

export type SiteConfig = typeof siteConfig;

export const siteConfig = {
  name: isCloud() ? "Prowler Cloud" : "Prawler Cloud Scan",
  description:
    "Prawler Cloud Scan is a self-hosted cloud security posture platform: continuous security and compliance scanning, findings triage, reports and integrations across cloud accounts.",
};
