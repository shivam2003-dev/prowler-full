import { SquareArrowOutUpRight } from "lucide-react";
import Link from "next/link";

import { Button } from "@/components/shadcn/button/button";
import { isCloud } from "@/lib/shared/env";

interface CrossProviderHubLinkProps {
  complianceId: string;
}

/**
 * Links a framework to its page on Prowler Hub, an external Prowler site.
 * The self-hosted build is an internal tool and does not link out to it.
 */
export const CrossProviderHubLink = ({
  complianceId,
}: CrossProviderHubLinkProps) => {
  if (!isCloud()) return null;

  return (
    <Button variant="link" size="link-xs" asChild>
      <Link
        href={`https://hub.prowler.com/compliance/${encodeURIComponent(complianceId)}`}
        target="_blank"
        rel="noopener noreferrer"
        prefetch={false}
      >
        View on Prowler Hub
        <SquareArrowOutUpRight />
      </Link>
    </Button>
  );
};
