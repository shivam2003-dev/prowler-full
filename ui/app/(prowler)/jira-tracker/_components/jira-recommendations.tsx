"use client";

import { Ticket } from "lucide-react";

import { Badge } from "@/components/shadcn/badge/badge";
import { Button } from "@/components/shadcn/button/button";
import { Card, CardContent } from "@/components/shadcn/card/card";
import { SeverityBadge } from "@/components/shadcn/table/severity-badge";
import type { Severity } from "@/components/shadcn/table/severity-badge";
import { useJiraDispatchStore } from "@/store";
import {
  JIRA_DISPATCH_TARGET,
  JIRA_TARGET_SELECTION_KIND,
} from "@/types/integrations";
import type { JiraTicketRecommendation } from "@/types/jira-tracker";

const EXPLOITABILITY_LABEL: Record<string, string> = {
  exploitable: "Exploitable",
  likely: "Likely exploitable",
};

/**
 * Failing checks that have no open ticket, most urgent first. The score is
 * rule-based (severity, attack-path verdict, spread) and computed on our data.
 */
export const JiraRecommendations = ({
  recommendations,
  canCreate,
}: {
  recommendations: JiraTicketRecommendation[];
  canCreate: boolean;
}) => {
  const openJiraDispatch = useJiraDispatchStore(
    (state) => state.openJiraDispatch,
  );

  if (recommendations.length === 0) {
    return (
      <p className="text-text-neutral-tertiary text-sm">
        Nothing to recommend: every critical, high and medium failing check
        already has an open ticket, or there are no such findings.
      </p>
    );
  }

  return (
    <ul className="flex flex-col gap-3">
      {recommendations.map((item) => (
        <li key={item.check_id}>
          <Card variant="base" padding="lg">
            <CardContent className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="flex min-w-0 flex-col gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    variant="tag"
                    aria-label={`Priority score ${item.score}`}
                  >
                    Score {item.score}
                  </Badge>
                  <SeverityBadge severity={item.severity as Severity} />
                  {EXPLOITABILITY_LABEL[item.exploitability] && (
                    <Badge variant="error">
                      {EXPLOITABILITY_LABEL[item.exploitability]}
                    </Badge>
                  )}
                </div>
                <h3 className="text-text-neutral-primary truncate text-sm font-medium">
                  {item.title}
                </h3>
                <p className="text-text-neutral-tertiary text-xs">
                  {item.reasons.join(" · ")}
                </p>
              </div>
              <Button
                type="button"
                className="shrink-0"
                disabled={!canCreate}
                title={
                  canCreate
                    ? undefined
                    : "Your role needs the Manage Integrations permission."
                }
                onClick={() =>
                  openJiraDispatch({
                    selection: {
                      kind: JIRA_TARGET_SELECTION_KIND.SINGLE,
                      targetId: item.check_id,
                      targetType: JIRA_DISPATCH_TARGET.CHECK_ID,
                    },
                    findingTitle: item.title,
                    selectedResourceCount: item.findings_count,
                    isFindingGroupSelection: true,
                  })
                }
              >
                <Ticket aria-hidden className="size-4" />
                Create ticket
              </Button>
            </CardContent>
          </Card>
        </li>
      ))}
    </ul>
  );
};
