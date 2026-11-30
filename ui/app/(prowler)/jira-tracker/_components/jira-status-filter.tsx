import Link from "next/link";

import { cn } from "@/lib/utils";
import {
  JIRA_TICKET_CATEGORY,
  JIRA_TRACKER_PATH,
  type JiraTicketCategory,
  type JiraTicketsOverview,
} from "@/types/jira-tracker";

interface JiraStatusFilterProps {
  active?: JiraTicketCategory;
  overview: JiraTicketsOverview;
}

/** Tabs that narrow the table to one status bucket; the choice lives in the URL. */
export const JiraStatusFilter = ({
  active,
  overview,
}: JiraStatusFilterProps) => {
  const tabs: { id?: JiraTicketCategory; label: string; count: number }[] = [
    { label: "All", count: overview.total },
    {
      id: JIRA_TICKET_CATEGORY.TODO,
      label: "To do",
      count: overview.by_category.todo,
    },
    {
      id: JIRA_TICKET_CATEGORY.IN_PROGRESS,
      label: "In progress",
      count: overview.by_category.in_progress,
    },
    {
      id: JIRA_TICKET_CATEGORY.DONE,
      label: "Done",
      count: overview.by_category.done,
    },
  ];
  if (overview.by_category.unknown > 0) {
    tabs.push({
      id: JIRA_TICKET_CATEGORY.UNKNOWN,
      label: "Unknown",
      count: overview.by_category.unknown,
    });
  }

  return (
    <nav aria-label="Filter tickets by status" className="flex flex-wrap gap-2">
      {tabs.map((tab) => {
        const isActive = tab.id === active;
        return (
          <Link
            key={tab.label}
            href={
              tab.id
                ? `${JIRA_TRACKER_PATH}?status=${tab.id}`
                : JIRA_TRACKER_PATH
            }
            aria-current={isActive ? "page" : undefined}
            className={cn(
              "rounded-md border px-3 py-1.5 text-sm transition-colors",
              isActive
                ? "border-button-primary text-text-neutral-primary font-medium"
                : "border-border-neutral-secondary text-text-neutral-secondary hover:text-text-neutral-primary",
            )}
          >
            {tab.label}{" "}
            <span className="tabular-nums opacity-70">{tab.count}</span>
          </Link>
        );
      })}
    </nav>
  );
};
