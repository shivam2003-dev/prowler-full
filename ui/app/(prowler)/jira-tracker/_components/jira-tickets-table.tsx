import { SquareArrowOutUpRight } from "lucide-react";

import { Badge } from "@/components/shadcn/badge/badge";
import { SeverityBadge } from "@/components/shadcn/table/severity-badge";
import type { Severity } from "@/components/shadcn/table/severity-badge";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/shadcn/table/table";
import {
  JIRA_TICKET_CATEGORY,
  JIRA_TICKET_CATEGORY_LABELS,
  type JiraTicket,
  type JiraTicketCategory,
} from "@/types/jira-tracker";

const CATEGORY_VARIANT: Record<
  JiraTicketCategory,
  "tag" | "info" | "success" | "warning"
> = {
  [JIRA_TICKET_CATEGORY.TODO]: "tag",
  [JIRA_TICKET_CATEGORY.IN_PROGRESS]: "info",
  [JIRA_TICKET_CATEGORY.DONE]: "success",
  [JIRA_TICKET_CATEGORY.UNKNOWN]: "warning",
};

const formatDate = (iso: string) =>
  new Date(iso).toLocaleDateString("en-GB", {
    day: "2-digit",
    month: "short",
    year: "numeric",
  });

/** Jira's own status name, coloured by which of the three buckets it is in. */
const StatusCell = ({ ticket }: { ticket: JiraTicket }) => {
  const { status, status_category: category, sync_error } = ticket.attributes;
  return (
    <div className="flex flex-col gap-1">
      <Badge variant={CATEGORY_VARIANT[category] ?? "tag"}>
        {status || JIRA_TICKET_CATEGORY_LABELS[category] || "Unknown"}
      </Badge>
      {sync_error && (
        <span className="text-text-warning-primary max-w-56 text-xs">
          {sync_error}
        </span>
      )}
    </div>
  );
};

export const JiraTicketsTable = ({ tickets }: { tickets: JiraTicket[] }) => (
  <Table aria-label="Jira tickets">
    <TableHeader>
      <TableRow>
        <TableHead>Ticket</TableHead>
        <TableHead>What it covers</TableHead>
        <TableHead>Status</TableHead>
        <TableHead>Severity</TableHead>
        <TableHead className="text-right">Findings</TableHead>
        <TableHead>Created</TableHead>
      </TableRow>
    </TableHeader>
    <TableBody>
      {tickets.map((ticket) => {
        const a = ticket.attributes;
        return (
          <TableRow key={ticket.id}>
            <TableCell>
              <a
                href={a.issue_url}
                target="_blank"
                rel="noopener noreferrer"
                className="text-button-tertiary inline-flex items-center gap-1 font-medium hover:underline"
              >
                {a.issue_key}
                <SquareArrowOutUpRight className="size-3" aria-hidden />
                <span className="sr-only">(opens Jira in a new tab)</span>
              </a>
              <div className="text-text-neutral-tertiary text-xs">
                {a.issue_type}
              </div>
            </TableCell>
            <TableCell className="max-w-md">
              <div className="text-text-neutral-primary truncate text-sm">
                {a.title || a.check_id || "Finding"}
              </div>
              {a.check_id && (
                <div className="text-text-neutral-tertiary truncate font-mono text-xs">
                  {a.check_id}
                </div>
              )}
            </TableCell>
            <TableCell>
              <StatusCell ticket={ticket} />
            </TableCell>
            <TableCell>
              {a.severity ? (
                <SeverityBadge severity={a.severity as Severity} />
              ) : (
                <span className="text-text-neutral-tertiary">-</span>
              )}
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {a.findings_count.toLocaleString()}
            </TableCell>
            <TableCell>
              <div className="text-sm">{formatDate(a.inserted_at)}</div>
              {a.created_by && (
                <div className="text-text-neutral-tertiary text-xs">
                  by {a.created_by}
                </div>
              )}
            </TableCell>
          </TableRow>
        );
      })}
    </TableBody>
  </Table>
);
