import { Ticket } from "lucide-react";
import Link from "next/link";
import { Suspense } from "react";

import {
  getJiraTicketRecommendations,
  getJiraTickets,
  getJiraTicketsOverview,
} from "@/actions/jira-tracker/jira-tracker";
import { auth } from "@/auth.config";
import { Alert, AlertDescription } from "@/components/shadcn";
import { ContentLayout } from "@/components/shadcn/content-layout";
import type { SearchParamsProps } from "@/types";
import {
  JIRA_TICKET_CATEGORY,
  type JiraTicketCategory,
} from "@/types/jira-tracker";

import { JiraRecommendations } from "./_components/jira-recommendations";
import { JiraStatusFilter } from "./_components/jira-status-filter";
import { JiraSyncButton } from "./_components/jira-sync-button";
import { JiraTicketsTable } from "./_components/jira-tickets-table";
import { JiraTrackerSummary } from "./_components/jira-tracker-summary";

const CATEGORIES = new Set<string>(Object.values(JIRA_TICKET_CATEGORY));

const parseCategory = (value: unknown): JiraTicketCategory | undefined =>
  typeof value === "string" && CATEGORIES.has(value)
    ? (value as JiraTicketCategory)
    : undefined;

const formatDateTime = (iso: string) =>
  new Date(iso).toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });

async function JiraTrackerContent({
  searchParams,
}: {
  searchParams: SearchParamsProps;
}) {
  const category = parseCategory(searchParams.status);
  const [session, overview, tickets, recommendations] = await Promise.all([
    auth(),
    getJiraTicketsOverview(),
    getJiraTickets({ category }),
    getJiraTicketRecommendations(),
  ]);
  const canManage = session?.user?.permissions?.manage_integrations === true;

  if (!overview || !tickets) {
    return (
      <Alert variant="error">
        <AlertDescription>
          Could not load the Jira tickets. Try again in a moment.
        </AlertDescription>
      </Alert>
    );
  }

  return (
    <div className="flex flex-col gap-8">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-text-neutral-tertiary text-sm">
          Tickets created from findings, with their status in Jira.
          {overview.last_synced_at
            ? ` Last refreshed ${formatDateTime(overview.last_synced_at)}.`
            : overview.total > 0
              ? " Not refreshed from Jira yet."
              : ""}
        </p>
        <JiraSyncButton disabled={!canManage || overview.total === 0} />
      </div>

      <JiraTrackerSummary overview={overview} />

      <section
        aria-labelledby="jira-tickets-heading"
        className="flex flex-col gap-4"
      >
        <h2
          id="jira-tickets-heading"
          className="text-text-neutral-primary text-base font-semibold"
        >
          Tickets
        </h2>
        <JiraStatusFilter active={category} overview={overview} />
        {tickets.data.length > 0 ? (
          <>
            <JiraTicketsTable tickets={tickets.data} />
            {tickets.meta.returned < tickets.meta.total && (
              <p className="text-text-neutral-tertiary text-xs">
                Showing the newest {tickets.meta.returned.toLocaleString()} of{" "}
                {tickets.meta.total.toLocaleString()} tickets.
              </p>
            )}
          </>
        ) : (
          <p className="text-text-neutral-tertiary text-sm">
            {overview.total === 0 ? (
              <>
                No tickets yet. Send a finding or a finding group to Jira from{" "}
                <Link href="/findings" className="underline">
                  Findings
                </Link>
                , or create one from the recommendations below. Tickets created
                before this page existed are not listed.
              </>
            ) : (
              "No tickets with this status."
            )}
          </p>
        )}
      </section>

      <section
        aria-labelledby="jira-recommended-heading"
        className="flex flex-col gap-4"
      >
        <div className="flex flex-col gap-1">
          <h2
            id="jira-recommended-heading"
            className="text-text-neutral-primary text-base font-semibold"
          >
            Recommended tickets
          </h2>
          <p className="text-text-neutral-tertiary text-sm">
            Failing checks without an open ticket, most urgent first. The score
            weighs severity, whether the check is part of an exploitable attack
            path, and how many resources and accounts it affects.
          </p>
        </div>
        {recommendations ? (
          <JiraRecommendations
            recommendations={recommendations}
            canCreate={canManage}
          />
        ) : (
          <Alert variant="error">
            <AlertDescription>
              Could not load the recommendations.
            </AlertDescription>
          </Alert>
        )}
      </section>
    </div>
  );
}

export default async function JiraTrackerPage({
  searchParams,
}: {
  searchParams: Promise<SearchParamsProps>;
}) {
  const resolvedSearchParams = await searchParams;

  return (
    <ContentLayout title="Jira Tracker" icon={<Ticket />}>
      <Suspense
        fallback={
          <p className="text-text-neutral-tertiary text-sm">
            Loading Jira tickets…
          </p>
        }
      >
        <JiraTrackerContent searchParams={resolvedSearchParams} />
      </Suspense>
    </ContentLayout>
  );
}
