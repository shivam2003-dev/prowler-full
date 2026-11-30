import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import {
  JIRA_DISPATCH_TARGET,
  JIRA_TARGET_SELECTION_KIND,
} from "@/types/integrations";
import type {
  JiraTicket,
  JiraTicketRecommendation,
  JiraTicketsOverview,
} from "@/types/jira-tracker";

const { openJiraDispatchMock } = vi.hoisted(() => ({
  openJiraDispatchMock: vi.fn(),
}));

vi.mock("@/store", () => ({
  useJiraDispatchStore: (
    selector: (state: {
      openJiraDispatch: typeof openJiraDispatchMock;
    }) => unknown,
  ) => selector({ openJiraDispatch: openJiraDispatchMock }),
}));

import { JiraRecommendations } from "./jira-recommendations";
import { JiraStatusFilter } from "./jira-status-filter";
import { JiraTicketsTable } from "./jira-tickets-table";
import { JiraTrackerSummary } from "./jira-tracker-summary";

const overview: JiraTicketsOverview = {
  total: 6,
  open: 4,
  by_category: { todo: 3, in_progress: 1, done: 2, unknown: 0 },
  open_by_severity: { critical: 1, high: 3 },
  open_by_project: { DEVO: 4 },
  oldest_open_at: null,
  last_synced_at: null,
};

const ticket = (
  overrides: Partial<JiraTicket["attributes"]> = {},
): JiraTicket => ({
  type: "jira-tickets",
  id: overrides.issue_key ?? "t-1",
  attributes: {
    issue_key: "DEVO-1",
    issue_url: "https://example.atlassian.net/browse/DEVO-1",
    project_key: "DEVO",
    issue_type: "Task",
    dispatch_mode: "grouped",
    check_id: "ec2_instance_port_ssh_exposed_to_internet",
    title: "SSH open to the internet",
    severity: "critical",
    findings_count: 107,
    status: "In Review",
    status_category: "in_progress",
    sync_error: "",
    last_synced_at: null,
    inserted_at: "2026-11-28T10:00:00Z",
    created_by: "Shivam Kumar",
    ...overrides,
  },
});

const recommendation: JiraTicketRecommendation = {
  check_id: "ecs_task_definitions_no_environment_secrets",
  title: "ECS task definition has no secrets in environment variables",
  severity: "critical",
  findings_count: 730,
  accounts_count: 12,
  exploitability: "exploitable",
  score: 100,
  reasons: ["Critical severity", "Part of an attack path rated exploitable"],
};

describe("JiraTrackerSummary", () => {
  it("shows how many tickets are open, moving and done", () => {
    render(<JiraTrackerSummary overview={overview} />);

    const summary = screen.getByRole("region", {
      name: /jira ticket summary/i,
    });
    expect(within(summary).getByText("Open").nextSibling).toHaveTextContent(
      "4",
    );
    expect(within(summary).getByText("To do").nextSibling).toHaveTextContent(
      "3",
    );
    expect(
      within(summary).getByText("In progress").nextSibling,
    ).toHaveTextContent("1");
    expect(within(summary).getByText("Done").nextSibling).toHaveTextContent(
      "2",
    );
    expect(within(summary).getByText(/open by jira project/i)).toBeVisible();
  });
});

describe("JiraStatusFilter", () => {
  it("marks the active status and links each tab to its filter", () => {
    render(<JiraStatusFilter active="done" overview={overview} />);

    expect(screen.getByRole("link", { name: /done 2/i })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(
      screen.getByRole("link", { name: /in progress 1/i }),
    ).toHaveAttribute("href", "/jira-tracker?status=in_progress");
    expect(screen.getByRole("link", { name: /all 6/i })).toHaveAttribute(
      "href",
      "/jira-tracker",
    );
    expect(screen.queryByRole("link", { name: /unknown/i })).toBeNull();
  });
});

describe("JiraTicketsTable", () => {
  it("links the ticket to Jira and shows Jira's own status name", () => {
    render(<JiraTicketsTable tickets={[ticket()]} />);

    const link = screen.getByRole("link", { name: /DEVO-1/ });
    expect(link).toHaveAttribute(
      "href",
      "https://example.atlassian.net/browse/DEVO-1",
    );
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(screen.getByText("In Review")).toBeVisible();
    expect(screen.getByText("SSH open to the internet")).toBeVisible();
    expect(screen.getByText("107")).toBeVisible();
  });

  it("explains a ticket whose status could not be read", () => {
    render(
      <JiraTicketsTable
        tickets={[
          ticket({
            status: "",
            status_category: "unknown",
            sync_error: "This issue no longer exists in Jira.",
          }),
        ]}
      />,
    );

    expect(screen.getByText("Unknown")).toBeVisible();
    expect(
      screen.getByText("This issue no longer exists in Jira."),
    ).toBeVisible();
  });
});

describe("JiraRecommendations", () => {
  it("opens the send-to-Jira dialog for the whole check", async () => {
    const user = userEvent.setup();
    render(
      <JiraRecommendations recommendations={[recommendation]} canCreate />,
    );

    expect(screen.getByText("Score 100")).toBeVisible();
    expect(screen.getByText("Exploitable")).toBeVisible();
    await user.click(screen.getByRole("button", { name: /create ticket/i }));

    expect(openJiraDispatchMock).toHaveBeenCalledWith(
      expect.objectContaining({
        selection: {
          kind: JIRA_TARGET_SELECTION_KIND.SINGLE,
          targetId: recommendation.check_id,
          targetType: JIRA_DISPATCH_TARGET.CHECK_ID,
        },
        isFindingGroupSelection: true,
        selectedResourceCount: 730,
      }),
    );
  });

  it("does not offer ticket creation without the permission", () => {
    render(
      <JiraRecommendations
        recommendations={[recommendation]}
        canCreate={false}
      />,
    );

    expect(
      screen.getByRole("button", { name: /create ticket/i }),
    ).toBeDisabled();
  });

  it("says so when there is nothing to recommend", () => {
    render(<JiraRecommendations recommendations={[]} canCreate />);

    expect(screen.getByText(/nothing to recommend/i)).toBeVisible();
  });
});
