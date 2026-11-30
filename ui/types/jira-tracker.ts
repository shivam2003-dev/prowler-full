export const JIRA_TRACKER_PATH = "/jira-tracker";

export const JIRA_TICKET_CATEGORY = {
  TODO: "todo",
  IN_PROGRESS: "in_progress",
  DONE: "done",
  UNKNOWN: "unknown",
} as const;

export type JiraTicketCategory =
  (typeof JIRA_TICKET_CATEGORY)[keyof typeof JIRA_TICKET_CATEGORY];

export interface JiraTicketAttributes {
  issue_key: string;
  issue_url: string;
  project_key: string;
  issue_type: string;
  dispatch_mode: string;
  check_id: string;
  title: string;
  severity: string;
  findings_count: number;
  status: string;
  status_category: JiraTicketCategory;
  sync_error: string;
  last_synced_at: string | null;
  inserted_at: string;
  created_by: string;
}

export interface JiraTicket {
  type: "jira-tickets";
  id: string;
  attributes: JiraTicketAttributes;
}

export interface JiraTicketsResponse {
  data: JiraTicket[];
  meta: { total: number; returned: number };
}

export interface JiraTicketsOverview {
  total: number;
  open: number;
  by_category: Record<JiraTicketCategory, number>;
  open_by_severity: Record<string, number>;
  open_by_project: Record<string, number>;
  oldest_open_at: string | null;
  last_synced_at: string | null;
}

export interface JiraTicketRecommendation {
  check_id: string;
  title: string;
  severity: string;
  findings_count: number;
  accounts_count: number;
  /** "exploitable", "likely" or "" when the check is in no attack path. */
  exploitability: string;
  /** 0-100, rule-based. */
  score: number;
  reasons: string[];
}

export const JIRA_TICKET_CATEGORY_LABELS: Record<JiraTicketCategory, string> = {
  todo: "To do",
  in_progress: "In progress",
  done: "Done",
  unknown: "Unknown",
};
