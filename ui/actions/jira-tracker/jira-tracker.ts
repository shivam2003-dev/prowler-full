"use server";

import { revalidatePath } from "next/cache";

import { apiBaseUrl, getAuthHeaders } from "@/lib";
import { handleApiError, handleApiResponse } from "@/lib/server-actions-helper";
import {
  JIRA_TRACKER_PATH,
  type JiraTicketCategory,
  type JiraTicketRecommendation,
  type JiraTicketsOverview,
  type JiraTicketsResponse,
} from "@/types/jira-tracker";

export const getJiraTickets = async ({
  category,
  search,
}: {
  category?: JiraTicketCategory;
  search?: string;
} = {}): Promise<JiraTicketsResponse | undefined> => {
  const headers = await getAuthHeaders({ contentType: false });
  const url = new URL(`${apiBaseUrl}/jira-tickets`);
  if (category) url.searchParams.set("filter[status_category]", category);
  if (search?.trim()) url.searchParams.set("filter[search]", search.trim());

  try {
    const response = await fetch(url.toString(), { headers });
    const payload = await handleApiResponse(response);
    return Array.isArray(payload?.data) ? payload : undefined;
  } catch (error) {
    console.error("Error fetching Jira tickets:", error);
    return undefined;
  }
};

export const getJiraTicketsOverview = async (): Promise<
  JiraTicketsOverview | undefined
> => {
  const headers = await getAuthHeaders({ contentType: false });

  try {
    const response = await fetch(`${apiBaseUrl}/jira-tickets/overview`, {
      headers,
    });
    const payload = await handleApiResponse(response);
    return payload?.data?.attributes;
  } catch (error) {
    console.error("Error fetching the Jira tickets overview:", error);
    return undefined;
  }
};

export const getJiraTicketRecommendations = async (): Promise<
  JiraTicketRecommendation[] | undefined
> => {
  const headers = await getAuthHeaders({ contentType: false });

  try {
    const response = await fetch(`${apiBaseUrl}/jira-tickets/recommendations`, {
      headers,
    });
    const payload = await handleApiResponse(response);
    if (!Array.isArray(payload?.data)) return undefined;
    return payload.data.map(
      (item: { attributes: JiraTicketRecommendation }) => item.attributes,
    );
  } catch (error) {
    console.error("Error fetching Jira ticket recommendations:", error);
    return undefined;
  }
};

/** Asks the API to refresh every ticket's status from Jira. */
export const syncJiraTickets = async (): Promise<
  { success: true } | { success: false; error: string }
> => {
  const headers = await getAuthHeaders({ contentType: false });

  try {
    const response = await fetch(`${apiBaseUrl}/jira-tickets/sync`, {
      method: "POST",
      headers,
    });
    if (!response.ok) {
      return {
        success: false,
        error:
          response.status === 403
            ? "Your role needs the Manage Integrations permission to refresh from Jira."
            : "Could not start the refresh. Try again.",
      };
    }
    revalidatePath(JIRA_TRACKER_PATH);
    return { success: true };
  } catch (error) {
    return { success: false, error: handleApiError(error).error };
  }
};
