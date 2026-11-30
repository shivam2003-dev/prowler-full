"""Jira tracker: the tickets created from findings and what to ticket next."""

import math
from datetime import UTC, datetime

from api.models import Finding, Integration, Issue, JiraTicket, StatusChoices
from api.utils import initialize_prowler_integration
from django.db.models import Count
from prowler.lib.outputs.jira.models import (
    JiraIssueLookupOutcome,
    JiraIssueReference,
)

OPEN_CATEGORIES = (
    JiraTicket.StatusCategory.TODO,
    JiraTicket.StatusCategory.IN_PROGRESS,
    JiraTicket.StatusCategory.UNKNOWN,
)
# Jira groups every workflow status into one of these category keys.
JIRA_CATEGORY = {
    "new": JiraTicket.StatusCategory.TODO,
    "indeterminate": JiraTicket.StatusCategory.IN_PROGRESS,
    "done": JiraTicket.StatusCategory.DONE,
}

SEVERITY_SCORE = {"critical": 60, "high": 40, "medium": 20}
EXPLOITABILITY_SCORE = {"exploitable": 25, "likely": 15}
MAX_RECOMMENDATIONS = 25


def record_ticket(
    tenant_id: str,
    integration_id,
    *,
    issue_id: str,
    issue_key: str,
    issue_url: str,
    project_key: str,
    issue_type: str,
    dispatch_mode: str = "individual",
    check_id: str = "",
    title: str = "",
    severity: str = "",
    finding_uids: list[str] | None = None,
    created_by_id=None,
) -> JiraTicket:
    """Store a Jira issue that was just created. Safe to call twice."""
    finding_uids = list(finding_uids or [])
    ticket, _ = JiraTicket.objects.update_or_create(
        tenant_id=tenant_id,
        integration_id=integration_id,
        issue_id=str(issue_id),
        defaults={
            "issue_key": issue_key,
            "issue_url": issue_url,
            "project_key": project_key,
            "issue_type": issue_type,
            "dispatch_mode": dispatch_mode,
            "check_id": check_id or "",
            "title": (title or "")[:500],
            "severity": severity or "",
            "finding_uids": finding_uids,
            "findings_count": max(len(finding_uids), 1),
            "created_by_id": created_by_id,
        },
    )
    return ticket


def _apply(ticket: JiraTicket, result, now) -> None:
    outcome = result.outcome
    if result.current_issue_key and result.current_issue_key != ticket.issue_key:
        ticket.issue_key = result.current_issue_key
        if result.current_issue_url:
            ticket.issue_url = result.current_issue_url
    if outcome in (JiraIssueLookupOutcome.OPEN, JiraIssueLookupOutcome.DONE):
        ticket.status = result.status or ticket.status
        ticket.status_category = JIRA_CATEGORY.get(
            result.status_category or "",
            JiraTicket.StatusCategory.DONE
            if outcome == JiraIssueLookupOutcome.DONE
            else JiraTicket.StatusCategory.UNKNOWN,
        )
        ticket.sync_error = ""
        ticket.last_synced_at = now
    elif outcome == JiraIssueLookupOutcome.MISSING:
        ticket.status_category = JiraTicket.StatusCategory.UNKNOWN
        ticket.sync_error = "This issue no longer exists in Jira."
        ticket.last_synced_at = now
    elif outcome == JiraIssueLookupOutcome.MOVED:
        ticket.sync_error = ""
        ticket.last_synced_at = now
    else:
        # Forbidden or a failed lookup: keep the last known status.
        ticket.sync_error = (
            result.error_message or "Jira did not return this issue's status."
        )[:255]


def sync(tenant_id: str) -> int:
    """Refresh every ticket's status from Jira. Returns how many were checked.

    Must run inside the tenant's RLS transaction.
    """
    now = datetime.now(UTC)
    checked = 0
    tickets = list(JiraTicket.objects.filter(tenant_id=tenant_id))
    by_integration: dict = {}
    for ticket in tickets:
        by_integration.setdefault(ticket.integration_id, []).append(ticket)

    for integration_id, group in by_integration.items():
        try:
            jira = initialize_prowler_integration(
                Integration.objects.get(id=integration_id)
            )
            results = jira.get_issues_status(
                [JiraIssueReference(t.issue_id, t.issue_key) for t in group]
            )
        except Exception:  # noqa: BLE001 - one broken integration must not stop the rest
            for ticket in group:
                ticket.sync_error = "Could not reach Jira with this integration."
            results = []
        by_issue_id = {result.reference.issue_id: result for result in results}
        for ticket in group:
            result = by_issue_id.get(ticket.issue_id)
            if result is not None:
                _apply(ticket, result, now)
            checked += 1
        JiraTicket.objects.bulk_update(
            group,
            [
                "issue_key",
                "issue_url",
                "status",
                "status_category",
                "sync_error",
                "last_synced_at",
                "updated_at",
            ],
        )
    return checked


def overview(tickets) -> dict:
    """Counts for the dashboard, from an already-scoped ticket queryset."""
    by_category = dict.fromkeys(JiraTicket.StatusCategory.values, 0)
    for row in tickets.values("status_category").annotate(count=Count("id")):
        by_category[row["status_category"]] = row["count"]
    open_tickets = tickets.filter(status_category__in=OPEN_CATEGORIES)
    open_by_severity = {
        row["severity"]: row["count"]
        for row in open_tickets.exclude(severity="")
        .values("severity")
        .annotate(count=Count("id"))
    }
    by_project = {
        row["project_key"]: row["count"]
        for row in open_tickets.values("project_key").annotate(count=Count("id"))
    }
    last_synced = (
        tickets.exclude(last_synced_at=None)
        .order_by("-last_synced_at")
        .values_list("last_synced_at", flat=True)
        .first()
    )
    oldest_open = open_tickets.order_by("inserted_at").first()
    return {
        "total": sum(by_category.values()),
        "open": sum(by_category[c] for c in OPEN_CATEGORIES),
        "by_category": by_category,
        "open_by_severity": open_by_severity,
        "open_by_project": by_project,
        "oldest_open_at": oldest_open.inserted_at if oldest_open else None,
        "last_synced_at": last_synced,
    }


def _exploitability(tenant_id: str, latest_scan_ids: list) -> dict[str, str]:
    """check_id -> the strongest exploitability verdict of an issue it is part of."""
    verdicts: dict[str, str] = {}
    for verdict in ("likely", "exploitable"):  # the stronger one wins, last
        uids = {
            uid
            for finding_uids in Issue.objects.filter(
                tenant_id=tenant_id, verdict=verdict
            ).values_list("finding_uids", flat=True)
            for uid in finding_uids
        }
        if not uids:
            continue
        for check_id in (
            Finding.all_objects.filter(
                tenant_id=tenant_id, scan_id__in=latest_scan_ids, uid__in=uids
            )
            .values_list("check_id", flat=True)
            .distinct()
        ):
            verdicts[check_id] = verdict
    return verdicts


def _score(severity: str, exploitability: str, findings: int, accounts: int) -> int:
    spread = min(10, round(math.log2(findings + 1) * 2)) + min(5, accounts - 1)
    return min(
        100,
        SEVERITY_SCORE.get(severity, 0)
        + EXPLOITABILITY_SCORE.get(exploitability, 0)
        + spread,
    )


def _reasons(severity: str, exploitability: str, findings: int, accounts: int) -> list:
    reasons = [f"{severity.capitalize()} severity"]
    if exploitability == "exploitable":
        reasons.append("Part of an attack path rated exploitable")
    elif exploitability == "likely":
        reasons.append("Part of an attack path rated likely exploitable")
    reasons.append(
        f"{findings} failing resource{'s' if findings != 1 else ''}"
        + (f" across {accounts} accounts" if accounts > 1 else "")
    )
    return reasons


def recommendations(tenant_id: str, visible_scans) -> list[dict]:
    """Checks that deserve a Jira ticket and do not have an open one.

    The ranking is rule-based and runs on our own data: severity, whether the
    check is part of an attack path the issue engine rates exploitable, and how
    many resources and accounts it fails on. Nothing is sent to an AI provider.
    Must run inside the tenant's RLS transaction.
    """
    latest_scan_ids = visible_scans.latest_ids_per_provider()
    if not latest_scan_ids:
        return []
    tracked = set(
        JiraTicket.objects.filter(
            tenant_id=tenant_id, status_category__in=OPEN_CATEGORIES
        )
        .exclude(check_id="")
        .values_list("check_id", flat=True)
    )
    findings = Finding.all_objects.filter(
        tenant_id=tenant_id,
        scan_id__in=latest_scan_ids,
        status=StatusChoices.FAIL,
        muted=False,
        severity__in=list(SEVERITY_SCORE),
    )
    rows = findings.values("check_id", "severity").annotate(
        findings=Count("id"), accounts=Count("scan__provider_id", distinct=True)
    )
    by_check: dict[str, dict] = {}
    for row in rows:
        if row["check_id"] in tracked:
            continue
        current = by_check.get(row["check_id"])
        if current is None:
            by_check[row["check_id"]] = dict(row)
            continue
        # One check normally has one severity; if not, keep the worst.
        if SEVERITY_SCORE[row["severity"]] > SEVERITY_SCORE[current["severity"]]:
            current["severity"] = row["severity"]
        current["findings"] += row["findings"]
        current["accounts"] = max(current["accounts"], row["accounts"])

    verdicts = _exploitability(tenant_id, latest_scan_ids)
    ranked = sorted(
        (
            {
                "check_id": check_id,
                "severity": row["severity"],
                "findings_count": row["findings"],
                "accounts_count": row["accounts"],
                "exploitability": verdicts.get(check_id, ""),
                "score": _score(
                    row["severity"],
                    verdicts.get(check_id, ""),
                    row["findings"],
                    row["accounts"],
                ),
                "reasons": _reasons(
                    row["severity"],
                    verdicts.get(check_id, ""),
                    row["findings"],
                    row["accounts"],
                ),
            }
            for check_id, row in by_check.items()
        ),
        key=lambda item: (-item["score"], -item["findings_count"], item["check_id"]),
    )[:MAX_RECOMMENDATIONS]

    titles = {}
    for check_id, metadata in (
        findings.filter(check_id__in=[r["check_id"] for r in ranked])
        .order_by("check_id")
        .distinct("check_id")
        .values_list("check_id", "check_metadata")
    ):
        titles[check_id] = (metadata or {}).get("checktitle") or check_id
    for item in ranked:
        item["title"] = titles.get(item["check_id"], item["check_id"])
    return ranked
