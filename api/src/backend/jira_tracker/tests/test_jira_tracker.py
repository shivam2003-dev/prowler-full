"""Jira tracker: created tickets, their status, and what deserves a ticket next."""

from datetime import UTC, datetime
from unittest.mock import MagicMock, patch

import pytest
from api.models import Finding, Issue, JiraTicket, Scan
from jira_tracker import services
from prowler.lib.outputs.jira.models import (
    JiraIssueLookupOutcome,
    JiraIssueReference,
    JiraIssueStatusResult,
)

CHECK = "ec2_instance_port_ssh_exposed_to_internet"


def _ticket(integration, key, **fields):
    return JiraTicket.objects.create(
        tenant_id=integration.tenant_id,
        integration=integration,
        issue_id=key.split("-")[1],
        issue_key=key,
        issue_url=f"https://example.atlassian.net/browse/{key}",
        project_key=key.split("-")[0],
        issue_type="Task",
        **fields,
    )


def _finding(scan, uid, check_id=CHECK, severity="critical", status="FAIL"):
    return Finding.objects.create(
        tenant_id=scan.tenant_id,
        uid=uid,
        scan=scan,
        status=status,
        severity=severity,
        impact=severity,
        check_id=check_id,
        check_metadata={"checkid": check_id, "checktitle": f"Title of {check_id}"},
    )


@pytest.fixture
def latest_scan(aws_provider):
    return Scan.objects.create(
        tenant_id=aws_provider.tenant_id,
        provider=aws_provider,
        trigger="manual",
        state="completed",
        completed_at=datetime.now(UTC),
    )


@pytest.mark.django_db
class TestRecordTicket:
    def test_a_created_issue_is_stored_once(self, jira_integration_fixture):
        tenant_id = str(jira_integration_fixture.tenant_id)
        details = {
            "issue_id": "10001",
            "issue_key": "TEST-1",
            "issue_url": "https://example.atlassian.net/browse/TEST-1",
            "project_key": "TEST",
            "issue_type": "Task",
            "dispatch_mode": "grouped",
            "check_id": CHECK,
            "title": "SSH open to the internet",
            "severity": "critical",
            "finding_uids": ["a", "b"],
        }

        services.record_ticket(tenant_id, jira_integration_fixture.id, **details)
        services.record_ticket(tenant_id, jira_integration_fixture.id, **details)

        ticket = JiraTicket.objects.get(tenant_id=tenant_id)
        assert ticket.issue_key == "TEST-1"
        assert ticket.findings_count == 2
        assert ticket.status_category == JiraTicket.StatusCategory.TODO


@pytest.mark.django_db
class TestSync:
    def _result(self, ticket, outcome, status=None, category=None, key=None):
        return JiraIssueStatusResult(
            reference=JiraIssueReference(ticket.issue_id, ticket.issue_key),
            outcome=outcome,
            current_issue_key=key or ticket.issue_key,
            status=status,
            status_category=category,
        )

    def test_statuses_follow_jiras_three_categories(self, jira_integration_fixture):
        todo = _ticket(jira_integration_fixture, "TEST-1")
        doing = _ticket(jira_integration_fixture, "TEST-2")
        done = _ticket(jira_integration_fixture, "TEST-3")
        gone = _ticket(jira_integration_fixture, "TEST-4")
        jira = MagicMock()
        jira.get_issues_status.return_value = [
            self._result(todo, JiraIssueLookupOutcome.OPEN, "Backlog", "new"),
            self._result(
                doing, JiraIssueLookupOutcome.OPEN, "In Review", "indeterminate"
            ),
            self._result(done, JiraIssueLookupOutcome.DONE, "Closed", "done"),
            self._result(gone, JiraIssueLookupOutcome.MISSING),
        ]

        with patch.object(
            services, "initialize_prowler_integration", return_value=jira
        ):
            synced = services.sync(str(jira_integration_fixture.tenant_id))

        assert synced == 4
        states = {
            t.issue_key: (t.status_category, t.status) for t in JiraTicket.objects.all()
        }
        assert states["TEST-1"] == ("todo", "Backlog")
        assert states["TEST-2"] == ("in_progress", "In Review")
        assert states["TEST-3"] == ("done", "Closed")
        assert states["TEST-4"][0] == "unknown"
        assert JiraTicket.objects.get(issue_key="TEST-4").sync_error
        assert JiraTicket.objects.get(issue_key="TEST-1").last_synced_at

    def test_a_jira_failure_keeps_the_last_known_status(self, jira_integration_fixture):
        ticket = _ticket(
            jira_integration_fixture,
            "TEST-1",
            status="In Review",
            status_category="in_progress",
        )
        jira = MagicMock()
        jira.get_issues_status.return_value = [
            self._result(ticket, JiraIssueLookupOutcome.UNKNOWN)
        ]

        with patch.object(
            services, "initialize_prowler_integration", return_value=jira
        ):
            services.sync(str(jira_integration_fixture.tenant_id))

        ticket.refresh_from_db()
        assert ticket.status_category == "in_progress"
        assert ticket.sync_error


@pytest.mark.django_db
class TestOverview:
    def test_counts_by_category_and_severity(self, jira_integration_fixture):
        _ticket(jira_integration_fixture, "TEST-1", severity="critical")
        _ticket(
            jira_integration_fixture,
            "TEST-2",
            severity="high",
            status_category="in_progress",
        )
        _ticket(
            jira_integration_fixture, "TEST-3", severity="high", status_category="done"
        )

        overview = services.overview(JiraTicket.objects.all())

        assert overview["total"] == 3
        assert overview["by_category"] == {
            "todo": 1,
            "in_progress": 1,
            "done": 1,
            "unknown": 0,
        }
        assert overview["open"] == 2
        assert overview["open_by_severity"] == {"critical": 1, "high": 1}


@pytest.mark.django_db
class TestRecommendations:
    def test_ranks_untracked_checks_and_explains_why(
        self, aws_provider, latest_scan, jira_integration_fixture
    ):
        tenant_id = str(aws_provider.tenant_id)
        for index in range(3):
            _finding(latest_scan, f"ssh-{index}")
        _finding(latest_scan, "low-one", check_id="some_low_check", severity="low")
        _finding(latest_scan, "medium-one", check_id="some_medium", severity="medium")
        _finding(latest_scan, "passing", check_id="passing_check", status="PASS")
        Issue.objects.create(
            id="0a000000-0000-4000-8000-000000000001",
            tenant_id=tenant_id,
            provider=aws_provider,
            scan=latest_scan,
            pattern="internet_exposed_compute",
            title="Compute open to the internet",
            verdict="exploitable",
            verdict_rank=4,
            severity="critical",
            severity_rank=4,
            finding_uids=["ssh-0", "ssh-1"],
            findings_count=2,
        )

        recommended = services.recommendations(
            tenant_id, Scan.all_objects.filter(tenant_id=tenant_id)
        )

        assert [r["check_id"] for r in recommended] == [CHECK, "some_medium"]
        top = recommended[0]
        assert top["severity"] == "critical"
        assert top["findings_count"] == 3
        assert top["exploitability"] == "exploitable"
        assert top["score"] > recommended[1]["score"]
        assert any("exploitable" in reason.lower() for reason in top["reasons"])

    def test_a_check_with_an_open_ticket_is_not_recommended_again(
        self, aws_provider, latest_scan, jira_integration_fixture
    ):
        tenant_id = str(aws_provider.tenant_id)
        _finding(latest_scan, "ssh-0")
        scans = Scan.all_objects.filter(tenant_id=tenant_id)
        _ticket(jira_integration_fixture, "TEST-1", check_id=CHECK)

        assert services.recommendations(tenant_id, scans) == []

        JiraTicket.objects.update(status_category="done")

        assert [r["check_id"] for r in services.recommendations(tenant_id, scans)] == [
            CHECK
        ]


@pytest.mark.django_db
class TestTrackerApi:
    def test_tickets_can_be_listed_and_filtered(
        self, authenticated_client, jira_integration_fixture
    ):
        _ticket(jira_integration_fixture, "TEST-1", title="SSH open", severity="high")
        _ticket(
            jira_integration_fixture,
            "TEST-2",
            title="Bucket public",
            status_category="done",
        )

        everything = authenticated_client.get("/api/v1/jira-tickets").json()
        done = authenticated_client.get(
            "/api/v1/jira-tickets", {"filter[status_category]": "done"}
        ).json()
        searched = authenticated_client.get(
            "/api/v1/jira-tickets", {"filter[search]": "ssh"}
        ).json()

        assert everything["meta"]["total"] == 2
        assert [t["attributes"]["issue_key"] for t in done["data"]] == ["TEST-2"]
        assert [t["attributes"]["issue_key"] for t in searched["data"]] == ["TEST-1"]

    def test_overview_and_recommendations_answer(
        self, authenticated_client, jira_integration_fixture, latest_scan
    ):
        _ticket(jira_integration_fixture, "TEST-1")
        _finding(latest_scan, "ssh-0")

        overview = authenticated_client.get("/api/v1/jira-tickets/overview")
        recommended = authenticated_client.get("/api/v1/jira-tickets/recommendations")

        assert overview.status_code == 200, overview.json()
        assert overview.json()["data"]["attributes"]["open"] == 1
        assert recommended.status_code == 200, recommended.json()
        assert [r["id"] for r in recommended.json()["data"]] == [CHECK]

    def test_a_role_without_permissions_can_read_but_not_sync(
        self, authenticated_client_no_permissions_rbac
    ):
        client = authenticated_client_no_permissions_rbac

        assert client.get("/api/v1/jira-tickets").status_code == 200
        assert client.get("/api/v1/jira-tickets/overview").status_code == 200
        assert client.post("/api/v1/jira-tickets/sync").status_code == 403


@pytest.mark.django_db
class TestDispatchRecordsTheTicket:
    def test_a_confirmed_issue_is_tracked(self, jira_integration_fixture, latest_scan):
        from tasks.jobs.integrations import _track_jira_ticket

        finding = _finding(latest_scan, "ssh-0")
        result = MagicMock(
            issue_key="TEST-7",
            issue_id="10007",
            issue_url="https://example.atlassian.net/browse/TEST-7",
        )

        _track_jira_ticket(
            str(jira_integration_fixture.tenant_id),
            str(jira_integration_fixture.id),
            result,
            [finding],
            {"check_id": CHECK, "check_title": "SSH open", "severity": "critical"},
            project_key="TEST",
            issue_type="Task",
            dispatch_mode="grouped",
            created_by_id=None,
        )

        ticket = JiraTicket.objects.get(issue_key="TEST-7")
        assert ticket.check_id == CHECK
        assert ticket.finding_uids == ["ssh-0"]
        assert ticket.dispatch_mode == "grouped"

    def test_a_storage_failure_does_not_fail_the_send(self, jira_integration_fixture):
        from tasks.jobs.integrations import _track_jira_ticket

        result = MagicMock(issue_key="TEST-8", issue_id="10008", issue_url="x")

        with patch("jira_tracker.services.record_ticket", side_effect=RuntimeError):
            _track_jira_ticket(
                str(jira_integration_fixture.tenant_id),
                str(jira_integration_fixture.id),
                result,
                [],
                {},
                project_key="TEST",
                issue_type="Task",
                dispatch_mode="individual",
                created_by_id=None,
            )

        assert not JiraTicket.objects.filter(issue_key="TEST-8").exists()
