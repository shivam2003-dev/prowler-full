"""Sending a whole finding group (one check) to Jira."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from api.models import Finding, Scan, Task
from django.urls import reverse
from django_celery_results.models import TaskResult
from rest_framework import status

CHECK = "ecs_task_definitions_no_environment_secrets"
OTHER_CHECK = "ec2_instance_port_ssh_exposed_to_internet"


def _scan(provider, completed_at, state="completed"):
    return Scan.objects.create(
        tenant_id=provider.tenant_id,
        provider=provider,
        trigger="manual",
        state=state,
        completed_at=completed_at,
    )


def _finding(scan, uid, check_id=CHECK, finding_status="FAIL", muted=False):
    return Finding.objects.create(
        tenant_id=scan.tenant_id,
        uid=uid,
        scan=scan,
        status=finding_status,
        severity="critical",
        impact="critical",
        check_id=check_id,
        check_metadata={"checkid": check_id},
        muted=muted,
    )


@pytest.fixture
def group_findings(aws_provider):
    now = datetime.now(UTC)
    old_scan = _scan(aws_provider, now - timedelta(days=2))
    latest_scan = _scan(aws_provider, now)
    _finding(old_scan, "old-fail")
    return {
        "expected": [
            _finding(latest_scan, "latest-fail-1"),
            _finding(latest_scan, "latest-fail-2"),
        ],
        "other_check": _finding(latest_scan, "other-check", check_id=OTHER_CHECK),
        "ignored": [
            _finding(latest_scan, "latest-pass", finding_status="PASS"),
            _finding(latest_scan, "latest-muted", muted=True),
        ],
    }


def _dispatch(client, integration, query):
    task_result = TaskResult.objects.create(
        task_id="6f3a0d6c-2f0b-4a3e-9c53-0a4e4d1e7b11"
    )
    Task.objects.create(
        id=task_result.task_id,
        tenant_id=integration.tenant_id,
        task_runner_task=task_result,
    )
    with patch("api.v1.views.jira_integration_task.delay") as delay:
        delay.return_value.id = task_result.task_id
        response = client.post(
            reverse(
                "integration-jira-dispatches",
                kwargs={"integration_pk": integration.id},
            )
            + f"?{query}",
            data=json.dumps(
                {
                    "data": {
                        "type": "integrations-jira-dispatches",
                        "attributes": {
                            "project_key": "TEST",
                            "issue_type": "Task",
                            "dispatch_mode": "grouped",
                        },
                    }
                }
            ),
            content_type="application/vnd.api+json",
        )
    return response, delay


@pytest.mark.django_db
class TestJiraGroupDispatch:
    def test_a_check_resolves_to_its_open_findings_in_the_latest_scans(
        self, authenticated_client, jira_integration_fixture, group_findings
    ):
        response, delay = _dispatch(
            authenticated_client, jira_integration_fixture, f"filter[check_id]={CHECK}"
        )

        assert response.status_code == status.HTTP_202_ACCEPTED, response.json()
        kwargs = delay.call_args.kwargs
        assert sorted(kwargs["finding_ids"]) == sorted(
            str(f.id) for f in group_findings["expected"]
        )
        assert kwargs["dispatch_mode"] == "grouped"

    def test_several_checks_can_be_sent_at_once(
        self, authenticated_client, jira_integration_fixture, group_findings
    ):
        response, delay = _dispatch(
            authenticated_client,
            jira_integration_fixture,
            f"filter[check_id__in]={CHECK},{OTHER_CHECK}",
        )

        assert response.status_code == status.HTTP_202_ACCEPTED, response.json()
        assert sorted(delay.call_args.kwargs["finding_ids"]) == sorted(
            str(f.id)
            for f in [*group_findings["expected"], group_findings["other_check"]]
        )

    def test_a_check_without_open_findings_is_rejected(
        self, authenticated_client, jira_integration_fixture, group_findings
    ):
        response, delay = _dispatch(
            authenticated_client,
            jira_integration_fixture,
            "filter[check_id]=check_with_no_findings",
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST
        delay.assert_not_called()


class TestGroupedIssueRows:
    """One Jira issue cannot list hundreds of resources."""

    @staticmethod
    def _findings(count):
        from unittest.mock import MagicMock

        findings = []
        for index in range(count):
            finding = MagicMock()
            finding.resources.first.return_value.name = f"resource-{index}"
            finding.status = "FAIL"
            finding.severity = "critical"
            findings.append(finding)
        return findings

    def test_a_small_group_lists_every_resource(self):
        from tasks.jobs.integrations import _grouped_resource_rows

        rows = _grouped_resource_rows(self._findings(3))

        assert [row["resource_name"] for row in rows] == [
            "resource-0",
            "resource-1",
            "resource-2",
        ]

    def test_a_large_group_is_capped_and_says_how_many_are_left_out(self):
        from tasks.jobs.integrations import (
            GROUPED_ISSUE_MAX_ROWS,
            _grouped_resource_rows,
        )

        rows = _grouped_resource_rows(self._findings(730))

        assert len(rows) == GROUPED_ISSUE_MAX_ROWS + 1
        assert rows[GROUPED_ISSUE_MAX_ROWS - 1]["resource_name"] == "resource-99"
        assert "630 more" in rows[-1]["resource_name"]
        assert set(rows[-1]) == set(rows[0])
