"""Cancelling a scan that is queued, running, or stuck after its worker died."""

from unittest.mock import patch

import pytest
from api.models import Scan, StateChoices, Task
from django.urls import reverse
from django_celery_results.models import TaskResult
from rest_framework import status


def _scan(provider, state, task_status=None, task_id=None):
    task = None
    if task_status:
        result = TaskResult.objects.create(task_id=task_id, status=task_status)
        task = Task.objects.create(
            id=result.task_id, tenant_id=provider.tenant_id, task_runner_task=result
        )
    return Scan.objects.create(
        tenant_id=provider.tenant_id,
        provider=provider,
        trigger="manual",
        state=state,
        task=task,
    )


def _cancel(client, scan):
    with (
        patch("api.v1.views.revoke_task") as revoke,
        patch(
            "api.v1.views._dispatch_next_queued_provider_scan_best_effort"
        ) as dispatch_next,
    ):
        response = client.post(reverse("scan-cancel", kwargs={"pk": scan.id}))
    return response, revoke, dispatch_next


@pytest.mark.django_db
class TestScanCancel:
    def test_a_running_scan_is_stopped_and_the_next_queued_one_is_released(
        self, authenticated_client, aws_provider
    ):
        scan = _scan(
            aws_provider,
            StateChoices.EXECUTING,
            "STARTED",
            "11111111-1111-4111-8111-111111111111",
        )

        response, revoke, dispatch_next = _cancel(authenticated_client, scan)

        assert response.status_code == status.HTTP_200_OK, response.json()
        scan.refresh_from_db()
        assert scan.state == StateChoices.CANCELLED
        assert scan.completed_at is not None
        assert scan.task.task_runner_task.status == "REVOKED"
        revoke.assert_called_once()
        assert revoke.call_args.kwargs.get("terminate", True) is True
        dispatch_next.assert_called_once_with(
            str(aws_provider.tenant_id), str(aws_provider.id)
        )
        assert response.json()["data"]["attributes"]["state"] == "cancelled"

    def test_a_queued_scan_is_cancelled_without_touching_the_running_one(
        self, authenticated_client, aws_provider
    ):
        running = _scan(
            aws_provider,
            StateChoices.EXECUTING,
            "STARTED",
            "22222222-2222-4222-8222-222222222222",
        )
        queued = _scan(
            aws_provider,
            StateChoices.AVAILABLE,
            "QUEUED",
            "33333333-3333-4333-8333-333333333333",
        )

        response, _, _ = _cancel(authenticated_client, queued)

        assert response.status_code == status.HTTP_200_OK, response.json()
        queued.refresh_from_db()
        running.refresh_from_db()
        assert queued.state == StateChoices.CANCELLED
        assert running.state == StateChoices.EXECUTING

    @pytest.mark.parametrize(
        "state",
        [StateChoices.COMPLETED, StateChoices.FAILED, StateChoices.CANCELLED],
    )
    def test_a_finished_scan_cannot_be_cancelled(
        self, authenticated_client, aws_provider, state
    ):
        scan = _scan(aws_provider, state)

        response, revoke, _ = _cancel(authenticated_client, scan)

        assert response.status_code == status.HTTP_409_CONFLICT
        revoke.assert_not_called()
        scan.refresh_from_db()
        assert scan.state == state

    def test_cancelling_needs_manage_scans(
        self, authenticated_client_no_permissions_rbac, scans_fixture
    ):
        response, revoke, _ = _cancel(
            authenticated_client_no_permissions_rbac, scans_fixture[0]
        )

        assert response.status_code == status.HTTP_403_FORBIDDEN
        revoke.assert_not_called()
