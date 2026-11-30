from api.base_views import BaseRLSViewSet
from api.models import JiraTicket, Scan, Task
from api.rbac.permissions import Permissions, get_providers
from api.v1.serializers import TaskSerializer
from django.db import transaction
from django.db.models import Q
from django.urls import reverse
from drf_spectacular.utils import extend_schema
from jira_tracker import services
from rest_framework import status
from rest_framework.permissions import SAFE_METHODS
from rest_framework.response import Response

MAX_TICKETS = 500


def _csv(request, key):
    return [v for v in request.query_params.get(key, "").split(",") if v]


@extend_schema(tags=["Jira tracker"], exclude=True)
class JiraTrackerViewSet(BaseRLSViewSet):
    resource_name = False
    filter_backends = []
    pagination_class = None

    def set_required_permissions(self):
        # Everyone can follow the tickets; refreshing them talks to Jira.
        self.required_permissions = (
            []
            if self.request.method in SAFE_METHODS
            else [Permissions.MANAGE_INTEGRATIONS]
        )

    def get_queryset(self):
        # Jira integrations are tenant-wide, and so are the tickets made with them.
        return JiraTicket.objects.filter(tenant_id=self.request.tenant_id)

    def _visible_scans(self):
        scans = Scan.all_objects.filter(tenant_id=self.request.tenant_id)
        role = self.user_role
        if not role.unlimited_visibility:
            scans = scans.filter(provider__in=get_providers(role))
        return scans

    @staticmethod
    def _resource(ticket: JiraTicket) -> dict:
        return {
            "type": "jira-tickets",
            "id": str(ticket.id),
            "attributes": {
                "issue_key": ticket.issue_key,
                "issue_url": ticket.issue_url,
                "project_key": ticket.project_key,
                "issue_type": ticket.issue_type,
                "dispatch_mode": ticket.dispatch_mode,
                "check_id": ticket.check_id,
                "title": ticket.title,
                "severity": ticket.severity,
                "findings_count": ticket.findings_count,
                "status": ticket.status,
                "status_category": ticket.status_category,
                "sync_error": ticket.sync_error,
                "last_synced_at": ticket.last_synced_at,
                "inserted_at": ticket.inserted_at,
                "created_by": ticket.created_by.name if ticket.created_by else "",
            },
        }

    def list_tickets(self, request):
        tickets = self.get_queryset().select_related("created_by")
        if categories := _csv(request, "filter[status_category__in]") or _csv(
            request, "filter[status_category]"
        ):
            tickets = tickets.filter(status_category__in=categories)
        if severities := _csv(request, "filter[severity__in]"):
            tickets = tickets.filter(severity__in=severities)
        if projects := _csv(request, "filter[project_key__in]"):
            tickets = tickets.filter(project_key__in=projects)
        if search := request.query_params.get("filter[search]", "").strip():
            tickets = tickets.filter(
                Q(issue_key__icontains=search)
                | Q(title__icontains=search)
                | Q(check_id__icontains=search)
            )
        total = tickets.count()
        rows = tickets.order_by("-inserted_at")[:MAX_TICKETS]
        return Response(
            {
                "data": [self._resource(ticket) for ticket in rows],
                "meta": {"total": total, "returned": len(rows)},
            }
        )

    def overview(self, request):
        return Response(
            {
                "data": {
                    "type": "jira-ticket-overviews",
                    "id": str(request.tenant_id),
                    "attributes": services.overview(self.get_queryset()),
                }
            }
        )

    def recommendations(self, request):
        items = services.recommendations(str(request.tenant_id), self._visible_scans())
        return Response(
            {
                "data": [
                    {
                        "type": "jira-ticket-recommendations",
                        "id": item["check_id"],
                        "attributes": item,
                    }
                    for item in items
                ]
            }
        )

    def sync(self, request):
        from tasks.tasks import sync_jira_tickets_task

        with transaction.atomic():
            task = sync_jira_tickets_task.delay(tenant_id=str(request.tenant_id))
        prowler_task = Task.objects.get(id=task.id)
        return Response(
            data=TaskSerializer(prowler_task).data,
            status=status.HTTP_202_ACCEPTED,
            headers={
                "Content-Location": reverse(
                    "task-detail", kwargs={"pk": prowler_task.id}
                )
            },
        )
