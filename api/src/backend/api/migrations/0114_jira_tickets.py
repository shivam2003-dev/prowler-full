import api.rls
import django.contrib.postgres.fields
import django.db.models.deletion
import uuid6
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("api", "0113_backfill_issues"),
    ]

    operations = [
        migrations.CreateModel(
            name="JiraTicket",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid6.uuid7,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                ("inserted_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("issue_id", models.CharField(max_length=64)),
                ("issue_key", models.CharField(max_length=64)),
                ("issue_url", models.URLField(max_length=500)),
                ("project_key", models.CharField(max_length=64)),
                ("issue_type", models.CharField(max_length=64)),
                (
                    "dispatch_mode",
                    models.CharField(default="individual", max_length=16),
                ),
                ("check_id", models.CharField(blank=True, default="", max_length=255)),
                ("title", models.CharField(blank=True, default="", max_length=500)),
                ("severity", models.CharField(blank=True, default="", max_length=16)),
                ("findings_count", models.PositiveIntegerField(default=1)),
                (
                    "finding_uids",
                    django.contrib.postgres.fields.ArrayField(
                        base_field=models.CharField(max_length=300),
                        default=list,
                        size=None,
                    ),
                ),
                ("status", models.CharField(blank=True, default="", max_length=128)),
                (
                    "status_category",
                    models.CharField(
                        choices=[
                            ("todo", "To do"),
                            ("in_progress", "In progress"),
                            ("done", "Done"),
                            ("unknown", "Unknown"),
                        ],
                        default="todo",
                        max_length=16,
                    ),
                ),
                ("last_synced_at", models.DateTimeField(blank=True, null=True)),
                (
                    "sync_error",
                    models.CharField(blank=True, default="", max_length=255),
                ),
                (
                    "created_by",
                    models.ForeignKey(
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="+",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "integration",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="jira_tickets",
                        to="api.integration",
                    ),
                ),
                (
                    "tenant",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE, to="api.tenant"
                    ),
                ),
            ],
            options={
                "db_table": "jira_tickets",
                "abstract": False,
            },
        ),
        migrations.AddIndex(
            model_name="jiraticket",
            index=models.Index(
                fields=["tenant_id", "status_category"],
                name="jira_tickets_tenant_cat_idx",
            ),
        ),
        migrations.AddIndex(
            model_name="jiraticket",
            index=models.Index(
                fields=["tenant_id", "check_id"],
                name="jira_tickets_tenant_check_idx",
            ),
        ),
        migrations.AddConstraint(
            model_name="jiraticket",
            constraint=api.rls.RowLevelSecurityConstraint(
                "tenant_id",
                name="rls_on_jiraticket",
                statements=["SELECT", "INSERT", "UPDATE", "DELETE"],
            ),
        ),
        migrations.AddConstraint(
            model_name="jiraticket",
            constraint=models.UniqueConstraint(
                fields=("tenant_id", "integration_id", "issue_id"),
                name="unique_jira_ticket_per_integration",
            ),
        ),
    ]
