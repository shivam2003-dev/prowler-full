from api.db_router import MainRouter
from api.rls import Tenant
from django.db import migrations
from tasks.tasks import backfill_issues_task


def trigger_backfill_task(apps, schema_editor):
    """
    Build exploitability issues for scans that finished before the issue engine.

    Issues are normally built right after a scan completes, so a deployment
    that already had scans showed none until the next scan of each provider.
    """
    tenant_ids = Tenant.objects.using(MainRouter.admin_db).values_list("id", flat=True)

    for tenant_id in tenant_ids:
        backfill_issues_task.delay(tenant_id=str(tenant_id))


class Migration(migrations.Migration):
    dependencies = [
        ("api", "0112_compliance_watchlist"),
    ]

    operations = [
        migrations.RunPython(trigger_backfill_task, migrations.RunPython.noop),
    ]
