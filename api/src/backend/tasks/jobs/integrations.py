import os
import time
from datetime import UTC, datetime
from glob import glob
from urllib.parse import quote

from api.db_router import READ_REPLICA_ALIAS, MainRouter
from api.db_utils import REPLICA_MAX_ATTEMPTS, REPLICA_RETRY_BASE_DELAY, rls_transaction
from api.models import Finding, Integration, Provider
from api.rls import Tenant
from api.utils import (
    declared_provider_secret,
    initialize_prowler_integration,
    initialize_prowler_provider,
)
from celery.utils.log import get_task_logger
from config.django.base import DJANGO_FINDINGS_BATCH_SIZE
from django.conf import settings
from django.db import OperationalError
from jira_tracker import services as jira_tracker
from prowler.lib.outputs.asff.asff import ASFF
from prowler.lib.outputs.compliance.generic.generic import GenericCompliance
from prowler.lib.outputs.csv.csv import CSV
from prowler.lib.outputs.finding import Finding as FindingOutput
from prowler.lib.outputs.html.html import HTML
from prowler.lib.outputs.jira.exceptions.exceptions import JiraBaseException
from prowler.lib.outputs.jira.jira import Jira
from prowler.lib.outputs.ocsf.ocsf import OCSF
from prowler.providers.aws.aws_provider import AwsProvider
from prowler.providers.aws.lib.s3.s3 import S3
from prowler.providers.aws.lib.security_hub.exceptions.exceptions import (
    SecurityHubNoEnabledRegionsError,
)
from prowler.providers.aws.lib.security_hub.security_hub import SecurityHub
from prowler.providers.common.models import Connection
from tasks.utils import batched

logger = get_task_logger(__name__)

JIRA_GENERIC_SEND_ERROR = "Failed to create Jira issue."


def get_s3_client_from_integration(
    integration: Integration,
) -> tuple[bool, S3 | Connection]:
    """
    Create and return a boto3 S3 client using AWS credentials from an integration.

    Args:
        integration (Integration): The integration to get the S3 client from.

    Returns:
        tuple[bool, S3 | Connection]: A tuple containing a boolean indicating if the connection was successful and the S3 client or connection object.
    """
    s3 = S3(
        **integration.credentials,
        bucket_name=integration.configuration["bucket_name"],
        output_directory=integration.configuration["output_directory"],
    )

    connection = s3.test_connection(
        **integration.credentials,
        bucket_name=integration.configuration["bucket_name"],
    )

    if connection.is_connected:
        return True, s3

    return False, connection


def upload_s3_integration(
    tenant_id: str, provider_id: str, output_directory: str
) -> bool:
    """
    Upload the specified output files to an S3 bucket from an integration.
    Reconstructs output objects from files in the output directory instead of using serialized data.

    Args:
        tenant_id (str): The tenant identifier, used as part of the S3 key prefix.
        provider_id (str): The provider identifier, used as part of the S3 key prefix.
        output_directory (str): Path to the directory containing output files.

    Returns:
        bool: True if all integrations were executed, False otherwise.

    Raises:
        botocore.exceptions.ClientError: If the upload attempt to S3 fails for any reason.
    """
    logger.info(f"Processing S3 integrations for provider {provider_id}")

    try:
        with rls_transaction(tenant_id):
            integrations = list(
                Integration.objects.filter(
                    integrationproviderrelationship__provider_id=provider_id,
                    integration_type=Integration.IntegrationChoices.AMAZON_S3,
                    enabled=True,
                )
            )

        if not integrations:
            logger.error(f"No S3 integrations found for provider {provider_id}")
            return False

        integration_executions = 0
        for integration in integrations:
            try:
                connected, s3 = get_s3_client_from_integration(integration)
            except Exception as e:
                logger.info(
                    f"S3 connection failed for integration {integration.id}: {e}"
                )
                integration.connected = False
                integration.save()
                continue

            if connected:
                try:
                    # Reconstruct generated_outputs from files in output directory
                    # This approach scans the output directory for files and creates the appropriate
                    # output objects based on file extensions and naming patterns.
                    generated_outputs = {"regular": [], "compliance": []}

                    # Find and recreate regular outputs (CSV, HTML, OCSF)
                    output_file_patterns = {
                        ".csv": CSV,
                        ".html": HTML,
                        ".ocsf.json": OCSF,
                        ".asff.json": ASFF,
                    }

                    base_dir = os.path.dirname(output_directory)
                    for extension, output_class in output_file_patterns.items():
                        pattern = f"{output_directory}*{extension}"
                        for file_path in glob(pattern):
                            if os.path.exists(file_path):
                                output = output_class(findings=[], file_path=file_path)
                                output.create_file_descriptor(file_path)
                                generated_outputs["regular"].append(output)

                    # Find and recreate compliance outputs
                    compliance_pattern = os.path.join(base_dir, "compliance", "*.csv")
                    for file_path in glob(compliance_pattern):
                        if os.path.exists(file_path):
                            output = GenericCompliance(
                                findings=[],
                                compliance=None,
                                file_path=file_path,
                                file_extension=".csv",
                            )
                            output.create_file_descriptor(file_path)
                            generated_outputs["compliance"].append(output)

                    # Use send_to_bucket with recreated generated_outputs objects
                    s3.send_to_bucket(generated_outputs)
                except Exception as e:
                    logger.error(
                        f"S3 upload failed for integration {integration.id}: {e}"
                    )
                    continue
                integration_executions += 1
            else:
                integration.connected = False
                integration.save()
                logger.error(
                    f"S3 upload failed, connection failed for integration {integration.id}: {s3.error}"
                )

        result = integration_executions == len(integrations)
        if result:
            logger.info(
                f"All the S3 integrations completed successfully for provider {provider_id}"
            )
        else:
            logger.info(f"Some S3 integrations failed for provider {provider_id}")
        return result
    except Exception as e:
        logger.error(f"S3 integrations failed for provider {provider_id}: {str(e)}")
        return False


def get_security_hub_client_from_integration(
    integration: Integration, tenant_id: str, findings: list
) -> tuple[bool, SecurityHub | Connection]:
    """
    Create and return a SecurityHub client using AWS credentials from an integration.

    Args:
        integration (Integration): The integration to get the Security Hub client from.
        tenant_id (str): The tenant identifier.
        findings (list): List of findings in ASFF format to send to Security Hub.

    Returns:
        tuple[bool, SecurityHub | Connection]: A tuple containing a boolean indicating
        if the connection was successful and the SecurityHub client or connection object.
    """
    # Get the provider associated with this integration
    with rls_transaction(tenant_id, using=READ_REPLICA_ALIAS):
        provider_relationship = integration.integrationproviderrelationship_set.first()
        if not provider_relationship:
            return Connection(
                is_connected=False, error="No provider associated with this integration"
            )
        provider_uid = provider_relationship.provider.uid
        provider_secret = declared_provider_secret(provider_relationship.provider)

    credentials = (
        integration.credentials if integration.credentials else provider_secret
    )
    connection = SecurityHub.test_connection(
        aws_account_id=provider_uid,
        raise_on_exception=False,
        **credentials,
    )

    if connection.is_connected:
        all_security_hub_regions = AwsProvider.get_available_aws_service_regions(
            "securityhub", connection.partition
        )

        # Create regions status dictionary
        regions_status = {}
        for region in set(all_security_hub_regions):
            regions_status[region] = region in connection.enabled_regions

        # Persist the successful connection check and regions information
        with rls_transaction(tenant_id, using=MainRouter.default_db):
            integration.connected = True
            integration.connection_last_checked_at = datetime.now(tz=UTC)
            integration.configuration["regions"] = regions_status
            integration.save()

        # Create SecurityHub client with all necessary parameters
        security_hub = SecurityHub(
            aws_account_id=provider_uid,
            findings=findings,
            send_only_fails=integration.configuration.get("send_only_fails", False),
            aws_security_hub_available_regions=list(connection.enabled_regions),
            **credentials,
        )
        return True, security_hub
    else:
        # Reset regions information if connection fails and integration is not connected
        with rls_transaction(tenant_id, using=MainRouter.default_db):
            integration.connected = False
            integration.configuration["regions"] = {}
            integration.save()

    return False, connection


def upload_security_hub_integration(
    tenant_id: str, provider_id: str, scan_id: str
) -> bool:
    """
    Upload findings to AWS Security Hub using configured integrations.

    This function retrieves findings from the database, transforms them to ASFF format,
    and sends them to AWS Security Hub using the configured integration credentials.

    Args:
        tenant_id (str): The tenant identifier.
        provider_id (str): The provider identifier.
        scan_id (str): The scan identifier for which to send findings.

    Returns:
        bool: True if all integrations executed successfully, False otherwise.
    """
    logger.info(f"Processing Security Hub integrations for provider {provider_id}")

    try:
        with rls_transaction(tenant_id):
            # Get Security Hub integrations for this provider
            integrations = list(
                Integration.objects.filter(
                    integrationproviderrelationship__provider_id=provider_id,
                    integration_type=Integration.IntegrationChoices.AWS_SECURITY_HUB,
                    enabled=True,
                )
            )

            if not integrations:
                logger.error(
                    f"No Security Hub integrations found for provider {provider_id}"
                )
                return False

            # Get the provider object
            provider = Provider.objects.get(id=provider_id)

            # Initialize prowler provider for finding transformation
            prowler_provider = initialize_prowler_provider(provider)

        # Process each Security Hub integration
        integration_executions = 0
        total_findings_sent = {}  # Track findings sent per integration

        for integration in integrations:
            try:
                # Initialize Security Hub client for this integration
                # We'll create the client once and reuse it for all batches
                security_hub_client = None
                send_only_fails = integration.configuration.get(
                    "send_only_fails", False
                )
                total_findings_sent[integration.id] = 0

                # Process findings in batches to avoid memory issues
                max_attempts = REPLICA_MAX_ATTEMPTS if READ_REPLICA_ALIAS else 1
                has_findings = False
                batch_number = 0

                for attempt in range(1, max_attempts + 1):
                    read_alias = None
                    if READ_REPLICA_ALIAS:
                        read_alias = (
                            READ_REPLICA_ALIAS
                            if attempt < max_attempts
                            else MainRouter.default_db
                        )

                    try:
                        batch_number = 0
                        has_findings = False
                        delivery_incomplete = False
                        security_hub_client = None
                        total_findings_sent[integration.id] = 0
                        with rls_transaction(
                            tenant_id,
                            using=read_alias,
                            retry_on_replica=False,
                        ):
                            qs = (
                                Finding.all_objects.filter(
                                    tenant_id=tenant_id, scan_id=scan_id
                                )
                                .order_by("uid")
                                .iterator()
                            )

                            for batch, _ in batched(qs, DJANGO_FINDINGS_BATCH_SIZE):
                                if not batch:
                                    continue
                                batch_number += 1
                                has_findings = True

                                # Transform findings for this batch
                                transformed_findings = [
                                    FindingOutput.transform_api_finding(
                                        finding, prowler_provider
                                    )
                                    for finding in batch
                                ]

                                # Convert to ASFF format
                                asff_transformer = ASFF(
                                    findings=transformed_findings,
                                    file_path="",
                                    file_extension="json",
                                )

                                # Get the batch of ASFF findings
                                batch_asff_findings = asff_transformer.data
                                expected_asff_findings = sum(
                                    finding.status != "MANUAL"
                                    for finding in transformed_findings
                                )
                                if len(batch_asff_findings) != expected_asff_findings:
                                    # ASFF catches errors and can return only a converted prefix.
                                    delivery_incomplete = True

                                if batch_asff_findings:
                                    # Create Security Hub client for first batch or reuse existing
                                    if not security_hub_client:
                                        connected, security_hub = (
                                            get_security_hub_client_from_integration(
                                                integration,
                                                tenant_id,
                                                batch_asff_findings,
                                            )
                                        )

                                        if not connected:
                                            delivery_incomplete = True
                                            if isinstance(
                                                security_hub.error,
                                                SecurityHubNoEnabledRegionsError,
                                            ):
                                                logger.warning(
                                                    f"Security Hub integration {integration.id} has no enabled regions"
                                                )
                                            else:
                                                logger.error(
                                                    f"Security Hub connection failed for integration {integration.id}: "
                                                    f"{security_hub.error}"
                                                )
                                            break  # Skip this integration

                                        security_hub_client = security_hub
                                        logger.info(
                                            f"Sending {'fail' if send_only_fails else 'all'} findings to Security Hub via "
                                            f"integration {integration.id}"
                                        )
                                    else:
                                        # Update findings in existing client for this batch
                                        security_hub_client._findings_per_region = (
                                            security_hub_client.filter(
                                                batch_asff_findings,
                                                send_only_fails,
                                            )
                                        )

                                    # Count the actual payload after the SDK applies filtering.
                                    expected_findings = sum(
                                        len(findings)
                                        for findings in security_hub_client._findings_per_region.values()
                                    )

                                    # Send this batch to Security Hub
                                    try:
                                        findings_sent = security_hub_client.batch_send_to_security_hub()
                                        total_findings_sent[integration.id] += (
                                            findings_sent
                                        )

                                        if findings_sent != expected_findings:
                                            delivery_incomplete = True

                                        if findings_sent > 0:
                                            logger.debug(
                                                f"Sent batch {batch_number} with {findings_sent} findings to Security Hub"
                                            )
                                    except Exception as batch_error:
                                        delivery_incomplete = True
                                        logger.error(
                                            f"Failed to send batch {batch_number} to Security Hub: {str(batch_error)}"
                                        )

                                # Clear memory after processing each batch
                                asff_transformer._data.clear()
                                del batch_asff_findings
                                del transformed_findings

                        break
                    except OperationalError as e:
                        if attempt == max_attempts:
                            raise

                        delay = REPLICA_RETRY_BASE_DELAY * (2 ** (attempt - 1))
                        logger.info(
                            "RLS query failed during Security Hub integration "
                            f"(attempt {attempt}/{max_attempts}), retrying in {delay}s. Error: {e}"
                        )
                        time.sleep(delay)

                if not has_findings:
                    logger.info(
                        f"No findings to send to Security Hub for scan {scan_id}"
                    )
                    integration_executions += 1
                elif security_hub_client:
                    if not delivery_incomplete:
                        logger.info(
                            f"Successfully sent {total_findings_sent[integration.id]} total findings to Security Hub via integration {integration.id}"
                        )
                        integration_executions += 1
                    else:
                        logger.warning(
                            f"Incomplete finding delivery to Security Hub via integration {integration.id}; "
                            f"accepted {total_findings_sent[integration.id]} findings"
                        )

                    # Archive previous findings if configured to do so
                    if not delivery_incomplete and integration.configuration.get(
                        "archive_previous_findings", False
                    ):
                        logger.info(
                            f"Archiving previous findings in Security Hub via integration {integration.id}"
                        )
                        try:
                            findings_archived = (
                                security_hub_client.archive_previous_findings()
                            )
                            logger.info(
                                f"Successfully archived {findings_archived} previous findings in Security Hub"
                            )
                        except Exception as archive_error:
                            logger.warning(
                                f"Failed to archive previous findings: {str(archive_error)}"
                            )
            except Exception as e:
                logger.error(
                    f"Security Hub integration {integration.id} failed: {str(e)}"
                )

        result = integration_executions == len(integrations)
        if result:
            logger.info(
                f"All Security Hub integrations completed successfully for provider {provider_id}"
            )

        return result

    except Exception as e:
        logger.error(
            f"Security Hub integrations failed for provider {provider_id}: {str(e)}"
        )
        return False


JIRA_LABEL_PREFIX = "prowler"


def build_jira_finding_url(finding_uid: str) -> str:
    """Build the Prowler UI link for a finding, or "" when no UI base URL is set.

    The link filters by the finding ``uid`` rather than the per-scan record id so
    it keeps resolving after the finding is seen again in later scans.
    """
    base_url = getattr(settings, "UI_BASE_URL", "")
    if not base_url or not finding_uid:
        return ""
    return f"{base_url}/findings?filter[uid]={quote(finding_uid, safe='')}"


def build_jira_issue_labels(
    finding_uid: str, provider: str, severity: str, check_id: str
) -> list[str]:
    """Build the deterministic label set written to every Jira issue.

    Labels are prefixed to avoid colliding with customer labels and sanitized so
    Jira never rejects them; the finding-uid label is what lets a ticket be traced
    back (or JQL-filtered) to its finding.
    """
    raw_labels = [
        JIRA_LABEL_PREFIX,
        f"{JIRA_LABEL_PREFIX}-{provider}" if provider else "",
        f"{JIRA_LABEL_PREFIX}-{severity}" if severity else "",
        f"{JIRA_LABEL_PREFIX}-{check_id}" if check_id else "",
        Jira.build_finding_label(finding_uid),
    ]
    return Jira.sanitize_labels(raw_labels)


def get_tenant_name(tenant_id: str) -> str:
    """Return the tenant name for the Jira issue "Tenant Info" row, or "" if unknown.

    The name is informational only, so a lookup failure must never block the send.
    """
    try:
        return (
            Tenant.objects.filter(id=tenant_id).values_list("name", flat=True).first()
            or ""
        )
    except Exception:
        logger.warning("Could not resolve tenant name for %s", tenant_id)
        return ""


def _jira_finding_kwargs(tenant_id: str, finding_instance) -> dict:
    """The `send_finding` arguments that describe one finding."""
    resource = (
        finding_instance.resources.first()
        if finding_instance.resources.exists()
        else None
    )
    resource_tags = {}
    if resource and hasattr(resource, "tags"):
        resource_tags = resource.get_tags(tenant_id)
    check_metadata = finding_instance.check_metadata
    remediation = check_metadata.get("remediation", {})
    recommendation = remediation.get("recommendation", {})
    remediation_code = remediation.get("code", {})
    provider_type = finding_instance.scan.provider.provider
    return {
        "check_id": finding_instance.check_id,
        "check_title": check_metadata.get("checktitle", ""),
        "severity": finding_instance.severity,
        "status": finding_instance.status,
        "status_extended": finding_instance.status_extended or "",
        "provider": provider_type,
        "region": resource.region if resource and resource.region else "",
        "resource_uid": resource.uid if resource else "",
        "resource_name": resource.name if resource else "",
        "risk": check_metadata.get("risk", ""),
        "recommendation_text": recommendation.get("text", ""),
        "recommendation_url": recommendation.get("url", ""),
        "remediation_code_native_iac": remediation_code.get("nativeiac", ""),
        "remediation_code_terraform": remediation_code.get("terraform", ""),
        "remediation_code_cli": remediation_code.get("cli", ""),
        "remediation_code_other": remediation_code.get("other", ""),
        "resource_tags": resource_tags,
        "compliance": finding_instance.compliance or {},
        "issue_labels": build_jira_issue_labels(
            finding_uid=finding_instance.uid,
            provider=provider_type,
            severity=finding_instance.severity,
            check_id=finding_instance.check_id,
        ),
        "finding_url": build_jira_finding_url(finding_instance.uid),
    }


def _grouped_resource_row(finding_instance) -> dict:
    resource = finding_instance.resources.first()
    provider = finding_instance.scan.provider
    return {
        "resource_name": resource.name if resource else "",
        "resource_uid": resource.uid if resource else "",
        "provider": provider.provider,
        "service": resource.service if resource else "",
        "provider_account": provider.alias or provider.uid,
        "status": finding_instance.status,
        "severity": finding_instance.severity,
        "region": resource.region if resource else "",
        "last_seen": finding_instance.inserted_at.date().isoformat(),
        "failing_for": "",
        "triage": "",
    }


def _track_jira_ticket(
    tenant_id: str,
    integration_id: str,
    result,
    findings: list,
    kwargs: dict,
    *,
    project_key: str,
    issue_type: str,
    dispatch_mode: str,
    created_by_id: str | None,
) -> None:
    """Remember the created issue so the Jira tracker can follow its status.

    The issue already exists in Jira at this point: a failure to store it must
    not turn a successful send into a reported failure.
    """
    issue_key = getattr(result, "issue_key", None)
    issue_id = getattr(result, "issue_id", None)
    if not issue_key or not issue_id:
        return
    try:
        jira_tracker.record_ticket(
            tenant_id,
            integration_id,
            issue_id=issue_id,
            issue_key=issue_key,
            issue_url=getattr(result, "issue_url", "") or "",
            project_key=project_key,
            issue_type=issue_type,
            dispatch_mode=dispatch_mode,
            check_id=kwargs.get("check_id", ""),
            title=kwargs.get("check_title", ""),
            severity=kwargs.get("severity", ""),
            finding_uids=[finding.uid for finding in findings],
            created_by_id=created_by_id,
        )
    except Exception:  # noqa: BLE001
        logger.exception("Could not record Jira issue %s for tracking", issue_key)


# Jira rejects oversized issue bodies, and a check can fail on hundreds of
# resources. The issue lists the first rows and says how many were left out;
# the affected-resources count in the issue is always the full number.
GROUPED_ISSUE_MAX_ROWS = 100


def _grouped_resource_rows(findings: list) -> list[dict]:
    rows = [_grouped_resource_row(f) for f in findings[:GROUPED_ISSUE_MAX_ROWS]]
    hidden = len(findings) - len(rows)
    if hidden > 0:
        rows.append(
            {
                **dict.fromkeys(rows[0], ""),
                "resource_name": (
                    f"... and {hidden} more. Open the check in Prawler Cloud "
                    "Scan for the full list."
                ),
            }
        )
    return rows


def send_findings_to_jira(
    tenant_id: str,
    integration_id: str,
    project_key: str,
    issue_type: str,
    finding_ids: list[str],
    dispatch_mode: str = "individual",
    created_by_id: str | None = None,
):
    """Create Jira issues for findings.

    `individual` creates one issue per finding. `grouped` creates one issue per
    check, listing every affected resource of that check in a table.
    """
    with rls_transaction(tenant_id):
        integration = Integration.objects.get(id=integration_id)
        jira_integration = initialize_prowler_integration(integration)
        tenant_info = get_tenant_name(tenant_id)

    # Each send is (id used in logs, finding ids it covers).
    sends: list[tuple[str, list[str]]]
    if dispatch_mode == "grouped":
        with rls_transaction(tenant_id):
            by_check: dict[str, list[str]] = {}
            for finding_id, check_id in Finding.all_objects.filter(
                id__in=finding_ids
            ).values_list("id", "check_id"):
                by_check.setdefault(check_id, []).append(str(finding_id))
        sends = list(by_check.items())
    else:
        sends = [(finding_id, [finding_id]) for finding_id in finding_ids]

    noun = "check" if dispatch_mode == "grouped" else "finding"
    num_tickets_created = 0
    error_messages = []
    for label, covered in sends:
        with rls_transaction(tenant_id):
            base = Finding.all_objects.select_related(
                "scan__provider"
            ).prefetch_related("resources")
            findings = (
                list(base.filter(id__in=covered).order_by("id"))
                if dispatch_mode == "grouped"
                else [base.get(id=covered[0])]
            )
            if not findings:
                continue
            kwargs = _jira_finding_kwargs(tenant_id, findings[0])
            if dispatch_mode == "grouped":
                kwargs["grouped_resources"] = _grouped_resource_rows(findings)
                kwargs["affected_failing_resources"] = sum(
                    1 for f in findings if f.status == "FAIL"
                )
            try:
                result = jira_integration.send_finding(
                    **kwargs,
                    project_key=project_key,
                    issue_type=issue_type,
                    tenant_info=tenant_info,
                )
            except JiraBaseException as error:
                error_message = error.message or JIRA_GENERIC_SEND_ERROR
                logger.exception(
                    f"Failed to send {noun} %s to Jira: %s", label, error_message
                )
                error_messages.append(error_message)
                continue
            except Exception:
                logger.exception(f"Failed to send {noun} %s to Jira", label)
                error_messages.append(JIRA_GENERIC_SEND_ERROR)
                continue

            if result:
                num_tickets_created += 1
                _track_jira_ticket(
                    tenant_id,
                    integration_id,
                    result,
                    findings,
                    kwargs,
                    project_key=project_key,
                    issue_type=issue_type,
                    dispatch_mode=dispatch_mode,
                    created_by_id=created_by_id,
                )
                logger.info(
                    f"{noun.capitalize()} %s sent to Jira as %s",
                    label,
                    result.get("key") if isinstance(result, dict) else result,
                )
            else:
                error_message = JIRA_GENERIC_SEND_ERROR
                logger.error(error_message)
                error_messages.append(error_message)

    result = {
        "created_count": num_tickets_created,
        "failed_count": len(sends) - num_tickets_created,
    }
    if error_messages:
        result["error"] = "; ".join(dict.fromkeys(error_messages))

    return result
