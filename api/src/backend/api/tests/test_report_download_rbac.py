"""Report downloads are for account administrators (MANAGE_ACCOUNT) only."""

import pytest
from django.urls import reverse
from rest_framework import status

SCAN_DOWNLOADS = [
    ("scan-report", {}),
    ("scan-compliance", {"name": "cis_1.4_aws"}),
    ("scan-compliance-ocsf", {"name": "cis_1.4_aws"}),
    ("scan-cis", {}),
    ("scan-threatscore", {}),
    ("scan-ens", {}),
    ("scan-nis2", {}),
    ("scan-csa", {}),
]

AGGREGATED_PDF_URLS = [
    ("get", "/api/v1/cross-provider-compliance-overviews/pdf/latest"),
    ("post", "/api/v1/cross-provider-compliance-overviews/pdf"),
    ("get", "/api/v1/cross-account-compliance-overviews/pdf/latest"),
    ("post", "/api/v1/cross-account-compliance-overviews/pdf"),
]


@pytest.mark.django_db
class TestReportDownloadsAreAdminOnly:
    @pytest.mark.parametrize("url_name, extra", SCAN_DOWNLOADS)
    def test_scan_downloads_are_forbidden_without_manage_account(
        self, authenticated_client_no_permissions_rbac, scans_fixture, url_name, extra
    ):
        url = reverse(url_name, kwargs={"pk": scans_fixture[0].id, **extra})

        response = authenticated_client_no_permissions_rbac.get(url)

        assert response.status_code == status.HTTP_403_FORBIDDEN

    @pytest.mark.parametrize("method, url", AGGREGATED_PDF_URLS)
    def test_aggregated_pdfs_are_forbidden_without_manage_account(
        self, authenticated_client_no_permissions_rbac, method, url
    ):
        response = getattr(authenticated_client_no_permissions_rbac, method)(
            url, QUERY_STRING="filter[compliance_id]=dora_2022_2554"
        )

        assert response.status_code == status.HTTP_403_FORBIDDEN

    def test_reading_scans_stays_open_without_manage_account(
        self, authenticated_client_no_permissions_rbac, scans_fixture
    ):
        response = authenticated_client_no_permissions_rbac.get(reverse("scan-list"))

        assert response.status_code == status.HTTP_200_OK

    def test_overviews_stay_open_without_manage_account(
        self, authenticated_client_no_permissions_rbac
    ):
        response = authenticated_client_no_permissions_rbac.get(
            "/api/v1/cross-provider-compliance-overviews",
            {"filter[compliance_id]": "dora_2022_2554"},
        )

        assert response.status_code != status.HTTP_403_FORBIDDEN

    def test_admin_still_reaches_the_report_endpoint(
        self, authenticated_client, scans_fixture
    ):
        url = reverse("scan-report", kwargs={"pk": scans_fixture[0].id})

        response = authenticated_client.get(url)

        assert response.status_code != status.HTTP_403_FORBIDDEN
