import time

from fastapi.testclient import TestClient

from src.api.server import create_app


def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


class TestIntegrationAuth:
    def setup_method(self):
        self.client = TestClient(create_app())

    def test_anonymous_principal_is_denied_before_webhook_management(self):
        response = self.client.post("/api/v2/webhooks?name=audit&target_url=https://example.com")

        assert response.status_code == 401

    def test_malformed_principal_is_denied_before_webhook_management(self):
        response = self.client.post(
            "/api/v2/webhooks?name=audit&target_url=https://example.com",
            headers=auth_header("not-a-valid-token"),
        )

        assert response.status_code == 401

    def test_disabled_principal_is_denied_before_webhook_management(self):
        response = self.client.post(
            "/api/v2/webhooks?name=audit&target_url=https://example.com",
            headers=auth_header("user:disabled-user:admin:disabled:webhook:manage"),
        )

        assert response.status_code == 401

    def test_expired_principal_is_denied_before_webhook_management(self):
        expired_at = int(time.time()) - 60

        response = self.client.post(
            "/api/v2/webhooks?name=audit&target_url=https://example.com",
            headers=auth_header(f"user:stale-admin:admin:active:webhook:manage:{expired_at}"),
        )

        assert response.status_code == 401

    def test_insufficiently_scoped_principal_is_denied_before_webhook_management(self):
        response = self.client.post(
            "/api/v2/webhooks?name=audit&target_url=https://example.com",
            headers=auth_header("user:viewer:user:active:agent:read"),
        )

        assert response.status_code == 403

    def test_authorized_workspace_admin_can_manage_webhooks(self):
        response = self.client.post(
            "/api/v2/webhooks?name=audit&target_url=https://example.com",
            headers=auth_header("user:workspace-admin:admin:active:webhook:manage"),
        )

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "created"
        assert body["webhook"]["created_by"] == "workspace-admin"
