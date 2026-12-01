import hashlib
import hmac
import io
import json
from unittest.mock import MagicMock, patch

from app.engines.notifications.webhook_notifier import build_webhook_payload, should_trigger_webhook


def _register_admin_and_headers(client):
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@webguard.io",
            "username": "admin_sec",
            "password": "StrongPassword123!",
            "full_name": "Admin Lead",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email_or_username": "admin_sec", "password": "StrongPassword123!"},
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_webhook_ssrf_and_scheme_validation(client):
    headers = _register_admin_and_headers(client)

    bad_urls = [
        "http://hooks.example.com/insecure",
        "https://localhost/webhook",
        "https://127.0.0.1/webhook",
        "https://169.254.169.254/latest/meta-data",
        "https://alerts.internal/hook",
        "https://user:pass@hooks.example.com/secret",
    ]
    for bad_url in bad_urls:
        resp = client.post(
            "/api/v1/webhooks",
            headers=headers,
            json={"name": "Bad Hook", "provider": "generic", "webhook_url": bad_url},
        )
        assert resp.status_code == 400, f"Expected 400 for {bad_url}, got {resp.status_code}"


def test_webhook_requires_admin_role(client):
    _register_admin_and_headers(client)
    # Second user automatically gets analyst role
    client.post(
        "/api/v1/auth/register",
        json={
            "email": "analyst@webguard.io",
            "username": "sec_analyst",
            "password": "StrongPassword123!",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email_or_username": "sec_analyst", "password": "StrongPassword123!"},
    )
    analyst_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    resp = client.post(
        "/api/v1/webhooks",
        headers=analyst_headers,
        json={
            "name": "Analyst Hook",
            "provider": "slack",
            "webhook_url": "https://hooks.slack.com/services/T000/B000/SECRETTOKEN123",
        },
    )
    assert resp.status_code == 403


def test_webhook_crud_masking_and_signed_delivery_on_code_scan(client):
    headers = _register_admin_and_headers(client)

    with patch("app.services.webhook_service.resolve_and_validate_host", return_value=["93.184.216.34"]):
        create_resp = client.post(
            "/api/v1/webhooks",
            headers=headers,
            json={
                "name": "SecOps Generic Hook",
                "provider": "generic",
                "webhook_url": "https://alerts.example.com/hooks/secret-token-998877",
                "signing_secret": "super-hmac-secret",
                "min_severity": "high",
                "notify_on_secrets": True,
            },
        )
    assert create_resp.status_code == 201
    hook = create_resp.json()
    assert hook["has_signing_secret"] is True
    assert "secret-token-998877" not in hook["webhook_url_masked"]
    assert hook["webhook_url_masked"].startswith("https://alerts.example.com/hooks/")

    captured_calls = []

    def fake_post(url, content=None, headers=None):
        captured_calls.append({"url": url, "content": content, "headers": headers or {}})
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.text = "ok"
        return mock_resp

    mock_client_instance = MagicMock()
    mock_client_instance.post.side_effect = fake_post
    mock_client_ctx = MagicMock()
    mock_client_ctx.__enter__.return_value = mock_client_instance
    mock_client_ctx.__exit__.return_value = False

    # Run test ping
    with patch("app.engines.notifications.webhook_notifier.resolve_and_validate_host", return_value=["93.184.216.34"]), \
         patch("app.engines.notifications.webhook_notifier.httpx.Client", return_value=mock_client_ctx):
        ping_resp = client.post(f"/api/v1/webhooks/{hook['id']}/test", headers=headers)

    assert ping_resp.status_code == 200
    assert ping_resp.json()["delivered"] is True
    assert len(captured_calls) == 1
    sig_header = captured_calls[0]["headers"].get("X-WebGuard-Signature", "")
    expected_sig = "sha256=" + hmac.new(b"super-hmac-secret", captured_calls[0]["content"], hashlib.sha256).hexdigest()
    assert sig_header == expected_sig

    # Now run a code scan containing a high/critical vulnerability and a sensitive credential
    # Verify webhook triggers automatically AND raw secret is NEVER leaked into webhook body
    fake_secret_token = "SuperRandomJwtSecretKey" + "9988AbCdEf"
    vulnerable_code = (
        "import subprocess\n"
        f"JWT_SECRET = '{fake_secret_token}'\n"
        "def run_cmd(arg):\n"
        "    return subprocess.run(arg, shell=True)\n"
    ).encode("utf-8")

    with patch("app.engines.notifications.webhook_notifier.resolve_and_validate_host", return_value=["93.184.216.34"]), \
         patch("app.engines.notifications.webhook_notifier.httpx.Client", return_value=mock_client_ctx):
        scan_resp = client.post(
            "/api/v1/code-scans/upload",
            headers=headers,
            files=[("files", ("runner.py", io.BytesIO(vulnerable_code), "text/x-python"))],
        )

    assert scan_resp.status_code == 201
    assert scan_resp.json()["status"] == "completed"
    assert len(captured_calls) == 2

    alert_body = json.loads(captured_calls[1]["content"].decode("utf-8"))
    assert alert_body["event"] == "scan_alert"
    assert alert_body["confirmed_findings"] >= 1
    assert alert_body["sensitive_findings_count"] >= 1
    assert fake_secret_token not in json.dumps(alert_body)

    logs_resp = client.get("/api/v1/webhooks/logs", headers=headers)
    assert logs_resp.status_code == 200
    assert len(logs_resp.json()) == 2
    assert logs_resp.json()[0]["status"] == "delivered"


def test_webhook_failure_does_not_fail_scan(client):
    headers = _register_admin_and_headers(client)
    with patch("app.services.webhook_service.resolve_and_validate_host", return_value=["93.184.216.34"]):
        client.post(
            "/api/v1/webhooks",
            headers=headers,
            json={
                "name": "Broken Hook",
                "provider": "slack",
                "webhook_url": "https://hooks.slack.com/services/T000/B000/BROKENHOOK",
                "min_severity": "any",
            },
        )

    # Simulate HTTP redirect (must be blocked) during scan notification
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    redirect_resp.text = "Redirect"

    mock_client_instance = MagicMock()
    mock_client_instance.post.return_value = redirect_resp
    mock_client_ctx = MagicMock()
    mock_client_ctx.__enter__.return_value = mock_client_instance
    mock_client_ctx.__exit__.return_value = False

    py_code = b"print('hello web guard')"
    with patch("app.engines.notifications.webhook_notifier.resolve_and_validate_host", return_value=["93.184.216.34"]), \
         patch("app.engines.notifications.webhook_notifier.httpx.Client", return_value=mock_client_ctx):
        scan_resp = client.post(
            "/api/v1/code-scans/upload",
            headers=headers,
            files=[("files", ("app.py", io.BytesIO(py_code), "text/x-python"))],
        )

    assert scan_resp.status_code == 201
    assert scan_resp.json()["status"] == "completed"

    logs = client.get("/api/v1/webhooks/logs", headers=headers).json()
    assert len(logs) == 1
    assert logs[0]["status"] == "failed"
    assert "Redirect" in (logs[0]["response_excerpt"] or "")


def test_provider_payload_formatters_and_threshold_logic():
    summary = {
        "trigger_reason": "severity_high_threshold_met",
        "scan_id": "scan-123",
        "scan_type": "code_upload",
        "target_label": "demo-app",
        "timestamp": "2026-12-01T00:00:00Z",
        "confirmed_findings": 2,
        "total_findings": 3,
        "sensitive_findings_count": 1,
        "severity_breakdown": {"critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0},
        "top_findings": [{"severity": "critical", "title": "Command Injection", "location": "app.py:4"}],
    }

    slack_body = build_webhook_payload("slack", "scan_alert", summary)
    assert "blocks" in slack_body and "Command Injection" in json.dumps(slack_body)

    discord_body = build_webhook_payload("discord", "scan_alert", summary)
    assert discord_body["embeds"][0]["color"] == 0xEF4444

    # Medium finding should NOT trigger high-only threshold if no secrets
    trigger, _ = should_trigger_webhook(
        is_active=True,
        min_severity="high",
        notify_on_secrets=True,
        notify_on_code_scan=True,
        notify_on_domain_scan=True,
        scan_type="code_upload",
        severity_breakdown={"critical": 0, "high": 0, "medium": 4, "low": 2},
        sensitive_count=0,
    )
    assert trigger is False

    # Secret detected triggers even when severity breakdown is zero
    trigger_sec, reason = should_trigger_webhook(
        is_active=True,
        min_severity="critical",
        notify_on_secrets=True,
        notify_on_code_scan=True,
        notify_on_domain_scan=True,
        scan_type="code_upload",
        severity_breakdown={"critical": 0, "high": 0, "medium": 0, "low": 0},
        sensitive_count=1,
    )
    assert trigger_sec is True and reason == "sensitive_secrets_detected"
