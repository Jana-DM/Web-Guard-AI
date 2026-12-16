from app.services.report_service import _render_pdf_bytes


def test_render_pdf_bytes_empty_and_with_findings():
    empty_payload = {
        "generated_at": "2026-12-16T12:00:00+00:00",
        "executive_summary": "No vulnerabilities detected.",
        "findings": [],
    }
    pdf_empty = _render_pdf_bytes(empty_payload)
    assert pdf_empty.startswith(b"%PDF-")

    populated_payload = {
        "generated_at": "2026-12-16T12:00:00+00:00",
        "executive_summary": "1 confirmed issue & remediation recommended.",
        "findings": [
            {
                "severity": "high",
                "classification": "CONFIRMED",
                "title": "Reflected <script> XSS & Injection",
                "location": "src/app.py:42",
                "confidence_score": 0.95,
            }
        ],
    }
    pdf_populated = _render_pdf_bytes(populated_payload)
    assert pdf_populated.startswith(b"%PDF-")
    assert len(pdf_populated) > len(pdf_empty)


def test_pdf_report_generate_and_download_endpoint(client):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "pdf_tester@webguard.io",
            "username": "pdf_tester",
            "password": "StrongPassword123!",
            "full_name": "PDF Tester",
        },
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email_or_username": "pdf_tester", "password": "StrongPassword123!"},
    )
    assert login.status_code == 200
    auth_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    gen_res = client.post(
        "/api/v1/reports/generate",
        headers=auth_headers,
        json={"format": "pdf", "include_non_confirmed": True},
    )
    assert gen_res.status_code == 200
    body = gen_res.json()
    assert body["format"] == "pdf"
    assert body["filename"].endswith(".pdf")

    dl_res = client.get(body["download_url"], headers=auth_headers)
    assert dl_res.status_code == 200
    assert dl_res.headers["content-type"].startswith("application/pdf")
    assert dl_res.content.startswith(b"%PDF-")
