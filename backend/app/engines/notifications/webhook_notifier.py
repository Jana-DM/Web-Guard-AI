from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any
from urllib.parse import urlparse

import httpx

from app.core.exceptions import SSRFProtectionError
from app.engines.domain_scanner.target_validator import resolve_and_validate_host
from app.utils.validators import validate_webhook_url

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_DISCORD_COLORS = {
    "critical": 0xEF4444,
    "high": 0xF97316,
    "medium": 0xEAB308,
    "low": 0x06B6D4,
    "info": 0x3B82F6,
}


def should_trigger_webhook(
    *,
    is_active: bool,
    min_severity: str,
    notify_on_secrets: bool,
    notify_on_code_scan: bool,
    notify_on_domain_scan: bool,
    scan_type: str,
    severity_breakdown: dict[str, int],
    sensitive_count: int,
) -> tuple[bool, str]:
    """Evaluate whether a completed scan meets a webhook's notification rules."""
    if not is_active:
        return False, "disabled"

    if scan_type.startswith("code_") and not notify_on_code_scan:
        return False, "code_scans_muted"
    if scan_type == "domain" and not notify_on_domain_scan:
        return False, "domain_scans_muted"

    if notify_on_secrets and sensitive_count > 0:
        return True, "sensitive_secrets_detected"

    threshold_key = (min_severity or "high").lower()
    if threshold_key == "any":
        return True, "scan_completed"

    threshold = _SEV_RANK.get(threshold_key, 3)
    for sev_name, rank in _SEV_RANK.items():
        if rank >= threshold and int(severity_breakdown.get(sev_name, 0)) > 0:
            return True, f"severity_{threshold_key}_threshold_met"

    return False, "below_threshold"


def _highest_severity(severity_breakdown: dict[str, int], event_type: str) -> str:
    if event_type == "test_ping":
        return "info"
    for level in ("critical", "high", "medium", "low"):
        if int(severity_breakdown.get(level, 0)) > 0:
            return level
    return "info"


def _format_generic_payload(event_type: str, summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "service": "Web Guard AI",
        "event": event_type,
        "trigger_reason": summary.get("trigger_reason", event_type),
        "scan_id": summary.get("scan_id"),
        "scan_type": summary.get("scan_type"),
        "target_label": summary.get("target_label"),
        "timestamp": summary.get("timestamp"),
        "confirmed_findings": summary.get("confirmed_findings", 0),
        "total_findings": summary.get("total_findings", 0),
        "sensitive_findings_count": summary.get("sensitive_findings_count", 0),
        "severity_breakdown": summary.get("severity_breakdown", {}),
        "top_findings": summary.get("top_findings", []),
    }


def _format_slack_payload(event_type: str, summary: dict[str, Any]) -> dict[str, Any]:
    sev = summary.get("severity_breakdown", {})
    top = summary.get("top_findings", [])
    is_test = event_type == "test_ping"
    header = (
        "Web Guard AI — Test Webhook Ping"
        if is_test
        else f"Web Guard AI Alert: {summary.get('target_label', 'Target')}"
    )
    findings_lines = [
        f"• *[{f['severity'].upper()}]* {f['title']} (`{f['location']}`)"
        for f in top[:5]
    ]
    summary_text = (
        f"*Scan Type:* `{summary.get('scan_type', 'code_upload')}`  |  "
        f"*Confirmed:* `{summary.get('confirmed_findings', 0)}`  |  "
        f"*Secrets (Masked):* `{summary.get('sensitive_findings_count', 0)}`\n"
        f"*Severity Breakdown:* Critical `{sev.get('critical', 0)}` · "
        f"High `{sev.get('high', 0)}` · Medium `{sev.get('medium', 0)}` · Low `{sev.get('low', 0)}`"
    )

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": header[:150]}},
        {"type": "section", "text": {"type": "mrkdwn", "text": summary_text}},
    ]
    if findings_lines:
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": "*Top Validated Findings:*\n" + "\n".join(findings_lines)},
        })
    return {"text": f"{header} — Confirmed: {summary.get('confirmed_findings', 0)}", "blocks": blocks}


def _format_discord_payload(event_type: str, summary: dict[str, Any]) -> dict[str, Any]:
    sev = summary.get("severity_breakdown", {})
    top = summary.get("top_findings", [])
    highest = _highest_severity(sev, event_type)
    title = (
        "Web Guard AI — Test Webhook Ping"
        if event_type == "test_ping"
        else f"Security Alert: {summary.get('target_label', 'Target')}"
    )
    findings_block = (
        "\n".join(f"• **[{f['severity'].upper()}]** {f['title']} (`{f['location']}`)" for f in top[:5])
        if top
        else "No critical/high vulnerabilities reported."
    )
    return {
        "username": "Web Guard AI",
        "embeds": [
            {
                "title": title[:256],
                "color": _DISCORD_COLORS.get(highest, 0x06B6D4),
                "description": findings_block[:2000],
                "fields": [
                    {"name": "Scan Type", "value": str(summary.get("scan_type", "n/a")), "inline": True},
                    {"name": "Confirmed", "value": str(summary.get("confirmed_findings", 0)), "inline": True},
                    {"name": "Secrets (Masked)", "value": str(summary.get("sensitive_findings_count", 0)), "inline": True},
                    {
                        "name": "Severity Breakdown",
                        "value": (
                            f"Critical: {sev.get('critical', 0)} | High: {sev.get('high', 0)} | "
                            f"Medium: {sev.get('medium', 0)} | Low: {sev.get('low', 0)}"
                        ),
                        "inline": False,
                    },
                ],
                "timestamp": summary.get("timestamp"),
            }
        ],
    }


_FORMATTERS = {
    "slack": _format_slack_payload,
    "discord": _format_discord_payload,
    "generic": _format_generic_payload,
}


def build_webhook_payload(provider: str, event_type: str, summary: dict[str, Any]) -> dict[str, Any]:
    """Build provider-formatted webhook body without exposing any unmasked secret values."""
    formatter = _FORMATTERS.get((provider or "generic").lower(), _format_generic_payload)
    return formatter(event_type, summary)


def send_webhook_request(
    webhook_url: str,
    payload: dict[str, Any],
    signing_secret: str | None = None,
    timeout_seconds: float = 4.0,
) -> tuple[bool, int | None, str]:
    """Deliver outbound HTTPS JSON webhook with SSRF/DNS rebinding guard and optional HMAC signature."""
    try:
        safe_url = validate_webhook_url(webhook_url)
        hostname = urlparse(safe_url).hostname or ""
        resolve_and_validate_host(hostname)
    except (ValueError, SSRFProtectionError) as exc:
        return False, None, f"Blocked by SSRF/URL policy: {exc}"

    body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "WebGuardAI-AlertNotifier/1.0",
    }
    if signing_secret:
        digest = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
        headers["X-WebGuard-Signature"] = f"sha256={digest}"

    try:
        with httpx.Client(timeout=timeout_seconds, follow_redirects=False, verify=True) as client:
            resp = client.post(safe_url, content=body_bytes, headers=headers)
        if 300 <= resp.status_code < 400:
            return False, resp.status_code, "Redirect responses are disallowed for webhook security."
        delivered = 200 <= resp.status_code < 300
        excerpt = (resp.text or f"HTTP {resp.status_code}").strip()[:300]
        return delivered, resp.status_code, excerpt
    except httpx.HTTPError as exc:
        return False, None, str(exc)[:300]
