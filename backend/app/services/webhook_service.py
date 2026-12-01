from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from app.core.exceptions import ResourceNotFoundError
from app.engines.domain_scanner.target_validator import resolve_and_validate_host
from app.engines.notifications.webhook_notifier import (
    build_webhook_payload,
    send_webhook_request,
    should_trigger_webhook,
)
from app.models.audit_log import AuditLog
from app.models.scan_job import ScanJob
from app.models.vulnerability import Vulnerability
from app.models.webhook import WebhookConfig, WebhookDeliveryLog
from app.schemas.webhook import (
    WebhookCreateRequest,
    WebhookDeliveryLogResponse,
    WebhookResponse,
    WebhookTestResponse,
    WebhookUpdateRequest,
)
from app.utils.validators import mask_webhook_url, validate_webhook_url

logger = logging.getLogger(__name__)
_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def to_webhook_response(hook: WebhookConfig) -> WebhookResponse:
    return WebhookResponse(
        id=hook.id,
        name=hook.name,
        provider=hook.provider,
        webhook_url_masked=mask_webhook_url(hook.webhook_url),
        has_signing_secret=bool(hook.signing_secret),
        is_active=hook.is_active,
        min_severity=hook.min_severity,
        notify_on_secrets=hook.notify_on_secrets,
        notify_on_code_scan=hook.notify_on_code_scan,
        notify_on_domain_scan=hook.notify_on_domain_scan,
        last_triggered_at=hook.last_triggered_at,
        last_status=hook.last_status,
        last_error=hook.last_error,
        created_at=hook.created_at,
    )


def to_delivery_log_response(
    log: WebhookDeliveryLog, webhook_name: str | None = None
) -> WebhookDeliveryLogResponse:
    return WebhookDeliveryLogResponse(
        id=log.id,
        webhook_id=log.webhook_id,
        webhook_name=webhook_name or (log.webhook.name if log.webhook else None),
        scan_job_id=log.scan_job_id,
        event_type=log.event_type,
        status=log.status,
        http_status=log.http_status,
        response_excerpt=log.response_excerpt,
        payload_summary=log.payload_summary or {},
        delivered_at=log.delivered_at,
    )


def _validate_and_resolve_webhook_url(raw_url: str) -> str:
    safe_url = validate_webhook_url(raw_url)
    hostname = urlparse(safe_url).hostname or ""
    resolve_and_validate_host(hostname)
    return safe_url


def list_webhooks(db: Session) -> list[WebhookResponse]:
    hooks = db.query(WebhookConfig).order_by(WebhookConfig.created_at.desc()).all()
    return [to_webhook_response(h) for h in hooks]


def create_webhook(
    db: Session,
    payload: WebhookCreateRequest,
    actor_user_id: str,
    ip_address: str | None = None,
) -> WebhookResponse:
    safe_url = _validate_and_resolve_webhook_url(payload.webhook_url)
    hook = WebhookConfig(
        created_by=actor_user_id,
        name=payload.name.strip(),
        provider=payload.provider,
        webhook_url=safe_url,
        signing_secret=payload.signing_secret.strip() if payload.signing_secret else None,
        is_active=payload.is_active,
        min_severity=payload.min_severity,
        notify_on_secrets=payload.notify_on_secrets,
        notify_on_code_scan=payload.notify_on_code_scan,
        notify_on_domain_scan=payload.notify_on_domain_scan,
    )
    db.add(hook)
    db.flush()
    db.add(
        AuditLog(
            user_id=actor_user_id,
            action="webhook_created",
            resource_type="webhook_config",
            resource_id=hook.id,
            ip_address=ip_address,
            details={"name": hook.name, "provider": hook.provider, "min_severity": hook.min_severity},
        )
    )
    db.commit()
    db.refresh(hook)
    return to_webhook_response(hook)


def update_webhook(
    db: Session,
    webhook_id: str,
    payload: WebhookUpdateRequest,
    actor_user_id: str,
    ip_address: str | None = None,
) -> WebhookResponse:
    hook = db.query(WebhookConfig).filter(WebhookConfig.id == webhook_id).first()
    if not hook:
        raise ResourceNotFoundError("WebhookConfig")

    data = payload.model_dump(exclude_unset=True)
    if "webhook_url" in data and data["webhook_url"] is not None:
        data["webhook_url"] = _validate_and_resolve_webhook_url(data["webhook_url"])
    if "signing_secret" in data and data["signing_secret"] is not None:
        cleaned_secret = data["signing_secret"].strip()
        data["signing_secret"] = cleaned_secret or None
    if "name" in data and data["name"] is not None:
        data["name"] = data["name"].strip()

    for key, val in data.items():
        setattr(hook, key, val)

    db.add(
        AuditLog(
            user_id=actor_user_id,
            action="webhook_updated",
            resource_type="webhook_config",
            resource_id=hook.id,
            ip_address=ip_address,
            details={"updated_fields": sorted(data.keys())},
        )
    )
    db.commit()
    db.refresh(hook)
    return to_webhook_response(hook)


def delete_webhook(
    db: Session,
    webhook_id: str,
    actor_user_id: str,
    ip_address: str | None = None,
) -> dict[str, str]:
    hook = db.query(WebhookConfig).filter(WebhookConfig.id == webhook_id).first()
    if not hook:
        raise ResourceNotFoundError("WebhookConfig")

    hook_name = hook.name
    db.delete(hook)
    db.add(
        AuditLog(
            user_id=actor_user_id,
            action="webhook_deleted",
            resource_type="webhook_config",
            resource_id=webhook_id,
            ip_address=ip_address,
            details={"name": hook_name},
        )
    )
    db.commit()
    return {"deleted_id": webhook_id}


def list_delivery_logs(db: Session, limit: int = 30) -> list[WebhookDeliveryLogResponse]:
    logs = (
        db.query(WebhookDeliveryLog)
        .order_by(WebhookDeliveryLog.delivered_at.desc())
        .limit(min(max(limit, 1), 100))
        .all()
    )
    return [to_delivery_log_response(log) for log in logs]


def _deliver_and_record(
    db: Session,
    hook: WebhookConfig,
    event_type: str,
    summary_data: dict[str, Any],
    scan_job_id: str | None = None,
) -> WebhookDeliveryLog:
    payload = build_webhook_payload(hook.provider, event_type, summary_data)
    ok, http_status, excerpt = send_webhook_request(
        hook.webhook_url,
        payload,
        signing_secret=hook.signing_secret,
    )

    now = datetime.now(timezone.utc)
    hook.last_triggered_at = now
    hook.last_status = "success" if ok else "failed"
    hook.last_error = None if ok else excerpt

    log_row = WebhookDeliveryLog(
        webhook_id=hook.id,
        scan_job_id=scan_job_id,
        event_type=event_type,
        status="delivered" if ok else "failed",
        http_status=http_status,
        response_excerpt=excerpt,
        payload_summary={
            "target_label": summary_data.get("target_label"),
            "trigger_reason": summary_data.get("trigger_reason"),
            "confirmed_findings": summary_data.get("confirmed_findings", 0),
            "sensitive_findings_count": summary_data.get("sensitive_findings_count", 0),
        },
        delivered_at=now,
    )
    db.add(log_row)
    return log_row


def trigger_test_webhook(
    db: Session,
    webhook_id: str,
    actor_user_id: str,
    ip_address: str | None = None,
) -> WebhookTestResponse:
    hook = db.query(WebhookConfig).filter(WebhookConfig.id == webhook_id).first()
    if not hook:
        raise ResourceNotFoundError("WebhookConfig")

    test_summary: dict[str, Any] = {
        "trigger_reason": "manual_test_ping",
        "scan_id": "test-ping",
        "scan_type": "connectivity_check",
        "target_label": "Web Guard AI Alert Verification",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "confirmed_findings": 0,
        "total_findings": 0,
        "sensitive_findings_count": 0,
        "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "top_findings": [],
    }

    log_row = _deliver_and_record(db, hook, event_type="test_ping", summary_data=test_summary)
    db.add(
        AuditLog(
            user_id=actor_user_id,
            action="webhook_test_triggered",
            resource_type="webhook_config",
            resource_id=hook.id,
            ip_address=ip_address,
            details={"status": log_row.status, "http_status": log_row.http_status},
        )
    )
    db.commit()
    db.refresh(log_row)

    delivered = log_row.status == "delivered"
    msg = (
        f"Test alert delivered to {hook.name} (HTTP {log_row.http_status})."
        if delivered
        else f"Test alert failed: {log_row.response_excerpt or 'Connection error'}"
    )
    return WebhookTestResponse(
        delivered=delivered,
        http_status=log_row.http_status,
        message=msg,
        delivery_log=to_delivery_log_response(log_row, webhook_name=hook.name),
    )


def dispatch_scan_webhooks(
    db: Session,
    scan_job: ScanJob,
    active_vulns: list[Vulnerability],
    severity_breakdown: dict[str, int],
    sensitive_count: int = 0,
) -> int:
    """Dispatch real-time alerts to matching active webhooks after a scan completes."""
    hooks = db.query(WebhookConfig).filter(WebhookConfig.is_active.is_(True)).all()
    if not hooks:
        return 0

    sorted_vulns = sorted(
        active_vulns,
        key=lambda v: _SEV_ORDER.get((v.severity or "info").lower(), 0),
        reverse=True,
    )
    top_findings = [
        {
            "title": v.title,
            "severity": (v.severity or "medium").lower(),
            "classification": v.classification,
            "location": v.location,
            "cwe_id": v.cwe_id,
        }
        for v in sorted_vulns[:5]
    ]
    confirmed_count = sum(1 for v in active_vulns if v.classification == "CONFIRMED")

    delivered_count = 0
    for hook in hooks:
        trigger, reason = should_trigger_webhook(
            is_active=hook.is_active,
            min_severity=hook.min_severity,
            notify_on_secrets=hook.notify_on_secrets,
            notify_on_code_scan=hook.notify_on_code_scan,
            notify_on_domain_scan=hook.notify_on_domain_scan,
            scan_type=scan_job.scan_type,
            severity_breakdown=severity_breakdown,
            sensitive_count=sensitive_count,
        )
        if not trigger:
            continue

        summary_data = {
            "trigger_reason": reason,
            "scan_id": scan_job.id,
            "scan_type": scan_job.scan_type,
            "target_label": scan_job.target_label,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "confirmed_findings": confirmed_count,
            "total_findings": len(active_vulns),
            "sensitive_findings_count": sensitive_count,
            "severity_breakdown": severity_breakdown,
            "top_findings": top_findings,
        }
        try:
            log_row = _deliver_and_record(
                db, hook, event_type="scan_alert", summary_data=summary_data, scan_job_id=scan_job.id
            )
            if log_row.status == "delivered":
                delivered_count += 1
        except Exception as exc:
            logger.warning("Webhook delivery error for hook %s: %s", hook.id, exc)

    try:
        db.commit()
    except Exception as exc:
        logger.warning("Failed to persist webhook delivery logs: %s", exc)
        db.rollback()
    return delivered_count
