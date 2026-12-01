from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

WebhookProvider = Literal["slack", "discord", "generic"]
WebhookSeverity = Literal["critical", "high", "medium", "low", "any"]


class WebhookCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    provider: WebhookProvider = "slack"
    webhook_url: str = Field(min_length=12, max_length=1024)
    signing_secret: Optional[str] = Field(default=None, max_length=256)
    is_active: bool = True
    min_severity: WebhookSeverity = "high"
    notify_on_secrets: bool = True
    notify_on_code_scan: bool = True
    notify_on_domain_scan: bool = True


class WebhookUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    provider: Optional[WebhookProvider] = None
    webhook_url: Optional[str] = Field(default=None, min_length=12, max_length=1024)
    signing_secret: Optional[str] = Field(default=None, max_length=256)
    is_active: Optional[bool] = None
    min_severity: Optional[WebhookSeverity] = None
    notify_on_secrets: Optional[bool] = None
    notify_on_code_scan: Optional[bool] = None
    notify_on_domain_scan: Optional[bool] = None


class WebhookResponse(BaseModel):
    id: str
    name: str
    provider: str
    webhook_url_masked: str
    has_signing_secret: bool
    is_active: bool
    min_severity: str
    notify_on_secrets: bool
    notify_on_code_scan: bool
    notify_on_domain_scan: bool
    last_triggered_at: Optional[datetime] = None
    last_status: Optional[str] = None
    last_error: Optional[str] = None
    created_at: datetime


class WebhookDeliveryLogResponse(BaseModel):
    id: str
    webhook_id: str
    webhook_name: Optional[str] = None
    scan_job_id: Optional[str] = None
    event_type: str
    status: str
    http_status: Optional[int] = None
    response_excerpt: Optional[str] = None
    payload_summary: dict[str, Any] = Field(default_factory=dict)
    delivered_at: datetime


class WebhookTestResponse(BaseModel):
    delivered: bool
    http_status: Optional[int] = None
    message: str
    delivery_log: WebhookDeliveryLogResponse
