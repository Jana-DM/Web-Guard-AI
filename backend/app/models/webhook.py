import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONType, TimestampMixin, utcnow


class WebhookConfig(Base, TimestampMixin):
    """Outbound notification destination (Slack, Discord, or generic JSON webhook)."""

    __tablename__ = "webhook_configs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_by: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), default="slack", nullable=False)  # slack, discord, generic
    webhook_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    signing_secret: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    min_severity: Mapped[str] = mapped_column(String(16), default="high", nullable=False)  # critical, high, medium, low, any
    notify_on_secrets: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notify_on_code_scan: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notify_on_domain_scan: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    last_triggered_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)  # success, failed
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    delivery_logs = relationship("WebhookDeliveryLog", back_populates="webhook", cascade="all, delete-orphan")


class WebhookDeliveryLog(Base):
    """Immutable audit trail of outbound webhook alert deliveries."""

    __tablename__ = "webhook_delivery_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    webhook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("webhook_configs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_job_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)  # scan_alert, test_ping
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # delivered, failed
    http_status: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    response_excerpt: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    payload_summary: Mapped[dict] = mapped_column(JSONType, default=dict, nullable=False)
    delivered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    webhook = relationship("WebhookConfig", back_populates="delivery_logs")
