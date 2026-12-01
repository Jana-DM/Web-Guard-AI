from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.exceptions import SSRFProtectionError
from app.database.session import get_db
from app.dependencies import get_current_user, require_admin
from app.models.user import User
from app.schemas.webhook import (
    WebhookCreateRequest,
    WebhookDeliveryLogResponse,
    WebhookResponse,
    WebhookTestResponse,
    WebhookUpdateRequest,
)
from app.services.webhook_service import (
    create_webhook,
    delete_webhook,
    list_delivery_logs,
    list_webhooks,
    trigger_test_webhook,
    update_webhook,
)

router = APIRouter(prefix="/webhooks", tags=["Webhooks & Alerts"])


@router.get("", response_model=list[WebhookResponse])
def get_webhooks(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_webhooks(db)


@router.post("", response_model=WebhookResponse, status_code=status.HTTP_201_CREATED)
def add_webhook(
    payload: WebhookCreateRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return create_webhook(
            db=db,
            payload=payload,
            actor_user_id=admin_user.id,
            ip_address=request.client.host if request.client else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except SSRFProtectionError:
        raise


@router.put("/{webhook_id}", response_model=WebhookResponse)
def modify_webhook(
    webhook_id: str,
    payload: WebhookUpdateRequest,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        return update_webhook(
            db=db,
            webhook_id=webhook_id,
            payload=payload,
            actor_user_id=admin_user.id,
            ip_address=request.client.host if request.client else None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{webhook_id}")
def remove_webhook(
    webhook_id: str,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return delete_webhook(
        db=db,
        webhook_id=webhook_id,
        actor_user_id=admin_user.id,
        ip_address=request.client.host if request.client else None,
    )


@router.post("/{webhook_id}/test", response_model=WebhookTestResponse)
def test_webhook(
    webhook_id: str,
    request: Request,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    return trigger_test_webhook(
        db=db,
        webhook_id=webhook_id,
        actor_user_id=admin_user.id,
        ip_address=request.client.host if request.client else None,
    )


@router.get("/logs", response_model=list[WebhookDeliveryLogResponse])
def get_webhook_delivery_logs(
    limit: int = 30,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return list_delivery_logs(db=db, limit=limit)
