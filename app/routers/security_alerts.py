"""A candidate's own view of their account's security: the sign-in history and
questions about sign-ins from a new device.

The question is put only to a device the account used before that sign-in. Otherwise
whoever has just got in with a stolen password could answer "it was me"."""
from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.db.store import FraudEvent, User, store
from app.models.schemas import AlertAnswer, LoginEventDto, SecurityAlertDto, SimpleStatusResponse
from app.security import audit, fraud
from app.security.deps import require_candidate

router = APIRouter(prefix="/api/v1/users/me", tags=["security"])


def _open_alerts(user: User, request: Request) -> List[FraudEvent]:
    device = audit.device_id(request)
    events = store.fraud_events(fraud.now() - fraud.RISK_WINDOW, user_id=user.id, rule="NEW_DEVICE", status="NEW")
    return [e for e in events if not e.owner_answer
            and device in {k.device_id for k in fraud.known_devices(user.id, e.created_at)}]


@router.get("/logins", response_model=List[LoginEventDto])
def my_logins(request: Request, user: User = Depends(require_candidate)) -> List[LoginEventDto]:
    """The candidate's last 10 sign-ins, so they can spot one that was not theirs."""
    device = audit.device_id(request)
    return [LoginEventDto(ip=e.ip, channel=e.channel, success=e.success, user_agent=e.user_agent,
                          this_device=e.device_id == device, created_at=e.created_at.strftime("%Y-%m-%d %H:%M"))
            for e in store.login_events_for(user.id)]


@router.get("/alerts", response_model=List[SecurityAlertDto])
def alerts(request: Request, user: User = Depends(require_candidate)) -> List[SecurityAlertDto]:
    return [SecurityAlertDto(id=e.id, device=e.device_name, ip=e.ip,
                             created_at=e.created_at.strftime("%Y-%m-%d %H:%M"))
            for e in _open_alerts(user, request)]


@router.post("/alerts/{alert_id}", response_model=SimpleStatusResponse)
def answer(alert_id: str, body: AlertAnswer, request: Request,
           user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    event = next((e for e in _open_alerts(user, request) if e.id == alert_id), None)
    if event is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ogohlantirish topilmadi")
    if body.mine:
        event.owner_answer, event.status, event.reviewed_by = "MINE", "DISMISSED", user.id
        message = "Rahmat, qurilma tasdiqlandi"
    else:
        event.owner_answer, event.score = "NOT_MINE", 100
        message = "Parolni hoziroq yangilang. Administrator xabardor qilindi"
    store.save_fraud_event(event)
    return SimpleStatusResponse(status=event.owner_answer, message=message)
