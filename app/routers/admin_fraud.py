"""What the administrator sees and decides: fraud events, blocked accounts and
reports about questions. Employers and mentors have no access, because the events
hold sign-in addresses of candidates who never applied to them."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.db.store import User, store
from app.models.schemas import AuditEntryDto, FraudEventDto, QuestionReportDto, SimpleStatusResponse
from app.security import audit, fraud
from app.security.deps import require_admin
from app.services import grading

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


ACTIONS = {
    "INTERVIEW_STATUS": "Intervyu so'rovi",
    "INTERVIEW_SCORE": "Intervyu bahosi",
    "INTERVIEW_NOTES": "Intervyu izohi",
    "APPLICATION_STATUS": "Ariza holati",
    "VACANCY_DELETED": "Vakansiya o'chirildi",
    "ACCOUNT_BLOCK": "Hisobni bloklash",
    "ACCOUNT_CLOSE": "Hisob egasi hisobini o'chirdi",
    "ACCOUNT_ERASE": "O'chirilgan hisob ma'lumotlari yo'q qilindi",
    "TEST_BROKEN": "Sinov qoidasi buzildi",
    "TEST_QUIT": "Sinovdan chiqildi",
    "FRAUD_REVIEW": "Shubhali holat bo'yicha qaror",
}


def _time(at: datetime) -> str:
    return at.strftime("%Y-%m-%d %H:%M")


@router.get("/fraud", response_model=list[FraudEventDto])
def events(_: User = Depends(require_admin)) -> list[FraudEventDto]:
    """The last 30 days, open events first."""
    rows = store.fraud_events(fraud.now() - fraud.RISK_WINDOW)
    rows.sort(key=lambda e: e.status != "NEW")         # stable: newest first inside each group
    ids = {e.user_id for e in rows[:200] if e.user_id}
    users, risks = {i: store.by_id(i) for i in ids}, {i: fraud.risk(i) for i in ids}
    result = []
    for e in rows[:200]:
        u = users.get(e.user_id)
        result.append(FraudEventDto(
            id=e.id, rule=e.rule, title=fraud.TITLES[e.rule], detail=e.detail, score=e.score, status=e.status,
            user_id=e.user_id, user_name=u.full_name if u else None, user_risk=risks.get(e.user_id, e.score),
            blocked=u.blocked if u else False, ip=e.ip, device=e.device_name, owner_answer=e.owner_answer,
            created_at=_time(e.created_at)))
    return result


def _review(event_id: str, verdict: str, request: Request, admin: User) -> SimpleStatusResponse:
    event = store.get_fraud_event(event_id)
    if event is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Hodisa topilmadi")
    audit.record_change(request, admin, "FRAUD_REVIEW", event.id, event.user_id, event.status, verdict)
    event.status, event.reviewed_by = verdict, admin.id
    store.save_fraud_event(event)
    return SimpleStatusResponse(status=verdict, message="Qaror saqlandi")


@router.post("/fraud/{event_id}/confirm", response_model=SimpleStatusResponse)
def confirm(event_id: str, request: Request, admin: User = Depends(require_admin)) -> SimpleStatusResponse:
    return _review(event_id, "CONFIRMED", request, admin)


@router.post("/fraud/{event_id}/dismiss", response_model=SimpleStatusResponse)
def dismiss(event_id: str, request: Request, admin: User = Depends(require_admin)) -> SimpleStatusResponse:
    return _review(event_id, "DISMISSED", request, admin)


def _set_blocked(user_id: str, blocked: bool, request: Request, admin: User) -> SimpleStatusResponse:
    user = store.by_id(user_id)
    if user is None or user.role == "ADMIN":
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Foydalanuvchi topilmadi")
    names = {True: "BLOCKED", False: "ACTIVE"}
    audit.record_change(request, admin, "ACCOUNT_BLOCK", user_id, user_id, names[user.blocked], names[blocked])
    store.set_blocked(user_id, blocked)
    return SimpleStatusResponse(status="BLOCKED" if blocked else "ACTIVE",
                                message="Hisob bloklandi" if blocked else "Blok olib tashlandi")


@router.post("/users/{user_id}/block", response_model=SimpleStatusResponse)
def block(user_id: str, request: Request, admin: User = Depends(require_admin)) -> SimpleStatusResponse:
    return _set_blocked(user_id, True, request, admin)


@router.post("/users/{user_id}/unblock", response_model=SimpleStatusResponse)
def unblock(user_id: str, request: Request, admin: User = Depends(require_admin)) -> SimpleStatusResponse:
    return _set_blocked(user_id, False, request, admin)


@router.get("/reports", response_model=list[QuestionReportDto])
def reports(_: User = Depends(require_admin)) -> list[QuestionReportDto]:
    result = []
    for r in store.list_reports():
        user = store.by_id(r.user_id)
        question = grading.find_question(r.question_id, user)
        result.append(QuestionReportDto(
            question_id=r.question_id, question=question["text"] if question else "", reason=r.reason,
            user_name=user.full_name if user else "—", created_at=_time(r.created_at)))
    return result


@router.get("/audit", response_model=list[AuditEntryDto])
def audit_log(_: User = Depends(require_admin)) -> list[AuditEntryDto]:
    """Who changed scores, applications and accounts: the latest 200 entries."""
    rows = store.audit_log()
    people = {i: store.by_id(i) for i in {r.actor_id for r in rows} | {r.subject_id for r in rows if r.subject_id}}

    def name(user_id):
        if user_id == audit.SYSTEM:
            return "Tizim"
        return people[user_id].full_name if people.get(user_id) else "o'chirilgan hisob" if user_id else ""

    return [AuditEntryDto(id=r.id, action=ACTIONS.get(r.action, r.action), actor=name(r.actor_id),
                          subject=name(r.subject_id), target=r.target, old=r.old, new=r.new, ip=r.ip,
                          created_at=_time(r.created_at)) for r in rows]
