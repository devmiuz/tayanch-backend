"""Interviewer web-portal API (consumed by the React admin panel).

Mirrors the requirements' Part 2 (web portal): phone+password login with the
same Argon2id hashing, a live mock-interview request queue with accept/reject, an
Agora evaluation room with candidate context, and a score+notes submission. Every
route requires an INTERVIEWER-role JWT; scoring additionally checks the submitter
is the interviewer actually assigned to that room (server-side authorization)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response

from app.db.store import User, store
from app.routers import auth
from app.models.schemas import (
    AcceptResponse, AuthResponse, InterviewerLoginRequest, InterviewRequestDto,
    ScoreSubmitRequest, SimpleStatusResponse,
)
from app.security import audit, fraud, jwt_handler
from app.security.field_crypto import decrypt_file
from app.security.deps import BLOCKED, require_interviewer
from app.security.passwords import verify_password
from app.security.sanitizer import sanitize_text
from app.services import agora

router = APIRouter(prefix="/api/v1/interviewer", tags=["interviewer"])


def _req_to_dto(req) -> InterviewRequestDto:
    c = store.by_id(req.candidate_id)
    return InterviewRequestDto(
        request_id=req.request_id,
        candidate_name=c.full_name if c else "—",
        major=(c.major if c and c.major else "—"),
        aggregate_score=c.aggregate_score if c else 0,
        learning_score=c.current_xp if c else 0,
        interview_score=(req.interview_score if req.interview_score is not None else (c.interview_score if c else 0)),
        candidate_level=c.level if c else "—",
        average_answer_sec=store.average_answer_sec(c.id) if c else None,
        status=req.status,
        requested_at=req.requested_at,
    )


@router.post("/login", response_model=AuthResponse)
def login(req: InterviewerLoginRequest, request: Request) -> AuthResponse:
    phone = req.phone_number.strip()
    audit.ensure_not_locked(phone)             # Pillar 23 — brute-force lockout
    user = store.by_phone(phone)
    if user is None or user.role not in ("INTERVIEWER", "ADMIN") or not verify_password(req.password, user.password_hash):
        fraud.after_failed_login(
            audit.record_login(request, phone, False, "portal", user.id if user else None, "bad_credentials"))
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Telefon yoki parol noto'g'ri")
    if user.blocked:
        raise HTTPException(status.HTTP_403_FORBIDDEN, BLOCKED)
    audit.record_login(request, phone, True, "portal", user.id)
    sid = jwt_handler.new_session_id()
    user.active_sid = sid                      # single-session for the portal too
    access = jwt_handler.issue_access(user.id, user.role, sid)
    refresh, jti = jwt_handler.issue_refresh(user.id, sid)
    user.refresh_jti = jti
    store.save_user(user)
    return AuthResponse(access_token=access, refresh_token=refresh, session_id=sid, onboarded=True)


# The portal is exempt from the app signature, /auth is not; hence its own address.
router.post("/logout", response_model=SimpleStatusResponse)(auth.logout)


@router.get("/requests", response_model=list[InterviewRequestDto])
def requests(_: User = Depends(require_interviewer)) -> list[InterviewRequestDto]:
    rows = [r for r in store.list_requests() if r.status in ("PENDING", "ACCEPTED")]
    rows.sort(key=lambda r: r.requested_at, reverse=True)
    return [_req_to_dto(r) for r in rows]


@router.post("/requests/{request_id}/accept", response_model=AcceptResponse)
def accept(request_id: str, request: Request, user: User = Depends(require_interviewer)) -> AcceptResponse:
    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "So'rov topilmadi")
    if req.status not in ("PENDING", "ACCEPTED"):
        raise HTTPException(status.HTTP_409_CONFLICT, "So'rov allaqachon yopilgan")
    if req.status == "ACCEPTED" and req.interviewer_id != user.id:
        raise HTTPException(status.HTTP_409_CONFLICT, "So'rovni boshqa tekshiruvchi qabul qilgan")
    audit.record_change(request, user, "INTERVIEW_STATUS", request_id, req.candidate_id, req.status, "ACCEPTED")
    req.status = "ACCEPTED"
    req.interviewer_id = user.id
    req.channel = f"tayanch-{request_id}"
    store.save_request(req)
    token = agora.issue_rtc_token(req.channel, agora.INTERVIEWER_UID)
    return AcceptResponse(
        session_id=req.request_id, channel=req.channel,
        agora_token=token["token"], agora_app_id=token["app_id"], uid=agora.INTERVIEWER_UID,
        candidate=_req_to_dto(req),
    )


@router.post("/requests/{request_id}/reject", response_model=SimpleStatusResponse)
def reject(request_id: str, request: Request, user: User = Depends(require_interviewer)) -> SimpleStatusResponse:
    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "So'rov topilmadi")
    if req.status not in ("PENDING", "ACCEPTED"):
        raise HTTPException(status.HTTP_409_CONFLICT, "So'rov allaqachon yopilgan")
    if req.interviewer_id not in (None, user.id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "So'rovni boshqa tekshiruvchi qabul qilgan")
    audit.record_change(request, user, "INTERVIEW_STATUS", request_id, req.candidate_id, req.status, "REJECTED")
    req.status = "REJECTED"
    store.save_request(req)
    return SimpleStatusResponse(status="REJECTED", message="So'rov rad etildi")


@router.get("/sessions/{request_id}", response_model=AcceptResponse)
def session(request_id: str, user: User = Depends(require_interviewer)) -> AcceptResponse:
    req = store.get_request(request_id)
    if req is None or req.status not in ("ACCEPTED", "COMPLETED"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Faol sessiya topilmadi")
    if req.interviewer_id not in (None, user.id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu sessiya boshqa tekshiruvchiga biriktirilgan")
    channel = req.channel or f"tayanch-{request_id}"
    token = agora.issue_rtc_token(channel, agora.INTERVIEWER_UID)  # ephemeral, re-issued
    return AcceptResponse(
        session_id=req.request_id, channel=channel,
        agora_token=token["token"], agora_app_id=token["app_id"], uid=agora.INTERVIEWER_UID,
        candidate=_req_to_dto(req),
    )


@router.post("/sessions/{request_id}/score", response_model=SimpleStatusResponse)
def submit_score(request_id: str, body: ScoreSubmitRequest, request: Request,
                 user: User = Depends(require_interviewer)) -> SimpleStatusResponse:
    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "So'rov topilmadi")
    # Server-side authorization: only the assigned interviewer may score.
    if req.interviewer_id != user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Faqat biriktirilgan tekshiruvchi baho qo'ya oladi")
    candidate = store.by_id(req.candidate_id)
    if candidate is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Nomzod topilmadi")
    notes = sanitize_text(body.notes, max_len=1000)        # Pillar 1 on notes
    audit.record_change(request, user, "INTERVIEW_SCORE", request_id, candidate.id,
                        req.interview_score, body.interview_score)
    if req.status == "COMPLETED" and notes != req.notes:
        audit.record_change(request, user, "INTERVIEW_NOTES", request_id, candidate.id, "", "o'zgartirildi")
    req.interview_score, req.notes = body.interview_score, notes
    req.status = "COMPLETED"
    store.save_request(req)
    candidate.interview_score = body.interview_score
    store.save_user(candidate)
    return SimpleStatusResponse(status="COMPLETED", message="Baho saqlandi")


@router.get("/sessions/{request_id}/resume")
def candidate_resume(request_id: str, user: User = Depends(require_interviewer)) -> Response:
    """The candidate's CV, decrypted on the fly for the interviewer assigned to
    this room only (server-side authorization, no IDOR via candidate id)."""
    req = store.get_request(request_id)
    if req is None or req.status not in ("ACCEPTED", "COMPLETED"):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Faol sessiya topilmadi")
    if req.interviewer_id != user.id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu sessiya boshqa tekshiruvchiga biriktirilgan")
    resume = store.get_resume(req.candidate_id)
    if resume is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Nomzod rezyume yuklamagan")
    data = decrypt_file(resume.blob, resume.user_id)
    return Response(content=data, media_type=resume.content_type, headers={
        "Content-Disposition": f'attachment; filename="{resume.filename}"',
        "Cache-Control": "no-store",
    })
