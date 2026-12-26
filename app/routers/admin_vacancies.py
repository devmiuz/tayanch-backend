"""Admin vacancy management for the Evaluator Portal (employers/admins).

Pillar 1 — every free-text field is sanitized before it enters the store, so an
injected <script> / SQL payload becomes inert data rather than executable markup
in any admin view. Role-gated to INTERVIEWER (the portal's admin role, per the
diploma's "employers & admins use the Evaluator Portal" design).

An employer manages only the vacancies they created and sees only the applications
sent to them, resumes included.
"""
from __future__ import annotations

import hashlib
import uuid

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response

from app.db.store import Application, User, store
from app.models.schemas import ApplicationDto, SimpleStatusResponse, VacancyDto, VacancyUpsertRequest
from app.security import audit
from app.security.deps import require_interviewer
from app.security.field_crypto import decrypt_file
from app.security.images import sanitize_image
from app.security.sanitizer import sanitize_text

router = APIRouter(prefix="/api/v1/interviewer/vacancies", tags=["admin-vacancies"])
applications = APIRouter(prefix="/api/v1/interviewer/applications", tags=["admin-applications"])

_LOGO_MAX_BYTES = 2 * 1024 * 1024


def _owns(vacancy: dict, user: User) -> bool:
    return vacancy.get("owner_id") in (None, user.id)      # None: created before owners were stored


def _own_vacancy(vacancy_id: str, user: User) -> dict:
    vacancy = store.get_vacancy(vacancy_id)
    if vacancy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vakansiya topilmadi")
    if not _owns(vacancy, user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu vakansiya boshqa ish beruvchiga tegishli")
    return vacancy


def _sanitize(body: VacancyUpsertRequest, vacancy_id: str) -> dict:
    return {
        "id": vacancy_id,
        "title": sanitize_text(body.title, max_len=120),
        "company": sanitize_text(body.company, max_len=80),
        "salary": body.salary,
        "location": sanitize_text(body.location, max_len=60),
        "type": sanitize_text(body.type, max_len=40),
        "category": sanitize_text(body.category, max_len=60),
        "level": sanitize_text(body.level, max_len=40),
        "tags": [sanitize_text(t, max_len=40) for t in body.tags if t.strip()][:12],
        "description": sanitize_text(body.description, max_len=1000),
        "requirements": [sanitize_text(r, max_len=160) for r in body.requirements if r.strip()][:12],
    }


@router.get("", response_model=list[VacancyDto])
def list_own(user: User = Depends(require_interviewer)) -> list[VacancyDto]:
    return [VacancyDto(**v) for v in store.list_vacancies() if _owns(v, user)]


@router.post("", response_model=VacancyDto, status_code=status.HTTP_201_CREATED)
def create(body: VacancyUpsertRequest, user: User = Depends(require_interviewer)) -> VacancyDto:
    vid = f"v-{uuid.uuid4().hex[:6]}"
    data = {**_sanitize(body, vid), "posted_at": "Hozir", "owner_id": user.id}
    store.upsert_vacancy(vid, data)
    return VacancyDto(**data)


@router.put("/{vacancy_id}", response_model=VacancyDto)
def update(vacancy_id: str, body: VacancyUpsertRequest, user: User = Depends(require_interviewer)) -> VacancyDto:
    data = {**_own_vacancy(vacancy_id, user), **_sanitize(body, vacancy_id)}
    store.upsert_vacancy(vacancy_id, data)
    return VacancyDto(**data)


@router.put("/{vacancy_id}/logo", response_model=VacancyDto)
async def upload_logo(vacancy_id: str, file: UploadFile = File(...),
                      user: User = Depends(require_interviewer)) -> VacancyDto:
    vacancy = _own_vacancy(vacancy_id, user)
    data = await file.read(_LOGO_MAX_BYTES + 1)
    if len(data) > _LOGO_MAX_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Logotip hajmi 2 MB dan oshmasligi kerak")
    try:
        png = sanitize_image(data, max_side=256)      # Pillar 6 — decoded and redrawn, never stored as sent
    except ValueError as exc:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, str(exc))
    store.put_logo(vacancy_id, png)
    version = hashlib.sha256(png).hexdigest()[:12]
    vacancy = {**vacancy, "logo_url": f"/api/v1/vacancies/{vacancy_id}/logo?v={version}"}
    store.upsert_vacancy(vacancy_id, vacancy)
    return VacancyDto(**vacancy)


@router.delete("/{vacancy_id}", response_model=SimpleStatusResponse)
def delete(vacancy_id: str, request: Request, user: User = Depends(require_interviewer)) -> SimpleStatusResponse:
    vacancy = _own_vacancy(vacancy_id, user)
    audit.record_change(request, user, "VACANCY_DELETED", vacancy_id, None, vacancy["title"], "")
    store.delete_vacancy(vacancy_id)                  # its applications go with it (ON DELETE CASCADE)
    return SimpleStatusResponse(status="DELETED", message="Vakansiya o'chirildi")


# ------------------------------- applications --------------------------------
def _own_application(application_id: str, user: User) -> Application:
    application = store.get_application(application_id)
    if application is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ariza topilmadi")
    _own_vacancy(application.vacancy_id, user)
    return application


def _decide(application_id: str, verdict: str, request: Request, user: User) -> None:
    a = _own_application(application_id, user)
    audit.record_change(request, user, "APPLICATION_STATUS", a.id, a.candidate_id, a.status, verdict)
    store.set_application_status(a.id, verdict)


@applications.get("", response_model=list[ApplicationDto])
def list_applications(user: User = Depends(require_interviewer)) -> list[ApplicationDto]:
    titles = {v["id"]: v["title"] for v in store.list_vacancies() if _owns(v, user)}
    rows = []
    for a in store.list_applications():
        if a.vacancy_id not in titles:
            continue
        c = store.by_id(a.candidate_id)
        rows.append(ApplicationDto(
            id=a.id, vacancy_title=titles[a.vacancy_id], candidate_name=c.full_name, major=c.major or "—",
            candidate_level=c.level, aggregate_score=c.aggregate_score, resume_filename=a.resume_filename,
            status=a.status, applied_at=a.applied_at.strftime("%Y-%m-%d %H:%M"),
        ))
    return rows


@applications.post("/{application_id}/accept", response_model=SimpleStatusResponse)
def accept_application(application_id: str, request: Request,
                       user: User = Depends(require_interviewer)) -> SimpleStatusResponse:
    _decide(application_id, "ACCEPTED", request, user)
    return SimpleStatusResponse(status="ACCEPTED", message="Ariza qabul qilindi")


@applications.post("/{application_id}/reject", response_model=SimpleStatusResponse)
def reject_application(application_id: str, request: Request,
                       user: User = Depends(require_interviewer)) -> SimpleStatusResponse:
    _decide(application_id, "REJECTED", request, user)
    return SimpleStatusResponse(status="REJECTED", message="Ariza rad etildi")


@applications.get("/{application_id}/resume")
def application_resume(application_id: str, user: User = Depends(require_interviewer)) -> Response:
    a = _own_application(application_id, user)
    return Response(content=decrypt_file(a.resume_blob, a.candidate_id), media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{a.resume_filename}"',
        "Cache-Control": "no-store",
    })
