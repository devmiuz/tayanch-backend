"""Admin vacancy management for the Evaluator Portal (employers/admins).

Pillar 1 — every free-text field is sanitized before it enters the store, so an
injected <script> / SQL payload becomes inert data rather than executable markup
in any admin view. Role-gated to INTERVIEWER (the portal's admin role, per the
diploma's "employers & admins use the Evaluator Portal" design).
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status

from app.db.store import User, store
from app.models.schemas import SimpleStatusResponse, VacancyDto, VacancyUpsertRequest
from app.security.deps import require_interviewer
from app.security.sanitizer import sanitize_text

router = APIRouter(prefix="/api/v1/interviewer/vacancies", tags=["admin-vacancies"])


def _sanitize(body: VacancyUpsertRequest, vacancy_id: str, is_applied: bool = False) -> dict:
    return {
        "id": vacancy_id,
        "title": sanitize_text(body.title, max_len=120),
        "company": sanitize_text(body.company, max_len=80),
        "salary": sanitize_text(body.salary, max_len=40),
        "location": sanitize_text(body.location, max_len=60),
        "type": sanitize_text(body.type, max_len=40),
        "category": sanitize_text(body.category, max_len=60),
        "level": sanitize_text(body.level, max_len=40),
        "tags": [sanitize_text(t, max_len=40) for t in body.tags if t.strip()][:12],
        "description": sanitize_text(body.description, max_len=1000),
        "requirements": [sanitize_text(r, max_len=160) for r in body.requirements if r.strip()][:12],
        "posted_at": "Hozir",
        "is_applied": is_applied,
    }


@router.get("", response_model=list[VacancyDto])
def list_all(_: User = Depends(require_interviewer)) -> list[VacancyDto]:
    return [VacancyDto(**v) for v in store.list_vacancies()]


@router.post("", response_model=VacancyDto, status_code=status.HTTP_201_CREATED)
def create(body: VacancyUpsertRequest, _: User = Depends(require_interviewer)) -> VacancyDto:
    if not body.title.strip() or not body.company.strip():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Lavozim va kompaniya majburiy")
    vid = f"v-{uuid.uuid4().hex[:6]}"
    data = _sanitize(body, vid)
    store.upsert_vacancy(vid, data)
    return VacancyDto(**data)


@router.put("/{vacancy_id}", response_model=VacancyDto)
def update(vacancy_id: str, body: VacancyUpsertRequest, _: User = Depends(require_interviewer)) -> VacancyDto:
    existing = store.get_vacancy(vacancy_id)
    if existing is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vakansiya topilmadi")
    data = _sanitize(body, vacancy_id, is_applied=existing.get("is_applied", False))
    store.upsert_vacancy(vacancy_id, data)
    return VacancyDto(**data)


@router.delete("/{vacancy_id}", response_model=SimpleStatusResponse)
def delete(vacancy_id: str, _: User = Depends(require_interviewer)) -> SimpleStatusResponse:
    if not store.delete_vacancy(vacancy_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vakansiya topilmadi")
    return SimpleStatusResponse(status="DELETED", message="Vakansiya o'chirildi")
