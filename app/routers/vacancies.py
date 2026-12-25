"""Job board. Search runs on the server; applying stores a row in `applications`
with a snapshot of the candidate's encrypted resume. The candidate always comes
from the token (Pillar 10)."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response

from app.db import seed
from app.db.store import Application, User, store
from app.models.schemas import (
    ApplyVacancyRequest, SimpleStatusResponse, VacancyDto, VacancyListResponse,
)
from app.security.deps import current_user, require_candidate

router = APIRouter(prefix="/api/v1/vacancies", tags=["vacancies"])

_ALL = seed.VACANCY_CATEGORIES[0]


def _for_candidate(raw: dict, mine: dict[str, str]) -> VacancyDto:
    state = mine.get(raw["id"])
    return VacancyDto(**{**raw, "is_applied": state is not None, "application_status": state})


def _my_applications(user: User) -> dict[str, str]:
    return {a.vacancy_id: a.status for a in store.list_applications(user.id)}


def _matches(v: dict, words: str) -> bool:
    return any(words in text.casefold() for text in (v["title"], v["company"], *v["tags"]))


@router.get("", response_model=VacancyListResponse)
def list_vacancies(
    q: str = Query("", max_length=40), category: str = Query(_ALL, max_length=60),
    user: User = Depends(require_candidate),
) -> VacancyListResponse:
    words, mine = q.strip().casefold(), _my_applications(user)
    return VacancyListResponse(
        categories=seed.VACANCY_CATEGORIES,
        vacancies=[_for_candidate(v, mine) for v in store.list_vacancies()
                   if category in (_ALL, v["category"]) and _matches(v, words)],
    )


# Declared before /{vacancy_id} so the literal path wins (also distinct method).
@router.post("/apply", response_model=SimpleStatusResponse)
def apply(req: ApplyVacancyRequest, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    if store.get_vacancy(req.vacancy_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vakansiya topilmadi")
    resume = store.get_resume(user.id)
    if resume is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Ariza topshirish uchun avval rezyume yuklang")
    # The ciphertext is copied as is: it is bound to the candidate id, not to the table.
    store.add_application(Application(
        id=str(uuid.uuid4()), vacancy_id=req.vacancy_id, candidate_id=user.id,
        resume_filename=resume.filename, resume_blob=resume.blob,
    ))
    return SimpleStatusResponse(status="APPLIED", message="Arizangiz muvaffaqiyatli yuborildi")


@router.get("/{vacancy_id}/logo")
def vacancy_logo(vacancy_id: str, _: User = Depends(current_user)) -> Response:
    png = store.get_logo(vacancy_id)
    if png is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Logotip yuklanmagan")
    # The URL carries the content hash, so a cached copy never goes stale.
    return Response(content=png, media_type="image/png",
                    headers={"Cache-Control": "private, max-age=31536000, immutable"})


@router.get("/{vacancy_id}", response_model=VacancyDto)
def vacancy_detail(vacancy_id: str, user: User = Depends(require_candidate)) -> VacancyDto:
    raw = store.get_vacancy(vacancy_id)
    if raw is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No vacancy {vacancy_id}")
    return _for_candidate(raw, _my_applications(user))
