"""Job board. List + detail are read-only over the seed; apply records the
application against the token's user (Pillar 10 — identity from token)."""
from __future__ import annotations

import copy

from fastapi import APIRouter, Depends, HTTPException, status

from app.db import seed
from app.db.store import User, store
from app.models.schemas import (
    ApplyVacancyRequest, SimpleStatusResponse, VacancyDto, VacancyListResponse,
)
from app.security.deps import require_candidate

router = APIRouter(prefix="/api/v1/vacancies", tags=["vacancies"])


def _with_applied(raw: dict, user: User) -> dict:
    v = copy.deepcopy(raw)
    v["is_applied"] = raw["id"] in user.applied_vacancies
    return v


@router.get("", response_model=VacancyListResponse)
def list_vacancies(user: User = Depends(require_candidate)) -> VacancyListResponse:
    return VacancyListResponse(
        categories=seed.VACANCY_CATEGORIES,
        vacancies=[VacancyDto(**_with_applied(v, user)) for v in store.list_vacancies()],
    )


# Declared before /{vacancy_id} so the literal path wins (also distinct method).
@router.post("/apply", response_model=SimpleStatusResponse)
def apply(req: ApplyVacancyRequest, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    if store.get_vacancy(req.vacancy_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Vakansiya topilmadi")
    user.applied_vacancies.add(req.vacancy_id)
    store.save_user(user)
    return SimpleStatusResponse(status="APPLIED", message="Arizangiz muvaffaqiyatli yuborildi")


@router.get("/{vacancy_id}", response_model=VacancyDto)
def vacancy_detail(vacancy_id: str, user: User = Depends(require_candidate)) -> VacancyDto:
    raw = store.get_vacancy(vacancy_id)
    if raw is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"No vacancy {vacancy_id}")
    return VacancyDto(**_with_applied(raw, user))
