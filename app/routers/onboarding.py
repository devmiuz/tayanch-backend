"""Onboarding routes — majors list, paged interests (with AI fallback), and
profile setup. Free-text major goes through Levenshtein dedup + sanitization
(Pillars 1 + the major deduplication engine)."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app.db.store import User, store
from app.models.schemas import (
    InterestDto, InterestsResponse, MajorDto, MajorsResponse,
    OnboardingRequest, SimpleStatusResponse,
)
from app.security.deps import require_candidate
from app.services import matching

router = APIRouter(prefix="/api/v1", tags=["onboarding"])


@router.get("/majors", response_model=MajorsResponse)
def majors(_: User = Depends(require_candidate)) -> MajorsResponse:
    return MajorsResponse(majors=[MajorDto(**m) for m in store.majors()])


@router.get("/interests", response_model=InterestsResponse)
def interests(page: int = 1, major: str = "", user: User = Depends(require_candidate)) -> InterestsResponse:
    # The major being picked on the onboarding screen, else the saved one.
    major = matching.resolve_major(major, register=False) or user.major or "Kiberxavfsizlikni boshqarish"
    items, has_more, ai = matching.interests_for_major(major, page)
    return InterestsResponse(
        interests=[InterestDto(**i) for i in items],
        page=page, has_more=has_more, ai_generated=ai,
    )


@router.post("/onboarding", response_model=SimpleStatusResponse)
def submit_onboarding(req: OnboardingRequest, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    user.major = matching.resolve_major(req.major)   # dedup + sanitize
    user.interest_ids = req.interest_ids[:20]
    user.expected_salary = max(0, req.expected_salary)
    user.onboarded = True
    store.save_user(user)
    return SimpleStatusResponse(status="OK", message="Profil saqlandi")
