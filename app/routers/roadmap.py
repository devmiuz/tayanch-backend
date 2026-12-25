"""Roadmap + content delivery. Content is gated behind a valid token (the
'premium training content' protection from the requirements). Quiz payloads
carry only question ids, never the texts or the answer key — correctness lives only server-side
(Pillar 3)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.db import seed
from app.db.store import User
from app.models.schemas import ContentDetailDto, RoadmapResponse
from app.security.deps import require_candidate

router = APIRouter(prefix="/api/v1", tags=["roadmap"])


@router.get("/roadmap", response_model=RoadmapResponse)
def roadmap(_: User = Depends(require_candidate)) -> RoadmapResponse:
    return RoadmapResponse(**seed.ROADMAP)


@router.get("/content/{content_id}", response_model=ContentDetailDto)
def content(content_id: str, _: User = Depends(require_candidate)) -> ContentDetailDto:
    payload = seed.CONTENT.get(content_id)
    if payload is None or content_id == "battle-deck":   # arena questions appear only in a battle
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Kontent topilmadi: {content_id}")
    # Building the DTO drops anything not in the schema — defence in depth against
    # accidentally leaking server-only fields into the client response.
    # For a quiz only the question ids go out; /quiz/start reveals each text.
    return ContentDetailDto(**payload, question_ids=[q["id"] for q in payload.get("questions", [])])
