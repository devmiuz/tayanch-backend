"""Roadmap + content delivery. Content is gated behind a valid token (the
'premium training content' protection from the requirements). Quiz payloads
carry only question ids, never the texts or the answer key — correctness lives only server-side
(Pillar 3)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.db import seed
from app.db.store import ReadingSession, User, store
from app.models.schemas import ContentDetailDto, ReadingSessionRequest, RoadmapResponse, SimpleStatusResponse
from app.security.deps import require_candidate
from app.services import learning
from app.services.ai import AiUnavailable

router = APIRouter(prefix="/api/v1", tags=["roadmap"])


@router.get("/roadmap", response_model=RoadmapResponse)
def roadmap(interest: str = "int-cyber", user: User = Depends(require_candidate)) -> RoadmapResponse:
    """Built by Claude for the user's major and this interest; the first request
    for a new pair waits for the model, later ones read the stored map."""
    return RoadmapResponse(**learning.roadmap_for(user, interest))


@router.get("/content/{content_id}", response_model=ContentDetailDto)
def content(content_id: str, user: User = Depends(require_candidate)) -> ContentDetailDto:
    if content_id.startswith("ai-"):
        try:
            made = learning.content_for(user, content_id)
        except learning.Locked:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Bu daraja hali ochilmagan")
        except AiUnavailable:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                                "Sun'iy intellekt hozir javob bermadi. Birozdan keyin qayta urinib ko'ring.")
        if made is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Kontent topilmadi")
        return ContentDetailDto(**made)
    payload = seed.CONTENT.get(content_id)
    if payload is None or content_id == "battle-deck":   # arena questions appear only in a battle
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Kontent topilmadi: {content_id}")
    # Building the DTO drops anything not in the schema — defence in depth against
    # accidentally leaking server-only fields into the client response.
    # For a quiz only the question ids go out; /quiz/start reveals each text.
    return ContentDetailDto(**payload, question_ids=[q["id"] for q in payload.get("questions", [])])


@router.post("/content/{content_id}/session", response_model=SimpleStatusResponse)
def reading_session(content_id: str, body: ReadingSessionRequest,
                    user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    """How long the candidate really read and how often they were distracted (Pillar 22).
    Shown in their own profile only; it earns no XP."""
    if len(content_id) > 60 or not (content_id in seed.CONTENT or content_id.startswith("ai-")):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Kontent topilmadi")
    store.add_reading(ReadingSession(user_id=user.id, content_id=content_id, **body.model_dump()))
    return SimpleStatusResponse(status="SAVED", message="Saqlandi")
