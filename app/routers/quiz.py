"""Quiz grading + question reporting.

/quiz/start  — reveals one question and stamps that moment on the server clock (Pillar 4).
/quiz/grade  — Zero-Trust grading (Pillar 3) + server-side time check (Pillar 4).
               GET with query params, matching the Android repository call:
               TayanchRepository.gradeQuestion → client.get(quizGrade){ qid,opts,input }.
/quiz/report — accepts the programmatic screenshot for a flagged question and
               runs it through the malicious-file sanitizer (Pillar 6).
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from app.db.store import User
from app.models.schemas import QuizGradeResponse, QuizQuestionDto, SimpleStatusResponse
from app.security.deps import require_candidate
from app.security.images import sanitize_image
from app.security.sanitizer import sanitize_text
from app.services import grading

router = APIRouter(prefix="/api/v1/quiz", tags=["quiz"])


@router.post("/start", response_model=QuizQuestionDto)
def start(qid: str, user: User = Depends(require_candidate)) -> QuizQuestionDto:
    question = grading.start(user, qid)
    if question is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Savol topilmadi")
    return QuizQuestionDto(**question)


@router.get("/grade", response_model=QuizGradeResponse)
def grade(
    qid: str,
    opts: str = "",
    input: str = "",          # noqa: A002 — name fixed by the client contract
    user: User = Depends(require_candidate),
) -> QuizGradeResponse:
    result = grading.grade(user, qid, opts, input)
    if "error" in result:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, result["error"])
    return QuizGradeResponse(**result)


@router.post("/report", response_model=SimpleStatusResponse)
async def report(
    question_id: str = Form(...),
    reason: str = Form(""),
    screenshot: Optional[UploadFile] = File(default=None),
    _: User = Depends(require_candidate),
) -> SimpleStatusResponse:
    sanitize_text(reason, max_len=300)  # neutralise any injected payload
    if screenshot is not None:
        raw = await screenshot.read()
        try:
            sanitize_image(raw)         # magic-number check + re-encode (Pillar 6)
        except ValueError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    return SimpleStatusResponse(status="RECEIVED", message="Hisobot qabul qilindi. Rahmat!")
