"""Quiz grading + question reporting.

/quiz/start  — reveals one question and stamps that moment on the server clock (Pillar 4).
/quiz/grade  — Zero-Trust grading (Pillar 3) + server-side time check (Pillar 4).
               GET with query params, matching the Android repository call:
               TayanchRepository.gradeQuestion → client.get(quizGrade){ qid,opts,input }.
/quiz/report — stores what a candidate says is wrong with a question.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.db.store import QuestionReport, User, store
from app.models.schemas import QuestionReportRequest, QuizGradeResponse, QuizQuestionDto, SimpleStatusResponse
from app.security.deps import require_candidate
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
def report(req: QuestionReportRequest, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    """The administrator reads these (GET /admin/reports). A second report about the
    same question replaces the first."""
    if grading.find_question(req.question_id, user) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Savol topilmadi")
    store.put_report(QuestionReport(user.id, req.question_id, sanitize_text(req.reason, max_len=300)))
    return SimpleStatusResponse(status="RECEIVED", message="Shikoyat qabul qilindi. Rahmat!")
