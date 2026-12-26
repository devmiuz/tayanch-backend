"""Quiz grading + question reporting.

/quiz/start  — reveals one question and stamps that moment on the server clock (Pillar 4).
/quiz/grade  — Zero-Trust grading (Pillar 3) + server-side time check (Pillar 4).
               GET with query params, matching the Android repository call:
               TayanchRepository.gradeQuestion → client.get(quizGrade){ qid,opts,input }.
/quiz/report — stores what a candidate says is wrong with a question.
/quiz/end    — a test ended early: the app was left, a call was taken... (Pillar 9).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.db.store import AuditEntry, QuestionReport, User, store
from app.models.schemas import (
    QuestionReportRequest, QuizGradeResponse, QuizQuestionDto, SimpleStatusResponse, TestEndRequest, TestEndResponse,
)
from app.security import audit, fraud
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


_REASONS = {"LEFT_APP": "ilovadan chiqildi", "PANEL": "bildirishnomalar paneli ochildi", "CALL": "telefonda gaplashildi",
            "SPLIT_SCREEN": "ekran bo'lindi", "OVERLAY": "suzuvchi oyna ochildi",
            "UNPINNED": "ekrandagi qadash bekor qilindi", "QUIT": "o'zi chiqdi"}
_PLACES = {"QUIZ": "Test", "FLASHCARDS": "Fleshkartalar", "ARENA": "Arena"}


@router.post("/end", response_model=TestEndResponse)
def end(req: TestEndRequest, request: Request, user: User = Depends(require_candidate)) -> TestEndResponse:
    """Breaking the rules costs the XP of this sitting and nothing earned before it;
    quitting only closes the remaining questions. Either way they can earn nothing later, so nobody
    leaves to look an answer up and comes back. Only the app can notice what happens on
    the phone, so a modified one can keep silent: the server's clock (Pillar 4) and the
    speed rule (Pillar 30) do not depend on this report."""
    broken = req.reason != "QUIT"
    ids = [q for q in dict.fromkeys(req.question_ids) if grading.is_quiz_question(q, user)]
    entry = AuditEntry(actor_id=user.id, action="TEST_BROKEN" if broken else "TEST_QUIT",
                       target=f"{_PLACES[req.place]}: {_REASONS[req.reason]}", subject_id=user.id, old="", new="",
                       ip=audit.client_ip(request), id=req.id)
    before = user.current_xp
    # The app opens the questions in this order, so the sitting began with the first one.
    since = store.question_started_at(user.id, ids[0]) if broken and ids else None
    if store.close_test(entry, ids, since) and broken:
        fraud.after_broken_test(user)
    total = store.by_id(user.id).current_xp
    return TestEndResponse(xp_lost=max(0, before - total), new_total_xp=total)


@router.post("/report", response_model=SimpleStatusResponse)
def report(req: QuestionReportRequest, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    """The administrator reads these (GET /admin/reports). A second report about the
    same question replaces the first."""
    if grading.find_question(req.question_id, user) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Savol topilmadi")
    store.put_report(QuestionReport(user.id, req.question_id, sanitize_text(req.reason, max_len=300)))
    return SimpleStatusResponse(status="RECEIVED", message="Shikoyat qabul qilindi. Rahmat!")
