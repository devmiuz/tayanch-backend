"""Career hub — arena gate, mock-interview gateway (F7: locked until the
candidate reaches the required score), and capstone assignment submission.

A mock-interview request created here lands in the queue the React interviewer
portal reads (store.requests)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.db.store import User, store
from app.models.schemas import (
    ArenaStatusDto, AssignmentStatusDto, AssignmentSubmitRequest,
    CareerHubDto, InterviewSessionDto, MockInterviewStatusDto, SimpleStatusResponse,
)
from app.security.deps import require_candidate
from app.security.sanitizer import sanitize_text
from app.services import agora

router = APIRouter(prefix="/api/v1/career", tags=["career"])

ARENA_MIN_XP = 500
MOCK_MIN_XP = 1000

# Per-user assignment state (level_id -> {state, github_url}). In-memory for the
# diploma scope; a real build persists this on the level/submission table.
_assignments: dict[str, dict[str, dict]] = {}


def _assignment_rows(user: User) -> list[AssignmentStatusDto]:
    state = _assignments.setdefault(user.id, {})
    junior = state.get("lvl-junior", {"state": "AVAILABLE", "github_url": None})
    middle_default = "AVAILABLE" if user.current_xp >= 1500 else "LOCKED"
    middle = state.get("lvl-middle", {"state": middle_default, "github_url": None})
    return [
        AssignmentStatusDto(level_id="lvl-junior", level_label="Junior bitiruv", **junior),
        AssignmentStatusDto(level_id="lvl-middle", level_label="Middle bitiruv", **middle),
    ]


@router.get("/hub", response_model=CareerHubDto)
def hub(user: User = Depends(require_candidate)) -> CareerHubDto:
    return CareerHubDto(
        arena=ArenaStatusDto(min_xp=ARENA_MIN_XP, current_xp=user.current_xp,
                             unlocked=user.current_xp >= ARENA_MIN_XP),
        mock_interview=MockInterviewStatusDto(
            available=user.current_xp >= MOCK_MIN_XP,
            reached_level=user.level,
            pending_requests=store.pending_count_for(user.id),
        ),
        assignments=_assignment_rows(user),
    )


@router.post("/assignment/submit", response_model=SimpleStatusResponse)
def submit_assignment(req: AssignmentSubmitRequest, user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    url = sanitize_text(req.github_url, max_len=200)
    if "github.com" not in url.lower():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "GitHub havolasi talab qilinadi")
    _assignments.setdefault(user.id, {})[req.level_id] = {"state": "PENDING", "github_url": url}
    return SimpleStatusResponse(status="PENDING", message="Tekshiruv uchun yuborildi")


@router.post("/mock-interview/request", response_model=SimpleStatusResponse)
def request_mock_interview(user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    if user.current_xp < MOCK_MIN_XP:               # F7 gate enforced server-side
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Sinov intervyusi uchun kamida {MOCK_MIN_XP} XP kerak")
    current = store.latest_request_for(user.id)
    if current is None or current.status not in ("PENDING", "ACCEPTED"):   # one open request at a time
        store.create_request(user.id)
    return SimpleStatusResponse(status="REQUESTED", message="Tekshiruvchi vaqtingizni tasdiqlaydi")


@router.get("/mock-interview/session", response_model=InterviewSessionDto)
def interview_session(user: User = Depends(require_candidate)) -> InterviewSessionDto:
    """The app polls this while the candidate waits. Only the caller's own request
    is looked up, so there is no id to guess, and a token is minted only once an
    interviewer has accepted."""
    req = store.latest_request_for(user.id)
    if req is None:
        return InterviewSessionDto(status="NONE")
    if req.status == "COMPLETED":
        return InterviewSessionDto(status=req.status, score=req.interview_score)
    if req.status != "ACCEPTED":
        return InterviewSessionDto(status=req.status)
    interviewer = store.by_id(req.interviewer_id)
    token = agora.issue_rtc_token(req.channel, agora.CANDIDATE_UID)
    return InterviewSessionDto(
        status=req.status, interviewer_name=interviewer.full_name if interviewer else None,
        channel=req.channel, agora_token=token["token"], agora_app_id=token["app_id"], uid=token["uid"],
    )
