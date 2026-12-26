"""Pydantic models. Field names mirror the Android kotlinx.serialization DTOs
*exactly* (snake_case), so the Compose client deserializes these responses with
no change beyond swapping its Ktor engine from MockEngine to OkHttp.

Cross-reference: app/src/main/java/uz/tayanch/app/data/dto/*.kt
"""
from __future__ import annotations

from typing import Annotated, List, Literal, Optional

from pydantic import BaseModel, BeforeValidator, Field, field_validator


# ----------------------------- Auth (AuthDtos.kt) -----------------------------
# `enc` (Pillar 7): when "rsa-oaep-sha256" the `password` field is a base64
# RSA-OAEP ciphertext sealed with the server public key; None ⇒ plaintext (TLS
# only), kept for dev/test and the offline MockEngine path.
class RegisterRequest(BaseModel):
    phone_number: str
    full_name: str
    age: int
    password: str
    code: str = Field(min_length=4, max_length=8)     # one-time code, proves the number is theirs
    enc: Optional[str] = None
    device_chain: Optional[List[str]] = Field(default=None, max_length=10)   # Pillars 26, 27: certificates of the phone's key


class LoginRequest(BaseModel):
    phone_number: str
    password: str
    enc: Optional[str] = None
    device_chain: Optional[List[str]] = Field(default=None, max_length=10)   # Pillars 26, 27: certificates of the phone's key


class RefreshRequest(BaseModel):
    refresh_token: str


class AuthResponse(BaseModel):
    access_token: str
    refresh_token: str
    session_id: str
    onboarded: bool


class PublicKeyResponse(BaseModel):
    """Pillar 7 — the RSA public key the client seals the password with."""
    public_key: str
    key_id: str
    alg: str = "rsa-oaep-sha256"
    challenge: str = ""                # Pillar 27: goes into the certificate of the phone's key


# -------------------------- Onboarding (OnboardingDtos.kt) --------------------
class MajorDto(BaseModel):
    id: str
    name: str


class MajorsResponse(BaseModel):
    majors: List[MajorDto]


class InterestDto(BaseModel):
    id: str
    name: str


class InterestsResponse(BaseModel):
    interests: List[InterestDto]
    page: int
    has_more: bool
    ai_generated: bool = False


class OnboardingRequest(BaseModel):
    major: str
    interest_ids: List[str]
    expected_salary: int


# ----------------------------- Profile (ProfileDtos.kt) -----------------------
class CareerVelocityDto(BaseModel):
    target_salary: int
    weekly_xp: int
    projection_text: str


class FocusStatsDto(BaseModel):
    average_focus_time: str
    distraction_rate: str


class BadgeDto(BaseModel):
    id: str
    title: str
    emoji: str
    earned: bool


class UserProfileDto(BaseModel):
    id: str
    full_name: str
    current_level: str
    target_level: str
    current_xp: int
    expected_salary: int
    global_rank: int
    ai_motivation: str
    velocity: CareerVelocityDto
    focus: FocusStatsDto
    badges: List[BadgeDto]


class LeaderboardEntryDto(BaseModel):
    rank: int
    name: str
    level: str
    xp: int
    is_me: bool = False


class LeaderboardResponse(BaseModel):
    scope: str
    leaderboard: List[LeaderboardEntryDto]


# ----------------------------- Roadmap (RoadmapDtos.kt) -----------------------
class ContentNodeDto(BaseModel):
    content_id: str
    type: str
    title: str
    reward_xp: int
    is_completed: bool
    is_locked: bool
    estimated_minutes: int = 0


class TopicDto(BaseModel):
    topic_id: str
    title: str
    order: int
    contents: List[ContentNodeDto]


class AssignmentTaskDto(BaseModel):
    level_id: str
    title: str
    state: str


class LevelDto(BaseModel):
    level_id: str
    title: str
    rank_label: str
    required_xp: int
    is_unlocked: bool
    topics: List[TopicDto]
    assignment: AssignmentTaskDto


class RoadmapResponse(BaseModel):
    levels: List[LevelDto]
    source: str = "SAMPLE"          # AI | SAMPLE — the app tells the user which one it shows


# ----------------------------- Content (ContentDtos.kt) -----------------------
class FlashcardDto(BaseModel):
    id: str
    front: str
    back: str
    code: Optional[str] = None
    language: Optional[str] = None


class QuizOptionDto(BaseModel):
    id: str
    text: str


class QuizQuestionDto(BaseModel):
    id: str
    type: str
    text: str
    code: Optional[str] = None
    language: Optional[str] = None
    options: List[QuizOptionDto] = Field(default_factory=list)
    duration_sec: int = 30


class ContentDetailDto(BaseModel):
    content_id: str
    type: str
    title: str
    reward_xp: int
    markdown: Optional[str] = None
    url: Optional[str] = None
    estimated_minutes: int = 0
    flashcards: List[FlashcardDto] = Field(default_factory=list)
    question_ids: List[str] = Field(default_factory=list)   # texts come one by one from /quiz/start


class QuizGradeResponse(BaseModel):
    question_id: str
    is_correct: bool
    correct_option_ids: List[str] = Field(default_factory=list)
    explanation: str
    xp_earned: int
    new_total_xp: int
    timed_out: bool = False            # the answer came after the question's time


# ----------------------------- Career (CareerDtos.kt) -------------------------
class ArenaStatusDto(BaseModel):
    min_xp: int
    current_xp: int
    unlocked: bool


class MockInterviewStatusDto(BaseModel):
    available: bool
    reached_level: str
    pending_requests: int


class InterviewSessionDto(BaseModel):
    """The candidate's side of the interview. The Agora fields are filled only
    while the request is ACCEPTED, i.e. the interviewer is waiting in the room."""
    status: str                        # NONE | PENDING | ACCEPTED | REJECTED | COMPLETED
    interviewer_name: Optional[str] = None
    channel: Optional[str] = None
    agora_token: Optional[str] = None
    agora_app_id: Optional[str] = None
    uid: Optional[int] = None
    score: Optional[int] = None


class AssignmentStatusDto(BaseModel):
    level_id: str
    level_label: str
    state: str
    github_url: Optional[str] = None


class CareerHubDto(BaseModel):
    arena: ArenaStatusDto
    mock_interview: MockInterviewStatusDto
    assignments: List[AssignmentStatusDto]


class AssignmentSubmitRequest(BaseModel):
    level_id: str
    github_url: str


class SimpleStatusResponse(BaseModel):
    status: str
    message: str


class OpponentDto(BaseModel):
    name: str
    level: str
    rank: int


# ----------------------------- Jobs (JobDtos.kt) ------------------------------
def _legacy_salary(v):
    """Vacancies saved before salaries became numbers hold text like "8 000 000 UZS"."""
    return int("".join(c for c in v if c.isdigit()) or 0) if isinstance(v, str) else v


class VacancyDto(BaseModel):
    id: str
    title: str
    company: str
    salary: Annotated[int, BeforeValidator(_legacy_salary)]    # UZS per month
    location: str
    type: str
    category: str
    level: str
    tags: List[str] = Field(default_factory=list)
    description: str = ""
    requirements: List[str] = Field(default_factory=list)
    posted_at: str = ""
    logo_url: Optional[str] = None             # path on this server
    is_applied: bool = False
    application_status: Optional[str] = None   # PENDING | ACCEPTED | REJECTED


class VacancyListResponse(BaseModel):
    categories: List[str]
    vacancies: List[VacancyDto]


class ApplyVacancyRequest(BaseModel):
    vacancy_id: str


class VacancyUpsertRequest(BaseModel):
    """Admin create/update payload (id is server-assigned, is_applied is derived)."""
    title: str
    company: str
    salary: int                                # UZS per month
    location: str
    type: str = ""
    category: str = ""
    level: str = ""
    tags: List[str] = Field(default_factory=list)
    description: str = ""
    requirements: List[str]

    @field_validator("title", "company", "location")
    @classmethod
    def _filled(cls, v: str, info) -> str:
        if not v.strip():
            names = {"title": "Lavozim", "company": "Kompaniya", "location": "Manzil"}
            raise ValueError(f"{names[info.field_name]} kiritilishi shart")
        return v

    @field_validator("requirements")
    @classmethod
    def _some_requirement(cls, v: List[str]) -> List[str]:
        if not any(r.strip() for r in v):
            raise ValueError("Kamida bitta talab kiriting")
        return v

    @field_validator("salary")
    @classmethod
    def _positive_salary(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("Maosh musbat son bo'lishi kerak")
        if v > 1_000_000_000:
            raise ValueError("Maosh 1 milliard so'mdan oshmasligi kerak")
        return v


class ApplicationDto(BaseModel):
    """One row of the employer's applications list."""
    id: str
    vacancy_title: str
    candidate_name: str
    major: str
    candidate_level: str
    aggregate_score: int
    resume_filename: str
    status: str
    applied_at: str


# --------------------- Interviewer web portal (no Android DTO) ----------------
class InterviewerLoginRequest(BaseModel):
    phone_number: str
    password: str


class InterviewRequestDto(BaseModel):
    request_id: str
    candidate_name: str
    major: str
    aggregate_score: int
    learning_score: int
    interview_score: int
    candidate_level: str
    average_answer_sec: Optional[int]  # None until a question is answered
    status: str  # PENDING | ACCEPTED | REJECTED | COMPLETED
    requested_at: str


class AcceptResponse(BaseModel):
    session_id: str
    channel: str
    agora_token: str
    agora_app_id: str
    uid: int
    candidate: InterviewRequestDto


class ScoreSubmitRequest(BaseModel):
    interview_score: int = Field(ge=0, le=100)
    notes: str = ""


# ----------------------- Login audit + resume (Pillar 22/23) -----------------------
class LoginEventDto(BaseModel):
    ip: str
    channel: str
    success: bool
    user_agent: str
    this_device: bool
    created_at: str


class SecurityAlertDto(BaseModel):
    """A sign-in from a new device, waiting for the owner's answer."""
    id: str
    device: str
    ip: str
    created_at: str


class AlertAnswer(BaseModel):
    mine: bool


class FraudEventDto(BaseModel):
    id: str
    rule: str
    title: str
    detail: str
    score: int
    status: str                        # NEW | CONFIRMED | DISMISSED
    user_id: Optional[str]
    user_name: Optional[str]
    user_risk: int                     # all open and confirmed events of the account
    blocked: bool
    ip: str
    device: str
    owner_answer: str                  # "" | MINE | NOT_MINE
    created_at: str


class AuditEntryDto(BaseModel):
    id: str
    action: str                        # what was changed, in words
    actor: str
    subject: str                       # whose score, application or account
    target: str
    old: str
    new: str
    ip: str
    created_at: str


class AccountCloseRequest(BaseModel):
    password: str = Field(max_length=2000)
    enc: Optional[str] = None


class AccountCloseConfirm(BaseModel):
    phone_number: str
    code: str = Field(min_length=4, max_length=8)


class LogoutRequest(BaseModel):
    token: str = Field(max_length=2000)


class ReadingSessionRequest(BaseModel):
    focused_sec: int = Field(ge=0, le=4 * 3600)
    distractions: int = Field(ge=0, le=500)
    completed: bool = False


class TestEndRequest(BaseModel):
    """The app ended a test, a card deck or a battle before its last question."""
    id: str = Field(pattern=r"^[0-9a-f]{32}$")     # made by the app, so that a resent report counts once
    place: Literal["QUIZ", "FLASHCARDS", "ARENA"]
    reason: Literal["LEFT_APP", "PANEL", "CALL", "SPLIT_SCREEN", "OVERLAY", "UNPINNED", "QUIT"]
    question_ids: List[Annotated[str, Field(max_length=60)]] = Field(default_factory=list, max_length=60)


class TestEndResponse(BaseModel):
    xp_lost: int
    new_total_xp: int


class QuestionReportRequest(BaseModel):
    question_id: str = Field(max_length=60)
    reason: str = Field(min_length=1, max_length=300)


class QuestionReportDto(BaseModel):
    question_id: str
    question: str
    reason: str
    user_name: str
    created_at: str


class ResumeInfoDto(BaseModel):
    filename: str
    content_type: str
    size: int
    sha256: str
    uploaded_at: str


# ----------------------- Password reset by code (Pillar 24) -----------------------
class PhoneRequest(BaseModel):
    """Asks for a one-time code, for a password reset or a registration."""
    phone_number: str


class PasswordResetConfirm(BaseModel):
    phone_number: str
    code: str = Field(min_length=4, max_length=8)
    new_password: str
    enc: Optional[str] = None
