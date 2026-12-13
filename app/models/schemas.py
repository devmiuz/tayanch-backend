"""Pydantic models. Field names mirror the Android kotlinx.serialization DTOs
*exactly* (snake_case), so the Compose client deserializes these responses with
no change beyond swapping its Ktor engine from MockEngine to OkHttp.

Cross-reference: app/src/main/java/uz/tayanch/app/data/dto/*.kt
"""
from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field


# ----------------------------- Auth (AuthDtos.kt) -----------------------------
# `enc` (Pillar 7): when "rsa-oaep-sha256" the `password` field is a base64
# RSA-OAEP ciphertext sealed with the server public key; None ⇒ plaintext (TLS
# only), kept for dev/test and the offline MockEngine path.
class RegisterRequest(BaseModel):
    phone_number: str
    full_name: str
    age: int
    password: str
    enc: Optional[str] = None


class LoginRequest(BaseModel):
    phone_number: str
    password: str
    enc: Optional[str] = None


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
    questions: List[QuizQuestionDto] = Field(default_factory=list)


class QuizGradeResponse(BaseModel):
    question_id: str
    is_correct: bool
    correct_option_ids: List[str] = Field(default_factory=list)
    explanation: str
    xp_earned: int
    new_total_xp: int


# ----------------------------- Career (CareerDtos.kt) -------------------------
class ArenaStatusDto(BaseModel):
    min_xp: int
    current_xp: int
    unlocked: bool


class MockInterviewStatusDto(BaseModel):
    available: bool
    reached_level: str
    pending_requests: int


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
class VacancyDto(BaseModel):
    id: str
    title: str
    company: str
    salary: str
    location: str
    type: str
    category: str
    level: str
    tags: List[str] = Field(default_factory=list)
    description: str = ""
    requirements: List[str] = Field(default_factory=list)
    posted_at: str = ""
    is_applied: bool = False


class VacancyListResponse(BaseModel):
    categories: List[str]
    vacancies: List[VacancyDto]


class ApplyVacancyRequest(BaseModel):
    vacancy_id: str


class VacancyUpsertRequest(BaseModel):
    """Admin create/update payload (id is server-assigned, is_applied is derived)."""
    title: str
    company: str
    salary: str = ""
    location: str = ""
    type: str = ""
    category: str = ""
    level: str = ""
    tags: List[str] = Field(default_factory=list)
    description: str = ""
    requirements: List[str] = Field(default_factory=list)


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
    focus_time: str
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
    created_at: str


class ResumeInfoDto(BaseModel):
    filename: str
    content_type: str
    size: int
    sha256: str
    uploaded_at: str


# ----------------------- Password reset by SMS (Pillar 24) -----------------------
class PasswordResetRequest(BaseModel):
    phone_number: str


class PasswordResetConfirm(BaseModel):
    phone_number: str
    code: str = Field(min_length=4, max_length=8)
    new_password: str
    enc: Optional[str] = None
