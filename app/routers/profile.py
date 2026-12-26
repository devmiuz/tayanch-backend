"""Profile + leaderboard. The server is the sole authority for XP, level and
rank (Pillar 9); the client only renders what it is told. Identity comes from
the token (Pillar 10), so there is no user id in the path to tamper with."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends

from app.db.store import User, level_for_xp, next_level, store
from app.models.schemas import (
    BadgeDto, CareerVelocityDto, FocusStatsDto, LeaderboardEntryDto,
    LeaderboardResponse, UserProfileDto,
)
from app.security.deps import require_candidate
from app.services.badges import badges_of
from app.services.battle import short_name

router = APIRouter(prefix="/api/v1", tags=["profile"])

LEADERBOARD_SIZE = 10


def _leaderboard(me: User, major: Optional[str]) -> list[LeaderboardEntryDto]:
    """The best candidates and the user's own row, which comes last with its real place when
    it is below them. Equal XP shares a place. Others appear under a short name only."""
    mine = store.candidates_above(me.current_xp, major) + 1
    others = store.top_candidates(major, LEADERBOARD_SIZE, me.id)
    rows = [(short_name(name), xp, False) for name, xp in others]
    own = next((i for i, (_, xp, _) in enumerate(rows) if xp <= me.current_xp), len(rows))
    rows.insert(own, ("Siz", me.current_xp, True))
    if own < LEADERBOARD_SIZE:
        rows = rows[:LEADERBOARD_SIZE]
    better = [xp for _, xp, _ in rows]
    return [LeaderboardEntryDto(rank=mine if is_me else better.index(xp) + 1, name=name,
                                level=level_for_xp(xp), xp=xp, is_me=is_me) for name, xp, is_me in rows]


def _projection(xp: int, weekly_xp: int) -> str:
    """When the next level comes at the pace of the last seven days."""
    ahead = next_level(xp)
    if ahead is None:
        return f"Siz eng yuqori darajadasiz. So'nggi 7 kunda {weekly_xp} XP to'pladingiz."
    name, missing = ahead
    if weekly_xp == 0:
        return f"So'nggi 7 kunda XP to'planmadi. {name} darajasigacha {missing} XP qoldi."
    weeks = -(-missing // weekly_xp)
    when = "bir haftada" if weeks == 1 else f"~{weeks} haftada" if weeks <= 8 else f"~{round(weeks / 4.345)} oyda"
    return f"Haftasiga {weekly_xp} XP sur'atida {name} darajasiga {when} yetasiz."


def _focus(user: User) -> FocusStatsDto:
    """Averages of the last 30 days, from the reading sessions the app reports."""
    visits = store.readings_since(user.id, datetime.now(timezone.utc) - timedelta(days=30))
    if not visits:
        return FocusStatsDto(average_focus_time="Hali o'lchanmagan", distraction_rate="Hali o'lchanmagan")
    seconds = round(sum(v.focused_sec for v in visits) / len(visits))
    rate = sum(v.distractions for v in visits) / len(visits)
    word = "Past" if rate < 1 else "O'rtacha" if rate < 3 else "Yuqori"
    return FocusStatsDto(average_focus_time=f"{seconds // 60}m {seconds % 60}s",
                         distraction_rate=f"{word} ({rate:.1f} / maqola)")


@router.get("/users/me", response_model=UserProfileDto)
def me(user: User = Depends(require_candidate)) -> UserProfileDto:
    xp = user.current_xp
    target_salary = user.expected_salary or 1200
    weekly_xp = store.xp_since(user.id, datetime.now(timezone.utc) - timedelta(days=7))
    ahead = next_level(xp)
    return UserProfileDto(
        id=user.id,
        full_name=user.full_name,
        current_level=user.level,
        target_level=ahead[0] if ahead else user.level,
        current_xp=xp,
        expected_salary=target_salary,
        global_rank=store.candidates_above(xp) + 1,
        ai_motivation=(
            f"Siz {user.level} darajasidasiz va {target_salary} USD maoshni maqsad qilgansiz. "
            + (f"{ahead[0]} darajasigacha {ahead[1]} XP qoldi." if ahead else "Endi Arena'da kuchingizni sinang.")
        ),
        velocity=CareerVelocityDto(
            target_salary=target_salary,
            weekly_xp=weekly_xp,
            projection_text=_projection(xp, weekly_xp),
        ),
        focus=_focus(user),
        badges=[BadgeDto(**b) for b in badges_of(user)],
    )


@router.get("/leaderboard", response_model=LeaderboardResponse)
def leaderboard(scope: str = "major", user: User = Depends(require_candidate)) -> LeaderboardResponse:
    if scope == "global":
        return LeaderboardResponse(scope="Umumiy", leaderboard=_leaderboard(user, None))
    return LeaderboardResponse(scope="Mutaxassisligim", leaderboard=_leaderboard(user, user.major))
