"""Profile + leaderboard. The server is the sole authority for XP, level and
rank (Pillar 9); the client only renders what it is told. Identity comes from
the token (Pillar 10), so there is no user id in the path to tamper with."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app.db import seed
from app.db.store import User, level_for_xp, store
from app.models.schemas import (
    BadgeDto, CareerVelocityDto, FocusStatsDto, LeaderboardEntryDto,
    LeaderboardResponse, UserProfileDto,
)
from app.security.deps import require_candidate

router = APIRouter(prefix="/api/v1", tags=["profile"])


def _ranked(ghosts: list[tuple[str, str, int]], me: User) -> list[LeaderboardEntryDto]:
    rows = [(name, lvl, xp, False) for name, lvl, xp in ghosts]
    rows.append(("Siz", me.level, me.current_xp, True))
    rows.sort(key=lambda r: r[2], reverse=True)
    return [LeaderboardEntryDto(rank=i, name=n, level=l, xp=x, is_me=mine)
            for i, (n, l, x, mine) in enumerate(rows, start=1)]


def _global_rank(me: User) -> int:
    for entry in _ranked(seed.GHOSTS_GLOBAL, me):
        if entry.is_me:
            return entry.rank
    return 0


@router.get("/users/me", response_model=UserProfileDto)
def me(user: User = Depends(require_candidate)) -> UserProfileDto:
    xp = user.current_xp
    target_salary = user.expected_salary or 1200
    weekly_xp = 450
    return UserProfileDto(
        id=user.id,
        full_name=user.full_name,
        current_level=level_for_xp(xp),
        target_level="Middle",
        current_xp=xp,
        expected_salary=target_salary,
        global_rank=_global_rank(user),
        ai_motivation=(
            f"Siz {level_for_xp(xp)} darajasidasiz va {target_salary} USD maoshni maqsad qilgansiz. "
            "Inyeksiya mavzusini yakunlang — Middle qo'l ostingizda bo'ladi."
        ),
        velocity=CareerVelocityDto(
            target_salary=target_salary,
            weekly_xp=weekly_xp,
            projection_text=f"Haftasiga {weekly_xp} XP sur'atida Middle intervyu bosqichiga ~2.5 oyda yetasiz.",
        ),
        focus=FocusStatsDto(average_focus_time="4m 12s", distraction_rate="Past (0.8 / maqola)"),
        badges=[BadgeDto(**b) for b in seed.DEMO_BADGES],
    )


@router.get("/leaderboard", response_model=LeaderboardResponse)
def leaderboard(scope: str = "major", user: User = Depends(require_candidate)) -> LeaderboardResponse:
    if scope == "global":
        return LeaderboardResponse(scope="Global", leaderboard=_ranked(seed.GHOSTS_GLOBAL, user))
    return LeaderboardResponse(scope="Mutaxassisligim", leaderboard=_ranked(seed.GHOSTS_MAJOR, user))
