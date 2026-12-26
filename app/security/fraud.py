"""Pillar 30 — fraud detection with plain rules.

Each rule looks at what the server has recorded itself and, when something is out of
the ordinary, stores a FraudEvent with a risk score. Almost nothing is blocked here: a shared
Wi-Fi or a new phone looks suspicious and is perfectly honest, so a person decides
(routers/admin_fraud.py). The owner of an account is asked about new devices too
(routers/security_alerts.py).

  NEW_DEVICE      sign-in from an installation this account never used before
  SHARED_DEVICE   one installation opens several accounts
  SHARED_IP       many registrations from one address in a day
  PASSWORD_SPRAY  one address fails to open several different accounts
  FAST_ANSWERS    a run of right answers quicker than the question can be read
  TEST_EXITS      tests broken off again and again by leaving the app, a call...
  TOKEN_THEFT     a sign-in token used without the key of its phone (security/device_proof.py).
                  The one rule that blocks by itself, since no honest use looks like this.
                  The owner lifts the block with a password reset
  DUPLICATE_REPO  a repository, its fork, renamed or copied version handed in by another candidate

A failing rule is logged and never breaks the request that triggered it.
"""
from __future__ import annotations

import functools
import ipaddress
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Optional

from starlette.requests import HTTPConnection

from app.config import settings
from app.db.store import FraudEvent, LoginEvent, Submission, User, store
from app.security import audit
from app.services import github

log = logging.getLogger("tayanch.fraud")

TOKEN_THEFT = "TOKEN_THEFT"
TITLES = {
    TOKEN_THEFT: "O'g'irlangan token",
    "NEW_DEVICE": "Yangi qurilmadan kirish",
    "SHARED_DEVICE": "Bitta qurilmada ko'p hisob",
    "SHARED_IP": "Bitta IP manzildan ko'p ro'yxatdan o'tish",
    "PASSWORD_SPRAY": "Bitta IP manzildan ko'p hisobga urinish",
    "FAST_ANSWERS": "G'ayritabiiy tez javoblar",
    "TEST_EXITS": "Sinov qoidasini qayta-qayta buzish",
    "DUPLICATE_REPO": "Takroriy GitHub loyihasi",
}
RISK_WINDOW = timedelta(days=30)
_HISTORY = timedelta(days=180)
_DAY = timedelta(days=1)

_REPO = re.compile(r"(?:https?://)?(?:www\.)?github\.com/([a-z0-9-]{1,39})/([a-z0-9._-]{1,100})(?:[/?#].*)?", re.I)


def now() -> datetime:
    return datetime.now(timezone.utc)


def _never_breaks(rule):
    @functools.wraps(rule)
    def run(*args) -> None:
        try:
            rule(*args)
        except Exception:  # noqa: BLE001 — detection must not take sign-in down with it
            log.exception("fraud rule %s failed", rule.__name__)
    return run


def _flag(rule: str, score: int, detail: str, subject: str, user: Optional[User] = None,
          login: Optional[LoginEvent] = None) -> None:
    if store.fraud_events(now() - _DAY, rule=rule, subject=subject):
        return                                     # already reported today
    store.add_fraud_event(FraudEvent(
        rule=rule, score=score, detail=detail[:400], subject=subject, user_id=user.id if user else None,
        ip=login.ip if login else "", device_id=login.device_id if login else "",
        device_name=login.user_agent if login else "",
        # The moment of the sign-in itself, so that known_devices(before=…) leaves it out.
        created_at=login.created_at if login else now()))


def risk(user_id: str) -> int:
    """0-100: what is known against the account in 30 days, without dismissed events."""
    events = store.fraud_events(now() - RISK_WINDOW, user_id=user_id)
    return min(100, sum(e.score for e in events if e.status != "DISMISSED"))


def _network(ip: str) -> str:
    """A phone changes its address all the time but rarely its /24 (IPv6: /48)."""
    try:
        return str(ipaddress.ip_network(f"{ip}/{24 if ipaddress.ip_address(ip).version == 4 else 48}", strict=False))
    except ValueError:
        return ip


# ---------------------------------- sign-in ----------------------------------
def known_devices(user_id: str, before: datetime) -> list[LoginEvent]:
    """Earlier successful sign-ins. A password reset does not count: whoever holds
    the SIM card can do one, so it says nothing about the device."""
    return [e for e in store.login_events(now() - _HISTORY, user_id=user_id, success=True)
            if e.channel in ("app", "register") and e.device_id and e.created_at < before]


@_never_breaks
def after_login(user: User, login: LoginEvent) -> None:
    """Runs after a successful sign-in or registration in the app."""
    earlier = known_devices(user.id, login.created_at)
    if earlier and login.device_id not in {e.device_id for e in earlier}:
        resets = store.login_events(now() - _DAY, user_id=user.id, success=True, channel="reset")
        if resets:
            score, why = 80, "Bundan oldin parol kod orqali tiklangan."
        elif _network(login.ip) not in {_network(e.ip) for e in earlier}:
            score, why = 50, "Tarmoq ham yangi."
        else:
            score, why = 20, "Tarmoq avvalgidek."
        _flag("NEW_DEVICE", score, why, f"{user.id}:{login.device_id}", user, login)

    same_device = store.login_events(now() - RISK_WINDOW, device_id=login.device_id, success=True)
    accounts = {e.user_id for e in same_device if e.channel in ("app", "register")}
    if len(accounts) >= settings.fraud_device_accounts:
        _flag("SHARED_DEVICE", 60, f"30 kunda bu qurilmadan {len(accounts)} ta hisobga kirilgan.", user.id, user, login)

    if login.channel == "register":
        same_ip = store.login_events(now() - _DAY, ip=login.ip, success=True, channel="register")
        if len(same_ip) >= settings.fraud_ip_accounts:
            _flag("SHARED_IP", 30, f"Bir kunda bu manzildan {len(same_ip)} ta hisob ochilgan. "
                                   "Umumiy Wi-Fi bo'lishi ham mumkin.", user.id, user, login)


@_never_breaks
def after_failed_login(login: LoginEvent) -> None:
    failed = store.login_events(now() - timedelta(minutes=15), ip=login.ip, success=False)
    targets = {e.phone_index for e in failed if e.channel in ("app", "portal")}
    if len(targets) >= settings.fraud_ip_targets:
        _flag("PASSWORD_SPRAY", 70, f"15 daqiqada {len(targets)} ta turli hisobga noto'g'ri parol kiritilgan.",
              login.ip, login=login)


# ------------------------------- stolen token --------------------------------
def token_stolen(user: User, conn: HTTPConnection) -> None:
    """Blocks the account at once. The block ends the session, so the copy is dead too."""
    store.set_blocked(user.id, True, TOKEN_THEFT)
    audit.record_change(conn, None, "ACCOUNT_BLOCK", user.id, user.id, "ACTIVE", "BLOCKED")
    _report_theft(user, conn)


@_never_breaks
def _report_theft(user: User, conn: HTTPConnection) -> None:
    ip = audit.client_ip(conn)
    store.add_fraud_event(FraudEvent(
        rule=TOKEN_THEFT, score=90, subject=user.id, user_id=user.id, ip=ip, device_id=audit.device_id(conn),
        detail=f"Token {ip} manzildan boshqa qurilmada ishlatildi. Hisob avtomatik bloklandi.",
        device_name=audit.user_agent(conn)))


def owner_returned(user: User, conn: HTTPConnection) -> None:
    """After a password reset. A block set by the administrator stays."""
    if user.blocked and user.block_reason == TOKEN_THEFT:
        store.set_blocked(user.id, False)
        audit.record_change(conn, user, "ACCOUNT_BLOCK", user.id, user.id, "BLOCKED", "ACTIVE")


# --------------------------------- learning ----------------------------------
@_never_breaks
def after_answer(user: User) -> None:
    """Uses the server's own clock: from handing out the question to the answer."""
    n = settings.fraud_fast_answers
    last = store.answer_times(user.id, n)
    if len(last) == n and all(xp > 0 and sec < settings.fraud_fast_answer_sec for sec, xp in last):
        average = sum(sec for sec, _ in last) / n
        _flag("FAST_ANSWERS", 50, f"Ketma-ket {n} ta to'g'ri javob, o'rtacha {average:.1f} soniyada.", user.id, user)


@_never_breaks
def after_broken_test(user: User) -> None:
    times = store.count_audit(user.id, "TEST_BROKEN", now() - RISK_WINDOW)
    if times >= settings.fraud_exam_exits:
        _flag("TEST_EXITS", 30, f"30 kunda {times} ta sinov ilovadan chiqish yoki shunga o'xshash sabab bilan "
                                "to'xtatilgan.", user.id, user)


def repo_of(url: str) -> Optional[str]:
    """"owner/name" of a GitHub link, or None when it is not a link to a repository."""
    match = _REPO.fullmatch(url.strip())
    if match is None:
        return None
    name = match[2].lower()
    name = name[:-4] if name.endswith(".git") else name
    return f"{match[1].lower()}/{name}" if name.strip(".") else None


def look_up(submission: Submission) -> None:
    """Fills in what GitHub knows about the repository. Raises github.NotFound."""
    try:
        info = github.inspect(submission.repo)
    except github.Unavailable as exc:
        log.warning("GitHub is unavailable, %s stays unchecked: %s", submission.repo, exc)
        return
    submission.checked, submission.root_id = True, info.root_id
    submission.forked_from, submission.files = info.forked_from, info.files


def _likeness(a: Submission, b: Submission) -> Optional[str]:
    """Why the two are the same work, or None."""
    if a.repo == b.repo:
        return "aynan shu havola"
    if a.root_id is not None and a.root_id == b.root_id:
        return "bitta loyihaning forki yoki o'zgartirilgan nomi"
    same = len(set(a.files) & set(b.files))
    share = same / max(1, min(len(a.files), len(b.files)))
    if same >= settings.fraud_repo_min_files and share >= settings.fraud_repo_overlap:
        return f"kod fayllarining {share:.0%} qismi bir xil"
    return None


@_never_breaks
def after_submission(submission: Submission) -> None:
    """The later of two alike submissions is reported, whichever was checked last."""
    copies = []
    for other in store.all_submissions():
        if other.user_id == submission.user_id or not (why := _likeness(submission, other)):
            continue
        late, early = sorted((submission, other), key=lambda s: s.submitted_at, reverse=True)
        copies.append(late)
        author, owner = store.by_id(late.user_id), store.by_id(early.user_id)
        _flag("DUPLICATE_REPO", 60, f"{late.repo}: {owner.full_name} avval topshirgan {early.repo} bilan {why}.",
              f"{author.id}:{late.repo}"[:120], author)
    if submission.forked_from and submission not in copies:
        author = store.by_id(submission.user_id)
        _flag("DUPLICATE_REPO", 30, f"{submission.repo} mustaqil loyiha emas, {submission.forked_from} ning forki.",
              f"{author.id}:{submission.repo}"[:120], author)


@_never_breaks
def check_waiting() -> None:
    """Submissions that came while GitHub was unreachable; a few at a time because of its limit."""
    waiting = sorted((s for s in store.all_submissions() if not s.checked), key=lambda s: s.submitted_at)
    for submission in waiting[:3]:
        try:
            look_up(submission)
        except github.NotFound:                # deleted or made private meanwhile
            submission.checked = True
        if not submission.checked:
            return
        store.put_submission(submission)
        after_submission(submission)
