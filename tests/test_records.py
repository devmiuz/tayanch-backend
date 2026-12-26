"""Real profile numbers, copies of GitHub projects, sign-out on the server, change log."""
import io
import json
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.db import seed
from app.db.store import ReadingSession, level_for_xp, next_level, store
from app.routers.profile import _projection
from app.security import fraud
from app.services import github
from tests.test_fraud import admin, events, submit  # noqa: F401 (admin is a fixture)
from tests.test_security import INTERVIEWER, PASSWORD, bearer, login, portal, register

ME = "/api/v1/users/me"
real_inspect = github.inspect          # before conftest replaces it


def user_of(phone):
    return store.by_phone(phone)


# ---------------------------------- profile ----------------------------------
def test_profile_without_activity_invents_nothing(client):
    _, auth = register(client)
    me = client.get(ME, headers=auth).json()
    assert me["velocity"]["weekly_xp"] == 0
    assert me["focus"] == {"average_focus_time": "Hali o'lchanmagan", "distraction_rate": "Hali o'lchanmagan"}
    assert me["target_level"] == "Strong Junior" and "900 XP qoldi" in me["velocity"]["projection_text"]


def test_weekly_xp_is_what_was_earned(client):
    phone, auth = register(client)
    uid = user_of(phone).id
    for qid, xp in (("t-1", 40), ("t-2", 0), ("t-3", 25)):
        store.start_question(uid, qid, datetime.now(timezone.utc))
        store.record_attempt(uid, qid, xp)
    me = client.get(ME, headers=auth).json()
    assert me["velocity"]["weekly_xp"] == 65 == me["current_xp"]
    assert store.xp_since(uid, datetime.now(timezone.utc) + timedelta(seconds=5)) == 0


def test_reading_sessions_are_averaged(client):
    phone, auth = register(client)
    post = lambda cid, **body: client.post(f"/api/v1/content/{cid}/session", headers=auth, json=body)
    assert post("md-auth", focused_sec=100, distractions=3, completed=True).status_code == 200
    assert post("web-auth", focused_sec=201, distractions=0).status_code == 200
    store.add_reading(ReadingSession(user_of(phone).id, "md-auth", 9999, 99, True,       # too old to count
                                     created_at=datetime.now(timezone.utc) - timedelta(days=31)))
    me = client.get(ME, headers=auth).json()
    assert me["focus"] == {"average_focus_time": "2m 30s", "distraction_rate": "O'rtacha (1.5 / maqola)"}
    assert me["current_xp"] == 0                                                       # reading time earns nothing
    assert post("yoq", focused_sec=1, distractions=0).status_code == 404
    assert post("md-auth", focused_sec=-5, distractions=0).status_code == 422
    assert client.post("/api/v1/content/md-auth/session", json={}).status_code in (401, 422)


def test_levels_and_projection():
    assert [level_for_xp(x) for x in (0, 899, 900, 1500, 3999, 4000)] == \
        ["Junior", "Junior", "Strong Junior", "Middle", "Middle", "Senior"]
    assert next_level(1180) == ("Middle", 320) and next_level(4000) is None
    assert "bir haftada" in _projection(1180, 320) and "~2 haftada" in _projection(1180, 319)
    assert "~7 oyda" in _projection(1500, 80) and "eng yuqori" in _projection(5000, 10)


def earned(client, auth):
    return {b["id"] for b in client.get(ME, headers=auth).json()["badges"] if b["earned"]}


def test_badges_are_earned(client):
    phone, auth = register(client)
    uid = user_of(phone).id
    read = lambda cid, distractions, completed=True: store.add_reading(
        ReadingSession(uid, cid, 60, distractions, completed))
    assert earned(client, auth) == set()
    read("a0", 0, completed=False)
    assert earned(client, auth) == set()
    for cid in ("a1", "a1", "a1", "a2"):
        read(cid, 0)
    assert earned(client, auth) == {"b1"}                      # the same article again does not count
    read("a3", 0)
    assert earned(client, auth) == {"b1", "b3"}
    read("a4", 2)
    read("a5", 2)
    assert earned(client, auth) == {"b1", "b2", "b3"}
    store.add_arena_win(uid)
    user = user_of(phone)
    user.current_xp = 4000
    store.save_user(user)
    assert user_of(phone).arena_wins == 1
    assert earned(client, auth) == {"b1", "b2", "b3", "b4", "b5"}


@pytest.mark.parametrize("ai", [True, False])
def test_badge_for_a_perfect_quiz(client, ai):
    topic = f"{uuid.uuid4().hex[:10]}-11"
    if ai:
        ids = [f"ai-{topic}-q{n}" for n in (1, 2, 4)]
        store.put_ai_doc(f"topic:{topic}", {"questions": [{"id": i} for i in ids]})
    else:
        ids = [q["id"] for q in seed.CONTENT["quiz-global"]["questions"]]
    for last in (0, 10):                                       # one wrong answer spoils it
        phone, auth = register(client)
        uid = user_of(phone).id
        for i in ids:
            assert "b6" not in earned(client, auth)
            store.start_question(uid, i, datetime.now(timezone.utc))
            store.record_attempt(uid, i, last if i == ids[-1] else 10)
        assert ("b6" in earned(client, auth)) == bool(last)


def test_leaderboard_ranks_real_candidates(client):
    major = f"Yo'nalish {uuid.uuid4().hex[:8]}"

    def candidate(xp, **changes):
        phone, auth = register(client)
        user = user_of(phone)
        user.full_name, user.major, user.onboarded, user.current_xp = "Ali Valiyev", major, True, xp
        for name, value in changes.items():
            setattr(user, name, value)
        store.save_user(user)
        return user, auth

    def board(auth, scope="major"):
        rows = client.get(f"/api/v1/leaderboard?scope={scope}", headers=auth).json()["leaderboard"]
        return [(r["rank"], r["name"], r["xp"]) for r in rows]

    me, auth = candidate(300)
    assert board(auth) == [(1, "Siz", 300)]                    # nobody else: no invented rivals
    candidate(900)
    candidate(300)
    candidate(100)
    candidate(5000, onboarded=False)
    candidate(5000, role="INTERVIEWER")
    candidate(5000, major="Boshqa")
    store.set_blocked(candidate(5000)[0].id, True)
    assert board(auth) == [(1, "Ali V.", 900), (2, "Siz", 300), (2, "Ali V.", 300), (4, "Ali V.", 100)]

    for _ in range(10):
        candidate(1000)
    rows = board(auth)                                         # the ten best, then the user's real place
    assert len(rows) == 11 and rows[:10] == [(1, "Ali V.", 1000)] * 10 and rows[-1] == (12, "Siz", 300)
    me.current_xp = 1000
    store.save_user(me)
    rows = board(auth)
    assert len(rows) == 10 and rows[0] == (1, "Siz", 1000)
    everyone = board(auth, "global")
    rank = next(r for r, name, _ in everyone if name == "Siz")
    assert rank == client.get(ME, headers=auth).json()["global_rank"] >= 2


# ----------------------------------- GitHub ----------------------------------
@pytest.fixture
def repos(monkeypatch):
    """A pretended GitHub: name -> RepoInfo; anything else does not exist."""
    known = {}

    def inspect(repo):
        if repo not in known:
            raise github.NotFound(repo)
        return known[repo]
    monkeypatch.setattr(github, "inspect", inspect)
    return known


def name():
    return f"sinov/{uuid.uuid4().hex[:10]}"


def hashes(n):
    return [uuid.uuid4().hex[:16] for _ in range(n)]


def info(files=(), root=None, forked_from=""):
    return github.RepoInfo(root_id=root or uuid.uuid4().int % 10 ** 12, forked_from=forked_from, files=list(files))


def pair(client, repos, first, second):
    """Two candidates hand in two repositories; returns what was reported about each."""
    a, b = name(), name()
    repos.update({a: first, b: second})
    (pa, ha), (pb, hb) = register(client), register(client)
    assert submit(client, ha, f"https://github.com/{a}").status_code == 200
    assert submit(client, hb, f"https://github.com/{b}").status_code == 200
    return events(pa, "DUPLICATE_REPO"), events(pb, "DUPLICATE_REPO")


def test_fork_of_a_submitted_project(client, repos):
    first, second = pair(client, repos, info(root=77 * 10 ** 9), info(root=77 * 10 ** 9, forked_from="sinov/asl"))
    assert first == [] and [e.score for e in second] == [60] and "forki" in second[0].detail


def test_copied_files_in_a_new_repository(client, repos):
    code = hashes(10)
    first, second = pair(client, repos, info(code), info(code[:8] + hashes(2)))
    assert first == [] and "80%" in second[0].detail


@pytest.mark.parametrize("shared, own", [(2, 0), (5, 5)])        # a template's few files; half is different
def test_likeness_below_the_threshold(client, repos, shared, own):
    code = hashes(shared)
    assert pair(client, repos, info(code + hashes(own)), info(code + hashes(own))) == ([], [])


def test_fork_of_an_unknown_project_scores_low(client, repos):
    repo = name()
    repos[repo] = info(forked_from="kimdir/loyiha")
    phone, auth = register(client)
    submit(client, auth, f"https://github.com/{repo}")
    assert [e.score for e in events(phone, "DUPLICATE_REPO")] == [30]


def test_missing_or_private_repository_is_refused(client, repos):
    _, auth = register(client)
    assert submit(client, auth, f"https://github.com/{name()}").status_code == 400
    assert client.get("/api/v1/career/hub", headers=auth).json()["assignments"][0]["state"] == "AVAILABLE"


def test_unreachable_github_is_checked_later(client, monkeypatch):
    code, (a, b) = hashes(5), (name(), name())
    (pa, ha), (pb, hb) = register(client), register(client)
    assert submit(client, ha, f"https://github.com/{a}").status_code == 200      # offline: accepted, unchecked
    assert submit(client, hb, f"https://github.com/{b}").status_code == 200
    monkeypatch.setattr(github, "inspect", lambda repo: info(code if repo in (a, b) else ()))
    for _ in range(100):
        if all(s.checked for s in store.all_submissions()):
            break
        fraud.check_waiting()
    assert events(pa, "DUPLICATE_REPO") == [] and len(events(pb, "DUPLICATE_REPO")) == 1


def test_first_author_stays_first_after_sending_again(client, repos):
    code, (a, b) = hashes(5), (name(), name())
    repos.update({a: info(code), b: info(code)})
    (pa, ha), (pb, hb) = register(client), register(client)
    for auth, repo in ((ha, a), (hb, b), (ha, a)):
        submit(client, auth, f"https://github.com/{repo}")
    assert events(pa, "DUPLICATE_REPO") == [] and len(events(pb, "DUPLICATE_REPO")) == 1


def test_reading_the_github_answer(monkeypatch):
    blob = lambda path, size=500, sha="a" * 40: {"type": "blob", "path": path, "size": size, "sha": sha}
    answers = {
        "https://api.github.com/repos/men/fork": {"id": 5, "fork": True, "default_branch": "dev/x",
                                                   "source": {"id": 9, "full_name": "Asl/Loyiha"}},
        "https://api.github.com/repos/men/fork/git/trees/dev%2Fx?recursive=1": {"tree": [
            blob("app/Main.kt", sha="1" * 40), blob("README.md"), blob("a/__init__.py", 0),
            blob("node_modules/x/index.js"), {"type": "tree", "path": "src", "sha": "2" * 40}]},
    }

    def urlopen(request, timeout):
        if request.full_url not in answers:
            raise urllib.error.HTTPError(request.full_url, code, "", {}, None)
        return io.BytesIO(json.dumps(answers[request.full_url]).encode())
    monkeypatch.setattr(github.urllib.request, "urlopen", urlopen)
    code = 404
    assert real_inspect("men/fork") == github.RepoInfo(9, "Asl/Loyiha", ["1" * 16])
    with pytest.raises(github.NotFound):
        real_inspect("men/yoq")
    code = 403
    with pytest.raises(github.Unavailable):
        real_inspect("men/yoq")


# ---------------------------------- sign-out ---------------------------------
@pytest.mark.parametrize("kind", ["access_token", "refresh_token"])
def test_signing_out_ends_the_session_on_the_server(client, kind):
    phone, _ = register(client)
    tokens = login(client, phone, PASSWORD).json()
    auth = {"Authorization": "Bearer " + tokens["access_token"]}
    assert client.get(ME, headers=auth).status_code == 200
    assert client.post("/api/v1/auth/logout", json={"token": tokens[kind]}).status_code == 200
    assert client.get(ME, headers=auth).status_code == 401
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    assert login(client, phone, PASSWORD).status_code == 200


def test_late_sign_out_leaves_the_next_session_alone(client):
    phone, _ = register(client)
    old = login(client, phone, PASSWORD).json()
    new = login(client, phone, PASSWORD)
    client.post("/api/v1/auth/logout", json={"token": old["refresh_token"]})
    assert client.get(ME, headers=bearer(new)).status_code == 200
    assert client.post("/api/v1/auth/logout", json={"token": "yaroqsiz"}).status_code == 200


# --------------------------------- change log --------------------------------
def audit_of(client, admin, target):
    rows = [r for r in client.get("/api/v1/admin/audit", headers=admin).json() if r["target"] == target]
    return [(r["action"], r["old"], r["new"]) for r in reversed(rows)]


def test_interview_decisions_are_written_down(client, admin):  # noqa: F811
    phone, _ = register(client)
    req = store.create_request(user_of(phone).id).request_id
    boss = portal(client)
    base = "/api/v1/interviewer"
    client.post(f"{base}/requests/{req}/accept", headers=boss)
    client.post(f"{base}/requests/{req}/accept", headers=boss)                     # nothing new
    for score, notes in ((70, "Yaxshi"), (95, "Yaxshi"), (95, "Zo'r")):
        assert client.post(f"{base}/sessions/{req}/score", headers=boss,
                           json={"interview_score": score, "notes": notes}).status_code == 200
    assert audit_of(client, admin, req) == [
        ("Intervyu so'rovi", "PENDING", "ACCEPTED"), ("Intervyu bahosi", "", "70"),
        ("Intervyu bahosi", "70", "95"), ("Intervyu izohi", "", "o'zgartirildi")]
    assert client.post(f"{base}/requests/{req}/reject", headers=boss).status_code == 409       # already scored
    row = client.get("/api/v1/admin/audit", headers=admin).json()[0]
    assert row["actor"] == store.by_phone(INTERVIEWER[0]).full_name and row["subject"] == user_of(phone).full_name


def test_account_blocks_are_written_down_and_only_for_the_administrator(client, admin):  # noqa: F811
    phone, auth = register(client)
    uid = user_of(phone).id
    for action in ("block", "block", "unblock"):
        client.post(f"/api/v1/admin/users/{uid}/{action}", headers=admin)
    assert audit_of(client, admin, uid) == [
        ("Hisobni bloklash", "ACTIVE", "BLOCKED"), ("Hisobni bloklash", "BLOCKED", "ACTIVE")]
    assert client.get("/api/v1/admin/audit", headers=portal(client)).status_code == 403
