# Tayanch — FastAPI Backend

The real server behind the Tayanch ecosystem. It serves **two clients** from one
API:

1. **Android candidate app** (Jetpack Compose) — drop-in replacement for the
   app's Ktor `MockEngine`. Every endpoint, JSON field name and status code
   matches the app's `data/dto/*.kt` contract, so going live is the one-line
   engine swap the app README describes (plus an `Authorization` header — see the
   top-level README).
2. **React interviewer portal** — the mock-interview queue + Agora evaluation
   room (`/api/v1/interviewer/*`).

## Stack

| Layer | Choice |
|------|--------|
| Framework | FastAPI + Starlette |
| Auth | PyJWT (dual access/refresh), Argon2id (`argon2-cffi`) |
| Realtime | native WebSocket (1v1 battle) |
| Video | Agora AccessToken2 (`007`) builder, dev fallback |
| Data | in-memory store (ConcurrentHashMap-style, per the requirements) |

## Run

```bash
cd backend
./run.sh                       # creates .venv, installs deps, starts uvicorn
# → http://localhost:8000   (Swagger UI: http://localhost:8000/docs)
```

Requires Python 3.9+. Manual alternative:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Configuration is via environment variables (see `.env.example`); all have
dev-safe defaults, so zero setup is required to start.

## Storage backend (local vs server)

The data layer is environment-selected (`app/db/store.py → _select_storage()`):

| Environment | Condition | Backend |
|-------------|-----------|---------|
| Local / dev | `DATABASE_URL` **unset** | In-memory store (`InMemoryStorage`) — zero setup |
| Server | `DATABASE_URL` **set** | PostgreSQL via SQLAlchemy (`app/db/pg.py`) |

Both implement the same `Storage` interface, so routers/endpoints are identical
either way. To run against PostgreSQL on the server:

```bash
export DATABASE_URL=postgresql://user:password@host:5432/tayanch
./run.sh   # tables are auto-created and the demo dataset is seeded on first boot
```

`DATABASE_URL` is read directly (no `TAYANCH_` prefix), per 12-factor convention.
Tables: `users`, `interview_requests`, `vacancies`, `vacancy_logos`, `applications`, `quiz_attempts`, `majors`,
`login_events`, `resumes`, `password_resets`. Deleting a vacancy deletes its logo and applications
(`ON DELETE CASCADE`).
Personal data in `users` (phone, expected salary) is encrypted twice — AES-256-GCM
in FastAPI, then pgcrypto `pgp_sym_encrypt` in PostgreSQL — and phones are looked
up through an HMAC blind index. A database created by an older build is migrated
to the encrypted columns automatically on first boot. The same code is
dialect-portable (it can also run on SQLite for tests). State changes persist via
explicit `save_user` / `save_request` calls in the routers.

## Docker

`docker-compose.yml` starts three containers: Caddy (HTTPS, the only one exposed)
-> FastAPI -> PostgreSQL 16 with pgcrypto.

```bash
./deploy/make-env.sh                  # or: ./deploy/make-env.sh api.example.uz
docker compose up -d --build
curl -k https://localhost/health
```

`make-env.sh` writes `.env` with random keys and never overwrites an existing one.
Keep a backup of `.env`: without the keys the encrypted data cannot be read.
With a real domain Caddy obtains a Let's Encrypt certificate by itself.

The demo accounts below are seeded on first boot. Change their passwords before
the server is opened to real users.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest                                      # in-memory store
DATABASE_URL=sqlite:///./test.db python -m pytest     # SQL store
```

`tests/test_security.py` covers scenarios T-1 ... T-17 from the thesis (table 3.2).

## CI/CD

`.github/workflows/ci-cd.yml`: tests on in-memory, SQLite and PostgreSQL storage ->
image build and a login through HTTPS -> deployment to EC2 over SSH (only `main`).

Deployment is off until the server exists. To turn it on:

1. On the EC2 host install Docker with the compose plugin and rsync, open ports 80
   and 443, create `~/tayanch-backend` and put `.env` there.
2. In GitHub, Settings -> Secrets and variables -> Actions, add the secrets
   `EC2_HOST`, `EC2_USER`, `EC2_SSH_KEY`, `EC2_KNOWN_HOSTS` (output of
   `ssh-keyscan <host>`, compare the fingerprint with the server's own).
3. Add the variable `DEPLOY_ENABLED` = `true`.

## Demo accounts

| Role | Phone | Password |
|------|-------|----------|
| Candidate | `+998901234567` | `Tayanch2026!` |
| Interviewer | `+998900000000` | `Interview2026!` |

The candidate boots seeded to match the app's mock state (Strong Junior, 1180 XP)
and already has one pending mock-interview request in the interviewer queue.

## Endpoints (all under `/api/v1`, all require a Bearer token)

Candidate app contract — identical paths to `ApiRoutes.kt`:

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/auth/public-key` | RSA public key for password sealing (Pillar 7) |
| POST | `/auth/register/code` | SMS code that proves the number before registration |
| POST | `/auth/register` · `/auth/login` · `/auth/refresh` | dual-token auth + rotation; RSA-OAEP decrypt + HIBP breach gate |
| POST | `/auth/logout` (portal: `/interviewer/logout`) | ends the session the token belongs to |
| POST | `/auth/password-reset/request` · `/auth/password-reset/confirm` | password reset by 6-digit SMS code |
| GET | `/majors` · `/interests?page&major` | onboarding; Claude lists interests for a major that has none |
| POST | `/onboarding` | save profile (major dedup + sanitize) |
| GET | `/users/me` · `/leaderboard?scope=` | profile / rankings of real candidates (top 10 + own place) |
| GET | `/roadmap?interest` · `/content/{id}` | roadmap built by Claude + topic material, written on first open |
| POST | `/content/{id}/session` | focused seconds and distractions of one visit; shown in the own profile, earns no XP |
| POST | `/quiz/start?qid` | Returns the question and starts its timer on the server clock |
| GET | `/quiz/grade?qid&opts&input` | **Zero-Trust grading**, XP for the first attempt only |
| POST | `/quiz/report` | report a wrong question; the administrator reads it |
| GET | `/career/hub` | arena/mock/assignment status |
| POST | `/career/assignment/submit` · `/career/mock-interview/request` | capstone / interview gate |
| POST | `/arena/find` · WS `/arena/ws` | 1v1 battle: entry check, then the server-run match |
| GET | `/vacancies?q&category` · `/vacancies/{id}` · `/vacancies/{id}/logo` | job board, server-side search |
| POST | `/vacancies/apply` | apply; a copy of the encrypted resume is attached (409 without a resume) |
| GET · POST | `/interviewer/applications` · `/{id}/accept` · `/{id}/reject` · `/{id}/resume` | applications to the employer's own vacancies |
| PUT | `/interviewer/vacancies/{id}/logo` | company logo (re-encoded, max 256 px) |
| POST · GET · DELETE | `/users/me/resume` (+ GET `/users/me/resume/info`) | PDF resume, stored AES-256-GCM encrypted |
| GET | `/users/me/logins` | own last 10 sign-ins (IP, device, time) |
| GET · POST | `/users/me/alerts` · `/users/me/alerts/{id}` | "was this you?" about a new device; asked only on a device used before |

Interviewer portal (web only):

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/interviewer/login` | phone+password (INTERVIEWER role) |
| GET | `/interviewer/requests` | live pending/accepted queue |
| GET | `/career/mock-interview/session` | candidate: request status; Agora token once accepted |
| POST | `/interviewer/requests/{id}/accept` · `/reject` | open room (issues Agora token) / reject |
| GET | `/interviewer/sessions/{id}` | candidate context + fresh Agora token |
| POST | `/interviewer/sessions/{id}/score` | submit score+notes (assigned-only) |
| GET | `/interviewer/sessions/{id}/resume` | candidate's resume, decrypted (assigned-only) |

Administrator (ADMIN role only, set `TAYANCH_ADMIN_PHONE` and `TAYANCH_ADMIN_PASSWORD`;
signs in on the same portal page):

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/admin/fraud` | fraud events of the last 30 days with risk scores |
| POST | `/admin/fraud/{id}/confirm` · `/dismiss` | the decision |
| POST | `/admin/users/{id}/block` · `/unblock` | blocking ends the session and refuses sign-in |
| GET | `/admin/reports` | reports about questions |
| GET | `/admin/audit` | who changed scores, applications and accounts: old → new, IP, time |

## Where each security pillar lives

| # | Pillar | File |
|---|--------|------|
| 1 | SQLi/XSS input sanitization | `security/sanitizer.py` |
| 3 | Zero-Trust grading (answer key server-only) | `services/grading.py`, `db/seed.py:ANSWER_KEY` |
| 4 | Anti time-tampering (server time check) | `services/grading.py` |
| 6 | Malicious-file defense (magic number + re-encode) | `security/images.py` |
| 11 | Transport hardening headers / HTTPS posture | `main.py` (SecurityHeaders) |
| 13 | HMAC request signing (anti-Postman) | `security/app_signature.py` |
| 14 | Argon2id password hashing | `security/passwords.py` |
| 15 | Single-session concurrency lock | `security/jwt_handler.py`, `security/deps.py` |
| 16 | Dual-token + refresh rotation/reuse-detection | `security/jwt_handler.py`, `routers/auth.py` |
| 17 | WebSocket masterclass (auth/origin/room/HMAC/replay) | `routers/arena.py`, `services/battle.py`, `security/ws_security.py` |
| 18 | Token-bucket rate limiting / anti-DDoS | `security/rate_limit.py` |
| 21 | Password entropy gate | `security/passwords.py` |
| 22 | Two-layer PII encryption (AES-256-GCM + pgcrypto), blind index, encrypted resumes | `security/field_crypto.py`, `db/pg.py`, `routers/resume.py` |
| 23 | Login audit log (IP, UA, time) + brute-force lockout | `security/audit.py` |
| 24 | SMS password reset: CSPRNG code, HMAC-stored, 5 min TTL, 5 guesses, 3 sends/15 min, no enumeration, sessions revoked | `security/otp.py`, `services/sms.py`, `routers/auth.py` |
| 30 | Fraud rules: new device, shared device or IP, password spraying, too fast answers, forked, renamed or copied GitHub project | `security/fraud.py`, `services/github.py`, `routers/admin_fraud.py`, `routers/security_alerts.py` |
| — | Append-only change log of interview, application and account decisions | `security/audit.py`, `routers/admin_fraud.py` |
| — | Profile badges worked out from readings, answers and Arena wins | `services/badges.py` |
| — | IDOR-safe identity (from token) | `security/deps.py` |
| — | Server-side state authority (XP/rank) | `routers/profile.py`, `db/store.py` |
| — | Major dedup (Levenshtein) | `services/matching.py` |
| — | Claude API: roadmaps, topic material, interests | `services/ai.py`, `services/learning.py` |
| — | Agora ephemeral token negotiation | `services/agora.py` |

## Toggling the HMAC gate (Pillar 13)

Off by default so the current Android build (no signature header yet) keeps
working. Flip it on to demo Postman-blocking:

```bash
TAYANCH_REQUIRE_APP_SIGNATURE=true ./run.sh
```

Then every request (except the interviewer portal + docs) must carry
`X-App-Timestamp`, `X-App-Nonce`, and a valid `X-App-Signature`
(`HMAC-SHA256(secret, "METHOD\npath\nts\nnonce")`).

## AI roadmaps (Claude API)

`services/learning.py` asks Claude for a roadmap per major and interest, and for the
article, flashcards and quiz of a topic when it is first opened. Results are stored in
`ai_documents`, so each is generated and billed once. The request holds only the major
and the interest. XP, level locks and the answer key stay on the server.

Give the server credentials in one of two ways:

```bash
ant auth login   # or set TAYANCH_ANTHROPIC_API_KEY in .env; ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

With `ant auth login`, also set `TAYANCH_AI_ENABLED=true`. A deployed server needs the key.
Without credentials, or when the API fails, `/roadmap` returns the built-in sample with
`"source": "SAMPLE"`. `TAYANCH_AI_DAILY_LIMIT` caps the billed calls per day. The default
model, `claude-opus-5-6`, requires 30-day data retention.

## Real Agora video

Set `TAYANCH_AGORA_APP_ID` and `TAYANCH_AGORA_APP_CERTIFICATE` to issue
production AccessToken2 tokens. Unset → clearly-labelled `DEV-AGORA-TOKEN`s with
the same lifecycle, so the portal demonstrates token negotiation without an
Agora account.
