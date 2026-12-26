# Tayanch — FastAPI Backend

The real server behind the Tayanch ecosystem. It serves **two clients** from one
API:

1. **Android candidate app** (Jetpack Compose). The endpoints, JSON field names and status
   codes match the app's `data/dto/*.kt`; the app is switched to this server with its
   `USE_REAL_BACKEND` build flag.
2. **React web portal "Tayanch Evaluator"** — interview queue and evaluation room,
   vacancies and applications (`/api/v1/interviewer/*`), and the administrator's security
   page (`/api/v1/admin/*`).

## Stack

| Layer | Choice |
|------|--------|
| Framework | FastAPI + Starlette |
| Auth | PyJWT (dual access/refresh), Argon2id (`argon2-cffi`) |
| Realtime | native WebSocket (1v1 battle, run by the server; one worker process) |
| AI | Claude API (`anthropic`): roadmaps, topic material, interests |
| Video | Agora AccessToken2 (`007`) builder, dev fallback |
| Data | PostgreSQL + pgcrypto through SQLAlchemy; in-memory store for local work |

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
Tables (16): `users`, `interview_requests`, `vacancies`, `vacancy_logos`, `applications`,
`majors`, `ai_documents`, `login_events`, `fraud_events`, `question_reports`,
`submissions`, `reading_sessions`, `audit_log`, `password_resets`, `quiz_attempts`,
`resumes`. Deleting a vacancy deletes its logo and applications (`ON DELETE CASCADE`).
Missing tables and columns are added on start.
Personal data in `users` (phone, expected salary) is encrypted twice — AES-256-GCM
in FastAPI, then pgcrypto `pgp_sym_encrypt` in PostgreSQL — and phones are looked
up through an HMAC blind index. A database created by an older build is migrated
to the encrypted columns automatically on first boot. The same code is
dialect-portable (it can also run on SQLite for tests). State changes persist via
explicit `save_user` / `save_request` calls in the routers; the session, a block and the
closing of an account have methods of their own, so that a slow request cannot undo them.

Closing an account is a soft delete: `users.deleted_at` is set and the row stays. From then
on no storage method returns the user or what belongs to them, and the number may register
again. `services/erasure.py` runs in the server every 6 hours and destroys the personal data
of accounts closed more than 30 days ago (`erased_at`); an empty row and the change log
remain. Copies in database backups are not touched.

## Docker

In production only the code is on Amazon EC2: `docker-compose.yml` starts Caddy (HTTPS, the
only container exposed) -> FastAPI. PostgreSQL, and with it all stored personal data, is on a
VDS in Uzbekistan. `docker-compose.local.yml` adds a PostgreSQL 16 container, so that the
whole stack runs on one computer:

```bash
./deploy/make-env.sh                  # or: ./deploy/make-env.sh api.example.uz
docker compose -f docker-compose.yml -f docker-compose.local.yml up -d --build
curl -k https://localhost/health
```

`make-env.sh` writes `.env` with random keys and never overwrites an existing one.
Keep a backup of `.env`: without the keys the encrypted data cannot be read.
With a real domain Caddy obtains a Let's Encrypt certificate by itself.

The demo accounts below are seeded on first boot. Change their passwords before
the server is opened to real users.

### Database server

1. On the VDS install PostgreSQL with pgcrypto (`postgresql-contrib`), create the database
   and the role `tayanch`. The role must own the database: the server creates the tables and
   the extension itself.
2. Turn on TLS (`ssl = on`) with a certificate issued for the name of the VDS, and in
   `pg_hba.conf` allow only `hostssl tayanch tayanch <EC2 address>/32 scram-sha-256`.
   Open port 5432 in the firewall for that address only; give EC2 an Elastic IP.
3. Queries carry the pgcrypto key, so keep them out of the log: `log_statement = none` and
   `log_min_error_statement = panic`.
4. On EC2 put the certificate (or its CA) into `~/tayanch-backend/db-ca/db.crt` and
   `DATABASE_URL=...?sslmode=verify-full&sslrootcert=/run/db-ca/db.crt` into `.env`. The
   server refuses to start with a remote database and a weaker `sslmode`.
5. Make the backups on the VDS, so that they stay in the country too.

A request needs several queries, and each one travels between the two servers: choose the
AWS region with the lowest `ping` to the VDS. A single statement takes one trip (autocommit,
`app/db/pg.py`); only methods that change several things together open a transaction.

### Logs

| Log | Where |
|-----|-------|
| sign-ins with IP, fraud events, change log | tables in PostgreSQL, on the VDS |
| technical log of the API and Caddy (`docker compose logs`) | EC2, at most 50 MB per container |
| PostgreSQL's own log | the VDS |

Values of a query never appear in the technical log (`hide_parameters`). With
`TAYANCH_CODE_PROVIDER=console` one-time codes do appear there: use `telegram` on a server.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest                                      # in-memory store
DATABASE_URL=sqlite:///./test.db python -m pytest     # SQL store
```

| File | Covers |
|------|--------|
| `test_security.py` | sign-in, tokens, encryption, resume, one-time codes, quiz timing (T-1 ... T-17 of the thesis, table 3.3) |
| `test_fraud.py` | fraud rules, alerts, blocking (T-18 ... T-25) |
| `test_code_sender.py` | what goes to Telegram Gateway, failures stay in the log |
| `test_device_proof.py` | copied tokens, wrong clock, repeated requests, automatic block and its lifting |
| `test_attestation.py` | foreign signature, unlocked phone, forged, old and revoked certificates |
| `test_account.py` | tokens after sign-out and a new sign-in, closing an account, hiding and erasing its data |
| `test_test_end.py` | tests broken off: XP of the sitting only, resending, quitting, repeated breaches |
| `test_records.py` | profile numbers, badges, ranking, copied projects, sign-out, change log (T-26, T-27) |
| `test_arena.py` | the battle, forged and replayed frames, lost connections |
| `test_database_url.py` | a remote database only over checked TLS |
| `test_pg.py` | one statement without a transaction, no values in errors, dropped connections |
| `test_ai.py` | roadmaps and topic material, limits, fallback |
| `test_vacancies.py` | search, logos, applications |

Claude and GitHub are replaced by stand-ins, so the tests need no keys.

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

The candidate starts with 1180 XP (Strong Junior) and one pending mock-interview request.
Three more sample candidates are created too; they appear in the queue and the ranking.
There is no default administrator: set `TAYANCH_ADMIN_PHONE` and `TAYANCH_ADMIN_PASSWORD`.

## Endpoints (all under `/api/v1`)

All require a Bearer token except `/auth/*`, `/account-deletion/*` and the portal's login and logout.

Candidate app contract — identical paths to `ApiRoutes.kt`:

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/auth/public-key` | RSA public key for password sealing (Pillar 7) |
| POST | `/auth/register/code` | code sent to Telegram; proves the number before registration |
| POST | `/auth/register` · `/auth/login` · `/auth/refresh` | dual-token auth + rotation; RSA-OAEP decrypt + HIBP breach gate |
| POST | `/auth/logout` (portal: `/interviewer/logout`) | ends the session the token belongs to; both tokens die at once |
| POST | `/users/me/close` | closes the candidate's own account; needs the password |
| POST | `/account-deletion/request` · `/account-deletion/confirm` | the same without the app, by a 6-digit code (used by the portal's `/delete-account`) |
| POST | `/auth/password-reset/request` · `/auth/password-reset/confirm` | password reset by a 6-digit code sent to Telegram |
| GET | `/majors` · `/interests?page&major` | onboarding; Claude lists interests for a major that has none |
| POST | `/onboarding` | save profile (major dedup + sanitize) |
| GET | `/users/me` · `/leaderboard?scope=` | profile / rankings of real candidates (top 10 + own place) |
| GET | `/roadmap?interest` · `/content/{id}` | roadmap built by Claude + topic material, written on first open |
| POST | `/content/{id}/session` | focused seconds and distractions of one visit; shown in the own profile, earns no XP |
| POST | `/quiz/start?qid` | Returns the question and starts its timer on the server clock |
| GET | `/quiz/grade?qid&opts&input` | **Zero-Trust grading**, XP for the first attempt only |
| POST | `/quiz/end` | a test, deck or battle broken off: XP of this sitting cancelled, earlier XP stays; quitting only closes the rest |
| POST | `/quiz/report` | report a wrong question; the administrator reads it |
| GET | `/career/hub` | arena/mock/assignment status |
| POST | `/career/assignment/submit` · `/career/mock-interview/request` | capstone / interview gate |
| GET | `/career/mock-interview/session` | request status; Agora token once accepted |
| POST | `/arena/find` · WS `/arena/ws` | 1v1 battle: entry check, then the server-run match |
| GET | `/vacancies?q&category` · `/vacancies/{id}` · `/vacancies/{id}/logo` | job board, server-side search |
| POST | `/vacancies/apply` | apply; a copy of the encrypted resume is attached (409 without a resume) |
| POST · GET · DELETE | `/users/me/resume` (+ GET `/users/me/resume/info`) | PDF resume, stored AES-256-GCM encrypted |
| GET | `/users/me/logins` | own last 10 sign-ins (IP, device, time) |
| GET · POST | `/users/me/alerts` · `/users/me/alerts/{id}` | "was this you?" about a new device; asked only on a device used before |

Interviewer portal (web only):

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/interviewer/login` | phone+password (INTERVIEWER role) |
| GET | `/interviewer/requests` | live pending/accepted queue |
| POST | `/interviewer/requests/{id}/accept` · `/reject` | open room (issues Agora token) / reject |
| GET | `/interviewer/sessions/{id}` | candidate context + fresh Agora token |
| POST | `/interviewer/sessions/{id}/score` | submit score+notes (assigned-only) |
| GET | `/interviewer/sessions/{id}/resume` | candidate's resume, decrypted (assigned-only) |
| GET · POST | `/interviewer/vacancies` | list / create the employer's vacancies |
| PUT · DELETE | `/interviewer/vacancies/{id}` | edit / delete |
| PUT | `/interviewer/vacancies/{id}/logo` | company logo (re-encoded, max 256 px) |
| GET · POST | `/interviewer/applications` · `/{id}/accept` · `/{id}/reject` · `/{id}/resume` | applications to the employer's own vacancies |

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

The numbers are the ones in the code comments, here and in the Android app. The app's
README has the full table with both sides. Numbers 2, 5, 8, 12, 19, 20, 25 and
29 are app-only. Paths are relative to `app/`.

| # | Pillar | File |
|---|--------|------|
| 1 | Input sanitization (XSS, control characters, length); SQL only through bound parameters | `security/sanitizer.py`, `db/pg.py` |
| 3 | Zero-Trust grading, the answer key never leaves the server | `services/grading.py`, `services/learning.py` |
| 4 | Anti time-tampering: the question is revealed when the server's clock starts | `services/grading.py`, `routers/quiz.py` |
| 6 | Malicious-file defense: magic number, images redrawn, PDFs with active content refused | `security/images.py`, `routers/resume.py` |
| 7 | RSA-OAEP sealed passwords | `security/crypto_transit.py` |
| 9 | A test ended by leaving the app, a call...: closed atomically, written to the change log, counted once | `routers/quiz.py`, `db/store.py` (`close_test`) |
| 9 | Server-side state authority: XP, level, weekly XP, badges, ranking | `routers/profile.py`, `services/badges.py`, `db/store.py` |
| 10 | IDOR-safe identity (from the token) | `security/deps.py` |
| 11 | HSTS, CSP and other hardening headers; HTTPS by Caddy | `main.py`, `../deploy/Caddyfile` |
| 13 | HMAC request signing (anti-Postman) | `security/app_signature.py` |
| 14 | Argon2id password hashing | `security/passwords.py` |
| 15 | Single live session, checked on every request: sign-out, a new sign-in or closing the account kills both tokens at once | `security/deps.py`, `routers/auth.py` |
| 16 | Dual tokens, refresh rotation and reuse detection | `security/jwt_handler.py`, `routers/auth.py` |
| 26 | Tokens tied to a Keystore key of the phone: every request is signed; a copied token opens nothing and blocks the account until its owner resets the password (tokens of the web portal are not tied) | `security/device_proof.py`, `security/deps.py`, `security/fraud.py` |
| 27 | Only the original app signs in (Android Key Attestation): the secure hardware names the package, the certificate the APK was signed with and the state of the bootloader; a patched and re-signed copy, an emulator or an unlocked phone is refused. Off until `TAYANCH_APP_CERT_SHA256` is set | `security/attestation.py`, `routers/auth.py` |
| 28 | Closing an account: soft delete at once, personal data erased after 30 days. An account blocked by the administrator is refused, otherwise its owner could register anew | `routers/account.py`, `services/erasure.py`, `db/store.py` |
| 17 | Arena WebSocket: token before accept, origin, room, signed frames, replay protection | `routers/arena.py`, `services/battle.py`, `security/ws_security.py` |
| 18 | Token-bucket rate limiting | `security/rate_limit.py` |
| 21 | Password strength gate and leaked-password check (HIBP, k-anonymity) | `security/passwords.py`, `security/breach.py` |
| 22 | Two-layer PII encryption (AES-256-GCM + pgcrypto), blind index, encrypted resumes | `security/field_crypto.py`, `db/pg.py`, `routers/resume.py` |
| 22 | Reading time and distractions reported by the app: statistics only, no XP | `routers/roadmap.py` |
| 23 | Sign-in log (IP, device, time) and lockout after 5 failures | `security/audit.py` |
| 24 | One-time codes for registration and password reset through Telegram Gateway (`TAYANCH_CODE_PROVIDER=telegram` and its token; by default the code is only written to the server log): CSPRNG, stored as HMAC, 5 min, 5 guesses, 3 sends per 15 min, no enumeration; a reset ends the session | `security/otp.py`, `services/code_sender.py`, `routers/auth.py` |
| 30 | Fraud rules: new device, shared device or IP, password spraying, too fast answers, repeatedly broken tests, forked, renamed or copied GitHub project; a person decides, except for a stolen token (26) | `security/fraud.py`, `services/github.py`, `routers/admin_fraud.py`, `routers/security_alerts.py` |
| · | Role checks: candidate, interviewer, administrator; only the assigned interviewer scores | `security/deps.py`, `routers/interviewer.py` |
| · | Append-only change log of interview, application and account decisions | `security/audit.py`, `routers/admin_fraud.py` |
| · | Short-lived Agora tokens bound to one channel | `services/agora.py` |

Not security, but often looked for: Claude API in `services/ai.py` and
`services/learning.py`, major deduplication (Levenshtein) in `services/matching.py`.

## Toggling the HMAC gate (Pillar 13)

The app signs every request it sends to the server, but the check is off by default so
that Swagger UI and `curl` work during development. Switch it on to block them:

```bash
TAYANCH_REQUIRE_APP_SIGNATURE=true ./run.sh
```

Then every request (except the web portal, `/health` and the docs) must carry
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
