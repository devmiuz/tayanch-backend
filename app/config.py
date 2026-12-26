"""Central configuration. Values come from the environment (12-factor) with
dev-safe defaults so the project runs with zero setup."""
from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TAYANCH_", env_file=".env", extra="ignore")

    # JWT — Pillar 16 (dual-token: short access + rotating refresh)
    jwt_secret: str = "dev-only-secret-change-me"
    jwt_algorithm: str = "HS256"
    access_ttl_min: int = 15
    refresh_ttl_days: int = 7

    # Pillar 13 — HMAC request signing (block Postman/curl). Off by default so
    # the Android client (which has not added the header yet) keeps working.
    require_app_signature: bool = False
    app_hmac_secret: str = "shared-secret-baked-into-the-apk-ndk"

    # Pillar 27 — SHA-256 of the certificate the release APK is signed with; several are
    # separated by commas. Set: only the original app on an unmodified phone may sign in.
    app_cert_sha256: str = ""
    app_package: str = "uz.tayanch.app"

    # Pillar 18 — token-bucket rate limiting / anti-DDoS
    rate_capacity: int = 60          # burst size
    rate_refill_per_sec: float = 1.0  # sustained requests/sec per client

    # Pillar 23 — login audit log + brute-force lockout
    login_max_failures: int = 5       # failed attempts allowed per phone...
    login_lockout_min: int = 15       # ...within this many minutes
    trust_proxy_headers: bool = False  # read X-Forwarded-For only behind a trusted proxy

    # Pillar 30 — fraud detection (security/fraud.py)
    fraud_fast_answer_sec: float = 3.0   # a right answer quicker than this is suspicious...
    fraud_fast_answers: int = 5          # ...when this many come in a row
    fraud_device_accounts: int = 3       # accounts used on one phone within 30 days
    fraud_ip_accounts: int = 5           # accounts registered from one IP within a day
    fraud_ip_targets: int = 5            # accounts one IP fails to open within 15 minutes
    fraud_repo_overlap: float = 0.6      # share of equal source files that makes two projects copies
    fraud_repo_min_files: int = 3        # ...and at least this many of them
    fraud_exam_exits: int = 3            # tests broken off by leaving the app within 30 days

    github_token: str = ""               # optional: raises the GitHub API limit from 60 to 5000 an hour
    # The only account that sees fraud events. Created at start when both are set.
    admin_phone: str = ""
    admin_password: str = ""

    # Pillar 24 — one-time codes (password reset, registration)
    otp_ttl_min: int = 5              # code lifetime
    otp_max_attempts: int = 5         # guesses per code
    otp_max_sends: int = 3            # codes per number...
    otp_send_window_min: int = 15     # ...per this many minutes
    otp_max_sends_per_ip: int = 20    # same window; a campus Wi-Fi shares one address
    code_provider: str = "console"    # console | telegram
    telegram_gateway_token: str = ""

    # Resume upload (PDF, stored AES-256-GCM encrypted)
    resume_max_bytes: int = 5 * 1024 * 1024

    # Agora (1-to-1 mock interview video)
    agora_app_id: str = ""
    agora_app_certificate: str = ""
    agora_token_ttl_sec: int = 3600

    # Claude API — builds roadmaps, topic material and interests (services/ai.py)
    anthropic_api_key: str = ""       # empty + ai_enabled: the SDK looks for its own credentials
    ai_enabled: bool = False
    ai_model: str = "claude-opus-5-6"
    ai_timeout_sec: float = 60.0      # per attempt; one retry
    ai_daily_limit: int = 200         # billed calls per day

    # CORS — admin panel origin
    admin_origin: str = "http://localhost:5173"


settings = Settings()
