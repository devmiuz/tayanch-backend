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

    # Pillar 18 — token-bucket rate limiting / anti-DDoS
    rate_capacity: int = 60          # burst size
    rate_refill_per_sec: float = 1.0  # sustained requests/sec per client

    # Pillar 23 — login audit log + brute-force lockout
    login_max_failures: int = 5       # failed attempts allowed per phone...
    login_lockout_min: int = 15       # ...within this many minutes
    trust_proxy_headers: bool = False  # read X-Forwarded-For only behind a trusted proxy

    # Pillar 24 — password reset by SMS one-time code
    otp_ttl_min: int = 5              # code lifetime
    otp_max_attempts: int = 5         # guesses per code
    otp_max_sends: int = 3            # codes per number...
    otp_send_window_min: int = 15     # ...per this many minutes
    sms_provider: str = "console"     # console | eskiz
    eskiz_email: str = ""
    eskiz_password: str = ""
    eskiz_from: str = "4546"

    # Resume upload (PDF, stored AES-256-GCM encrypted)
    resume_max_bytes: int = 5 * 1024 * 1024

    # Agora (1-to-1 mock interview video)
    agora_app_id: str = ""
    agora_app_certificate: str = ""
    agora_token_ttl_sec: int = 3600

    # CORS — admin panel origin
    admin_origin: str = "http://localhost:5173"


settings = Settings()
