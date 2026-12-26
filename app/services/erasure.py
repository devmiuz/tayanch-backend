"""Pillar 28 — closing an account.

An account is closed in two steps. At once: the row is marked as deleted, the tokens
stop working, the phone number is free again and nobody sees the person or their
applications any more. After KEEP_DAYS: the personal data is destroyed and an empty
row remains, so that the change log still points somewhere. Google Play does not accept
the first step alone: it asks for the data itself to be deleted.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

from starlette.concurrency import run_in_threadpool

from app.db.store import AuditEntry, store
from app.security import audit

log = logging.getLogger("tayanch.erasure")

KEEP_DAYS = 30        # the app (close_account_later) and the web page promise this number to the user
_EVERY_SEC = 6 * 3600


def erase_due(now: Optional[datetime] = None) -> int:
    """Safe to run twice or on several servers at the same time."""
    now = now or datetime.now(timezone.utc)
    due = store.accounts_to_erase(now - timedelta(days=KEEP_DAYS))
    for user_id in due:
        store.erase_account(user_id, now)
        store.add_audit(AuditEntry(actor_id=audit.SYSTEM, action="ACCOUNT_ERASE", target=user_id, subject_id=user_id,
                                   old="CLOSED", new="ERASED", ip=""))
    return len(due)


async def run_forever() -> None:
    while True:
        try:
            await run_in_threadpool(erase_due)
        except Exception:                      # the database may be away; the next round tries again
            log.exception("could not erase closed accounts")
        await asyncio.sleep(_EVERY_SEC)
