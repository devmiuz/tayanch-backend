"""Candidate resume (CV) upload and the candidate's own login history.

Pillar 22 — the PDF is validated, then encrypted with AES-256-GCM
(field_crypto.encrypt_file) before it reaches storage; the database only ever
holds ciphertext plus a SHA-256 fingerprint of the original. Decryption happens
in memory for the owner or for the interviewer assigned to the candidate's room
(routers/interviewer.py). Identity comes from the token, so there is no user id
in any path to tamper with (IDOR-safe).

Upload checks (defence against malicious files, cf. Pillar 6):
  * size ceiling (settings.resume_max_bytes),
  * magic number "%PDF-" — the extension and client content-type are ignored,
  * active PDF content (JavaScript, launch actions, embedded files) is refused.
"""
from __future__ import annotations

import hashlib
import re

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from fastapi.responses import Response

from app.config import settings
from app.db.store import Resume, User, store
from app.models.schemas import LoginEventDto, ResumeInfoDto, SimpleStatusResponse
from app.security.deps import require_candidate
from app.security.field_crypto import decrypt_file, encrypt_file

router = APIRouter(prefix="/api/v1/users/me", tags=["resume"])

_ACTIVE_PDF = (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/OpenAction")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _info(r: Resume) -> ResumeInfoDto:
    return ResumeInfoDto(filename=r.filename, content_type=r.content_type, size=r.size,
                         sha256=r.sha256, uploaded_at=r.uploaded_at.strftime("%Y-%m-%d %H:%M"))


@router.post("/resume", response_model=ResumeInfoDto)
async def upload_resume(file: UploadFile = File(...), user: User = Depends(require_candidate)) -> ResumeInfoDto:
    data = await file.read(settings.resume_max_bytes + 1)
    if len(data) > settings.resume_max_bytes:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Fayl hajmi 5 MB dan oshmasligi kerak")
    if not data.startswith(b"%PDF-"):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Faqat PDF formatidagi rezyume qabul qilinadi")
    if any(marker in data for marker in _ACTIVE_PDF):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "PDF faol kontent (skript yoki ichki fayl) saqlamasligi kerak")

    name = _SAFE_NAME.sub("_", (file.filename or "rezyume.pdf"))[-100:] or "rezyume.pdf"
    if not name.lower().endswith(".pdf"):
        name += ".pdf"
    resume = Resume(
        user_id=user.id, filename=name, content_type="application/pdf", size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        blob=encrypt_file(data, user.id),             # AES-256-GCM, AAD = owner id
    )
    store.put_resume(resume)
    return _info(resume)


@router.get("/resume")
def download_resume(user: User = Depends(require_candidate)) -> Response:
    resume = store.get_resume(user.id)
    if resume is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rezyume yuklanmagan")
    return Response(content=decrypt_file(resume.blob, user.id), media_type=resume.content_type, headers={
        "Content-Disposition": f'attachment; filename="{resume.filename}"',
        "Cache-Control": "no-store",
    })


@router.get("/resume/info", response_model=ResumeInfoDto)
def resume_info(user: User = Depends(require_candidate)) -> ResumeInfoDto:
    resume = store.get_resume(user.id)
    if resume is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rezyume yuklanmagan")
    return _info(resume)


@router.delete("/resume", response_model=SimpleStatusResponse)
def delete_resume(user: User = Depends(require_candidate)) -> SimpleStatusResponse:
    if not store.delete_resume(user.id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Rezyume yuklanmagan")
    return SimpleStatusResponse(status="DELETED", message="Rezyume o'chirildi")


@router.get("/logins", response_model=list[LoginEventDto])
def my_logins(user: User = Depends(require_candidate)) -> list[LoginEventDto]:
    """The candidate's last 10 sign-ins, so they can spot one that was not theirs."""
    return [LoginEventDto(ip=e.ip, channel=e.channel, success=e.success, user_agent=e.user_agent,
                          created_at=e.created_at.strftime("%Y-%m-%d %H:%M"))
            for e in store.login_events_for(user.id)]
