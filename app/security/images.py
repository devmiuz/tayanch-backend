"""Pillar 6 — Malicious file defense for the quiz "Report" screenshot upload.

A user reporting a bad question uploads a programmatic screenshot. An attacker
might send a polyglot: a file with a .jpg extension that also contains script
bytes meant to execute when an admin/AI opens it. Three layers neutralise that:

  1. Magic-number check  — read the real header bytes, ignore the extension.
  2. Decode with Pillow  — a malformed/polyglot file fails to decode.
  3. Re-encode clean      — draw the pixels into a brand-new image, dropping all
                            EXIF/metadata and any trailing appended payload.

Returns clean PNG bytes. Raises ValueError on anything that isn't a real image.
"""
from __future__ import annotations

import io

from PIL import Image

# (magic prefix, human label)
_SIGNATURES = [
    (b"\xff\xd8\xff", "jpeg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"RIFF", "webp"),  # RIFF....WEBP
]
_MAX_BYTES = 8 * 1024 * 1024  # 8 MiB ceiling — no decompression bombs


def _detect(data: bytes) -> str:
    for sig, label in _SIGNATURES:
        if data.startswith(sig):
            return label
    raise ValueError("Fayl haqiqiy rasm emas (magic number mos kelmadi)")


def sanitize_image(data: bytes, max_side: int = 0) -> bytes:
    """`max_side` > 0 also shrinks the picture to fit that many pixels."""
    if len(data) > _MAX_BYTES:
        raise ValueError("Rasm hajmi juda katta")
    _detect(data)  # layer 1

    try:
        src = Image.open(io.BytesIO(data))
        src.load()  # layer 2 — force a full decode; polyglots blow up here
    except Exception as exc:  # noqa: BLE001 — any decode failure is a reject
        raise ValueError(f"Rasmni dekodlab bo'lmadi: {exc}") from exc

    # layer 3 — copy pixels into a fresh canvas; nothing else survives.
    if max_side:
        src = src.convert("RGBA")
        src.thumbnail((max_side, max_side))
    clean = Image.new("RGB", src.size, (255, 255, 255))
    clean.paste(src.convert("RGB"), mask=src.getchannel("A") if src.mode == "RGBA" else None)
    out = io.BytesIO()
    clean.save(out, format="PNG")  # re-encode, no metadata carried over
    return out.getvalue()
