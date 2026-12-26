"""Looks a repository up in the GitHub API, to recognise copies of it.

Three traces survive when somebody hands in another person's work:
  * a fork keeps a link to the repository it was made from;
  * a renamed or moved repository keeps its numeric id (GitHub redirects the old name);
  * a copy pushed as a new repository keeps the files, and git names every file by the
    hash of its content, so equal files have equal hashes under any name.

Only public data is read. Without TAYANCH_GITHUB_TOKEN GitHub allows 60 requests an
hour (two per submission), with one 5000. The host is fixed and `repo` has passed the
pattern in security/fraud.py, so no other address can be reached through it.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import List, Optional

from app.config import settings

_API = "https://api.github.com/repos/"
_TIMEOUT_SEC = 4
_SOURCE = (".kt", ".java", ".py", ".js", ".jsx", ".ts", ".tsx", ".vue", ".go", ".rs", ".cs", ".php", ".rb",
           ".swift", ".dart", ".c", ".h", ".cpp", ".hpp", ".scala", ".html", ".css", ".scss", ".sql", ".ipynb")
_NOT_OWN = ("node_modules/", "vendor/", "build/", "dist/", "venv/", ".min.")
_MIN_FILE_BYTES = 200              # an empty __init__.py is the same everywhere
_MAX_FILES = 2000


class NotFound(Exception):
    """No such repository, or it is private."""


class Unavailable(Exception):
    """GitHub did not answer or the hourly limit is used up: try again later."""


@dataclass
class RepoInfo:
    root_id: int                   # the repository itself, or the first one of its fork chain
    forked_from: str               # "" when it is not a fork
    files: List[str]               # hashes of its source files


def _get(path: str) -> Optional[dict]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "tayanch-backend"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(_API + path, headers=headers), timeout=_TIMEOUT_SEC) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 451):
            raise NotFound(path) from exc
        if exc.code == 409:        # a repository without a single commit
            return None
        raise Unavailable(f"HTTP {exc.code}") from exc
    except (OSError, ValueError) as exc:
        raise Unavailable(str(exc)) from exc


def _is_source(entry: dict) -> bool:
    path = entry["path"].lower()
    return (entry["type"] == "blob" and entry.get("size", 0) >= _MIN_FILE_BYTES
            and path.endswith(_SOURCE) and not any(part in path for part in _NOT_OWN))


def inspect(repo: str) -> RepoInfo:
    """`repo` is "owner/name"."""
    data = _get(repo) or {}
    source = data.get("source") if data.get("fork") else None
    tree = _get(f"{repo}/git/trees/{urllib.parse.quote(data['default_branch'], safe='')}?recursive=1") or {}
    files = sorted({e["sha"][:16] for e in tree.get("tree", []) if _is_source(e)})
    return RepoInfo(root_id=(source or data)["id"], forked_from=source["full_name"] if source else "",
                    files=files[:_MAX_FILES])
