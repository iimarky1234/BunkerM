"""Safe file I/O, path containment, identifier validation, and backup pruning."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

_IDENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def atomic_write_text(path: str | Path, content: str, mode: int = 0o644) -> None:
    """Atomically write UTF-8 text via temp file in target directory + os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_json(path: str | Path, data: Any, mode: int = 0o600) -> None:
    """Atomically serialize JSON to disk with restrictive permissions."""
    atomic_write_text(path, json.dumps(data, indent=2), mode=mode)


def safe_join(base_dir: str | Path, filename: str) -> Path:
    """Join filename under base_dir, rejecting path traversal or absolute overrides."""
    if not filename or "\x00" in filename:
        raise ValueError("Invalid filename")
    clean_name = os.path.basename(filename)
    if clean_name != filename or clean_name in (".", ".."):
        raise ValueError("Path traversal detected in filename")
    base = Path(base_dir).resolve()
    resolved = (base / clean_name).resolve()
    if not resolved.is_relative_to(base):
        raise ValueError("Resolved path escapes base directory")
    return resolved


def validate_identifier(value: str, field_name: str = "identifier", max_len: int = 64) -> str:
    """Validate usernames, role/group/bridge/client IDs against CLI injection and traversal."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}")
    trimmed = value.strip()
    if (
        not trimmed
        or len(trimmed) > max_len
        or trimmed.startswith("-")
        or ".." in trimmed
        or "/" in trimmed
        or "\\" in trimmed
        or not _IDENT_RE.match(trimmed)
    ):
        raise ValueError(
            f"Invalid {field_name}: must be 1-{max_len} alphanumeric, '.', '_', or '-' chars and not start with '-'"
        )
    return trimmed


def reject_newlines(value: str, field_name: str = "value") -> str:
    """Reject CR, LF, and NUL bytes to prevent config directive injection."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Invalid {field_name}: newline or NUL character not permitted")
    return value


def prune_backups(backup_dir: str | Path, prefix: str = "", keep: int = 10) -> None:
    """Keep only the newest `keep` backup files matching prefix."""
    d = Path(backup_dir)
    if not d.is_dir():
        return
    files = sorted(
        (p for p in d.iterdir() if p.is_file() and (not prefix or p.name.startswith(prefix))),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stale in files[keep:]:
        try:
            stale.unlink()
        except OSError:
            pass
