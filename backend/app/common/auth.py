"""Shared API key authentication and constant-time validation."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from threading import Lock
from typing import Optional

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

DEFAULT_API_KEY = "default_api_key_replace_in_production"
KEY_FILE_DEFAULT = "/nextjs/data/.api_key"

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
_cache_lock = Lock()
_cached_path: Optional[str] = None
_cached_mtime_ns: Optional[int] = None
_cached_key: str = ""


def _read_key_file(key_file: str) -> str:
    """Read and cache API key from disk keyed by (path, mtime_ns)."""
    global _cached_path, _cached_mtime_ns, _cached_key
    p = Path(key_file)
    try:
        st = p.stat()
    except OSError:
        return ""

    with _cache_lock:
        if _cached_path == key_file and _cached_mtime_ns == st.st_mtime_ns:
            return _cached_key
        try:
            value = p.read_text(encoding="utf-8").strip()
        except OSError:
            return ""
        _cached_path = key_file
        _cached_mtime_ns = st.st_mtime_ns
        _cached_key = value
        return value


def get_current_api_key() -> str:
    """Return active API key from persistent file or env var; empty string if unset/default."""
    key_file = os.getenv("API_KEY_FILE", KEY_FILE_DEFAULT)
    file_key = _read_key_file(key_file)
    if file_key and file_key != DEFAULT_API_KEY:
        return file_key

    for env_name in ("API_KEY", "BUNKERM_API_KEY"):
        env_key = os.getenv(env_name, "").strip()
        if env_key and env_key != DEFAULT_API_KEY:
            return env_key

    return ""


async def verify_api_key(
    api_key: Optional[str] = Security(_api_key_header),
) -> str:
    """FastAPI dependency enforcing constant-time X-API-Key verification."""
    expected = get_current_api_key()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )
    if not api_key or not secrets.compare_digest(api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing API key",
        )
    return api_key
