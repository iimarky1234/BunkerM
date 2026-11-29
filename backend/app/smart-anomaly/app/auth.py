"""API key verification for smart-anomaly (supports shared common package + standalone mode)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Optional

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader

DEFAULT_API_KEY = "default_api_key_replace_in_production"
KEY_FILE_DEFAULT = "/nextjs/data/.api_key"
_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def get_active_api_key() -> str:
    key_file = Path(os.getenv("API_KEY_FILE", KEY_FILE_DEFAULT))
    try:
        if key_file.is_file():
            val = key_file.read_text(encoding="utf-8").strip()
            if val and val != DEFAULT_API_KEY:
                return val
    except OSError:
        pass

    for env_name in ("BUNKERM_API_KEY", "API_KEY"):
        val = os.getenv(env_name, "").strip()
        if val and val != DEFAULT_API_KEY:
            return val
    return ""


async def verify_api_key(
    api_key: Optional[str] = Security(_api_key_header),
) -> str:
    expected = get_active_api_key()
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
