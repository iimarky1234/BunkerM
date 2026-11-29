"""Standardized configuration helpers for BunkerM Python services."""

from __future__ import annotations

import os
from typing import List


def get_mqtt_host() -> str:
    """Resolve MQTT broker host across standardized and legacy env vars."""
    for name in ("MQTT_BROKER", "MOSQUITTO_IP", "MQTT_HOST"):
        val = os.getenv(name, "").strip()
        if val:
            return val
    return "127.0.0.1"


def get_mqtt_port() -> int:
    """Resolve MQTT broker port across standardized and legacy env vars."""
    for name in ("MQTT_PORT", "MOSQUITTO_PORT"):
        val = os.getenv(name, "").strip()
        if val:
            try:
                port = int(val)
                if 1 <= port <= 65535:
                    return port
            except ValueError:
                pass
    return 1900


def get_mqtt_username() -> str:
    """Resolve MQTT admin username across standardized and legacy env vars."""
    for name in ("MQTT_USERNAME", "MOSQUITTO_ADMIN_USERNAME"):
        val = os.getenv(name, "").strip()
        if val:
            return val
    return "bunker"


def get_mqtt_password() -> str:
    """Resolve MQTT admin password across standardized and legacy env vars."""
    for name in ("MQTT_PASSWORD", "MOSQUITTO_ADMIN_PASSWORD"):
        val = os.getenv(name, "").strip()
        if val:
            return val
    return ""


def get_allowed_origins() -> List[str]:
    """Return explicit CORS origins; never wildcard '*' when credentials are used."""
    raw = os.getenv("ALLOWED_ORIGINS", "").strip()
    if raw and raw != "*":
        origins = [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]
        if origins:
            return origins
    frontend_url = os.getenv("FRONTEND_URL", "http://localhost:2000").strip()
    return [frontend_url] if frontend_url else ["http://localhost:2000"]


def is_production() -> bool:
    """Return True in production unless ENABLE_DOCS=true is explicitly set."""
    if os.getenv("ENABLE_DOCS", "").lower() == "true":
        return False
    env = os.getenv("ENV", os.getenv("NODE_ENV", "production")).lower()
    return env == "production"
