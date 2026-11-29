# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# backend/app/config/mosquitto_config.py
import logging
import os
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import verify_api_key  # noqa: E402
from common.files import atomic_write_text, prune_backups, reject_newlines  # noqa: E402

router = APIRouter(tags=["mosquitto_config"])
logger = logging.getLogger(__name__)

MOSQUITTO_CONF_PATH = os.getenv("MOSQUITTO_CONF_PATH", "/etc/mosquitto/mosquitto.conf")
BACKUP_DIR = os.getenv("MOSQUITTO_BACKUP_DIR", "/var/lib/mosquitto/mosquitto_backups")

os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
try:
    os.chmod(BACKUP_DIR, 0o700)
except OSError:
    pass

# Safe editable Mosquitto directives (forbids plugin, password_file, acl_file, include_dir, etc.)
ALLOWED_MOSQUITTO_DIRECTIVES = {
    "per_listener_settings",
    "allow_anonymous",
    "max_connections",
    "max_inflight_messages",
    "max_queued_messages",
    "max_packet_size",
    "message_size_limit",
    "persistent_client_expiration",
    "sys_interval",
    "log_dest",
    "log_type",
    "log_timestamp",
    "log_timestamp_format",
    "connection_messages",
    "persistence",
    "persistence_location",
    "persistence_file",
    "autosave_interval",
    "retain_available",
    "queue_qos0_messages",
    "allow_zero_length_clientid",
}

_BIND_ADDR_RE = re.compile(r"^[A-Za-z0-9.:_-]{0,128}$")


class Listener(BaseModel):
    port: int
    bind_address: Optional[str] = None
    per_listener_settings: Optional[bool] = False
    max_connections: Optional[int] = -1


class MosquittoConfig(BaseModel):
    config: Dict[str, Any]
    listeners: List[Listener] = []


DEFAULT_CONFIG = """# MQTT listener on port 1900
listener 1900
per_listener_settings false
allow_anonymous false

password_file /etc/mosquitto/mosquitto_passwd
plugin /usr/lib/mosquitto_dynamic_security.so
plugin_opt_config_file /var/lib/mosquitto/dynamic-security.json
log_dest file /var/log/mosquitto/mosquitto.log
log_type all
log_timestamp true
persistence true
persistence_location /var/lib/mosquitto/
persistence_file mosquitto.db
include_dir /etc/mosquitto/conf.d
"""


def parse_mosquitto_conf() -> Dict[str, Any]:
    config: Dict[str, Any] = {}
    listeners: List[Dict[str, Any]] = []
    current_listener: Optional[Dict[str, Any]] = None

    try:
        with open(MOSQUITTO_CONF_PATH, "r", encoding="utf-8") as f:
            lines = f.readlines()

        for raw_line in lines:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            if line.startswith("listener "):
                parts = line.split()
                if current_listener:
                    listeners.append(current_listener)
                current_listener = {
                    "port": int(parts[1]),
                    "bind_address": parts[2] if len(parts) > 2 else "",
                    "per_listener_settings": False,
                    "max_connections": -1,
                }
            elif current_listener and line.startswith(
                ("per_listener_settings ", "max_connections ")
            ):
                key, value = line.split(" ", 1)
                if key == "per_listener_settings":
                    current_listener[key] = value.lower() == "true"
                elif key == "max_connections":
                    current_listener[key] = int(value)
            elif " " in line:
                key, value = line.split(" ", 1)
                config[key] = value

        if current_listener:
            listeners.append(current_listener)

        return {"config": config, "listeners": listeners}
    except Exception as exc:
        logger.error("Error parsing mosquitto.conf: %s", exc)
        return {"config": {}, "listeners": []}


def validate_config_directives(config_data: Dict[str, Any]) -> Dict[str, str]:
    sanitized: Dict[str, str] = {}
    for raw_key, raw_val in config_data.items():
        key = reject_newlines(str(raw_key), "directive name").strip()
        if key in (
            "plugin",
            "plugin_opt_config_file",
            "password_file",
            "include_dir",
        ):
            # System-managed directives are re-emitted safely by generate_mosquitto_conf
            continue
        if key not in ALLOWED_MOSQUITTO_DIRECTIVES:
            raise ValueError(f"Directive '{key}' is not permitted via API")
        if isinstance(raw_val, bool):
            val = "true" if raw_val else "false"
        else:
            val = reject_newlines(str(raw_val), f"value for {key}").strip()
        sanitized[key] = val
    return sanitized


def generate_mosquitto_conf(
    config_data: Dict[str, Any], listeners: List[Dict[str, Any]]
) -> str:
    sanitized = validate_config_directives(config_data)
    lines = [
        "# Mosquitto Broker Configuration",
        "# Generated on " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "",
    ]

    for key, value in sanitized.items():
        lines.append(f"{key} {value}")

    lines.extend(
        [
            "",
            "# Managed security & bridge includes",
            "password_file /etc/mosquitto/mosquitto_passwd",
            "plugin /usr/lib/mosquitto_dynamic_security.so",
            "plugin_opt_config_file /var/lib/mosquitto/dynamic-security.json",
            "include_dir /etc/mosquitto/conf.d",
        ]
    )

    for listener in listeners:
        bind_addr = (listener.get("bind_address") or "").strip()
        lines.append("")
        lines.append(
            f"listener {listener['port']}{' ' + bind_addr if bind_addr else ''}"
        )
        if listener.get("per_listener_settings"):
            lines.append("per_listener_settings true")
        elif "per_listener_settings" in listener:
            lines.append("per_listener_settings false")

        max_conn = listener.get("max_connections", -1)
        if max_conn is not None and max_conn != -1:
            lines.append(f"max_connections {int(max_conn)}")

    lines.append("")
    return "\n".join(lines)


def validate_listeners(
    current_listeners: List[Dict[str, Any]], new_listeners: List[Dict[str, Any]]
) -> tuple[bool, str]:
    seen_ports: set[int] = set()
    for listener in new_listeners:
        port = listener.get("port")
        if not isinstance(port, int) or port < 1 or port > 65535:
            return False, f"Invalid listener port: {port}"
        if port in seen_ports:
            return False, f"Duplicate listener port {port} found in configuration"
        seen_ports.add(port)

        bind_addr = (listener.get("bind_address") or "").strip()
        if bind_addr and not _BIND_ADDR_RE.match(bind_addr):
            return False, f"Invalid bind_address for port {port}"

    return True, ""


def _backup_mosquitto_conf() -> None:
    if os.path.exists(MOSQUITTO_CONF_PATH):
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = os.path.join(BACKUP_DIR, f"mosquitto.conf.bak.{timestamp}")
        shutil.copy2(MOSQUITTO_CONF_PATH, backup_path)
        os.chmod(backup_path, 0o600)
        prune_backups(BACKUP_DIR, prefix="mosquitto.conf.bak.", keep=10)


@router.get("/mosquitto-config")
async def get_mosquitto_config(api_key: str = Depends(verify_api_key)):
    config_data = parse_mosquitto_conf()
    if not config_data["config"]:
        return {
            "success": False,
            "message": "Failed to parse Mosquitto configuration",
        }
    return {
        "success": True,
        "config": config_data["config"],
        "listeners": config_data["listeners"],
    }


@router.post("/mosquitto-config")
async def save_mosquitto_config(
    config: MosquittoConfig, api_key: str = Depends(verify_api_key)
):
    listeners_list = [
        {
            "port": listener.port,
            "bind_address": listener.bind_address or "",
            "per_listener_settings": listener.per_listener_settings,
            "max_connections": listener.max_connections,
        }
        for listener in config.listeners
    ]

    current_config = parse_mosquitto_conf()
    is_valid, error_message = validate_listeners(
        current_config.get("listeners", []), listeners_list
    )
    if not is_valid:
        return {"success": False, "message": error_message}

    try:
        new_config_content = generate_mosquitto_conf(config.config, listeners_list)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        _backup_mosquitto_conf()
        atomic_write_text(MOSQUITTO_CONF_PATH, new_config_content, mode=0o644)
        return {
            "success": True,
            "message": "Mosquitto configuration saved successfully",
            "need_restart": True,
        }
    except Exception as exc:
        logger.error("Error saving Mosquitto configuration: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to save Mosquitto configuration",
        )


@router.post("/reset-mosquitto-config")
async def reset_mosquitto_config(api_key: str = Depends(verify_api_key)):
    try:
        _backup_mosquitto_conf()
        atomic_write_text(MOSQUITTO_CONF_PATH, DEFAULT_CONFIG, mode=0o644)
        return {
            "success": True,
            "message": "Mosquitto configuration reset to default",
            "need_restart": True,
        }
    except Exception as exc:
        logger.error("Error resetting Mosquitto configuration: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to reset Mosquitto configuration",
        )


@router.post("/remove-mosquitto-listener")
async def remove_mosquitto_listener(
    listener_data: dict, api_key: str = Depends(verify_api_key)
):
    port = listener_data.get("port")
    if not port:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Listener port is required",
        )

    config_data = parse_mosquitto_conf()
    config_dict = config_data["config"]
    listeners_list = config_data["listeners"]

    found = False
    for i, listener in enumerate(listeners_list):
        if listener.get("port") == port:
            listeners_list.pop(i)
            found = True
            break

    if not found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Listener with port {port} not found in configuration",
        )

    try:
        new_config_content = generate_mosquitto_conf(config_dict, listeners_list)
        _backup_mosquitto_conf()
        atomic_write_text(MOSQUITTO_CONF_PATH, new_config_content, mode=0o644)
        return {
            "success": True,
            "message": f"Listener on port {port} removed from Mosquitto configuration",
            "need_restart": True,
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Error removing listener: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to remove listener from Mosquitto configuration",
        )
