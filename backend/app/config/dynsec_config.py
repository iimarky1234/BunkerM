# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# backend/app/config/dynsec_config.py
import copy
import json
import logging
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import verify_api_key  # noqa: E402
from common.files import atomic_write_json, prune_backups  # noqa: E402
from common.mosquitto import restart_mosquitto  # noqa: E402

router = APIRouter(tags=["dynsec_config"])
logger = logging.getLogger(__name__)

DYNSEC_JSON_PATH = os.getenv(
    "DYNSEC_JSON_PATH", "/var/lib/mosquitto/dynamic-security.json"
)
BACKUP_DIR = os.getenv("DYNSEC_BACKUP_DIR", "/var/lib/mosquitto/backups")

os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
try:
    os.chmod(BACKUP_DIR, 0o700)
except OSError:
    pass

# Default configuration (deny-by-default ACLs)
DEFAULT_CONFIG = {
    "defaultACLAccess": {
        "publishClientSend": False,
        "publishClientReceive": False,
        "subscribe": False,
        "unsubscribe": False,
    },
    "clients": [
        {
            "username": "bunker",
            "textname": "Dynsec admin user",
            "roles": [{"rolename": "admin"}],
            "password": "bZDAuypZzNug9z7yoB3vmEwGIx1COCRaN8m16bEbnAoVJxBYxz1x9fMR7cB7ToC2Kj+txYEq2bWrl1H3GtnRlg==",
            "salt": "MfMHo5wStiQVCpnt",
            "iterations": 101,
        }
    ],
    "groups": [],
    "roles": [
        {
            "rolename": "admin",
            "acls": [
                {
                    "acltype": "publishClientSend",
                    "topic": "$CONTROL/dynamic-security/#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "publishClientReceive",
                    "topic": "$CONTROL/dynamic-security/#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "publishClientReceive",
                    "topic": "$SYS/#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "publishClientReceive",
                    "topic": "#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "subscribePattern",
                    "topic": "#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "subscribePattern",
                    "topic": "$CONTROL/dynamic-security/#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "subscribePattern",
                    "topic": "$SYS/#",
                    "priority": 0,
                    "allow": True,
                },
                {
                    "acltype": "unsubscribePattern",
                    "topic": "#",
                    "priority": 0,
                    "allow": True,
                },
            ],
        }
    ],
}


def read_dynsec_json() -> Dict[str, Any]:
    try:
        with open(DYNSEC_JSON_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        logger.error("Error reading dynamic security JSON: %s", exc)
        return {}


def write_dynsec_json(data: Dict[str, Any]) -> bool:
    try:
        atomic_write_json(DYNSEC_JSON_PATH, data, mode=0o640)
        return True
    except Exception as exc:
        logger.error("Error writing dynamic security JSON: %s", exc)
        return False


def validate_dynsec_json(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError("Root JSON value must be an object")
    for key in ("defaultACLAccess", "clients", "groups", "roles"):
        if key not in data:
            raise ValueError(f"Missing required key: {key}")

    default_acl = data["defaultACLAccess"]
    if not isinstance(default_acl, dict):
        raise ValueError("'defaultACLAccess' must be an object")
    for field in (
        "publishClientSend",
        "publishClientReceive",
        "subscribe",
        "unsubscribe",
    ):
        if field not in default_acl:
            raise ValueError(f"Missing required field in defaultACLAccess: {field}")

    if not isinstance(data["clients"], list):
        raise ValueError("'clients' must be a list")
    if not isinstance(data["groups"], list):
        raise ValueError("'groups' must be a list")
    if not isinstance(data["roles"], list):
        raise ValueError("'roles' must be a list")

    return data


def merge_dynsec_configs(imported_config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Merge imported config while preserving the live 'bunker' admin client,
    'admin' role, and 'BunkerAI' system client.
    """
    BUNKERAI_USERNAME = "BunkerAI"
    merged_config = copy.deepcopy(DEFAULT_CONFIG)

    live_data = read_dynsec_json()
    live_clients = live_data.get("clients", []) if isinstance(live_data, dict) else []

    # Preserve existing live 'bunker' admin entry so password rotations aren't overwritten
    live_admin = next(
        (c for c in live_clients if c.get("username") == "bunker"),
        None,
    )
    admin_user = copy.deepcopy(live_admin) if live_admin else copy.deepcopy(DEFAULT_CONFIG["clients"][0])

    imported_bunkerai = next(
        (
            c
            for c in imported_config.get("clients", [])
            if c.get("username") == BUNKERAI_USERNAME
        ),
        None,
    )
    bunkerai_entry = imported_bunkerai or next(
        (c for c in live_clients if c.get("username") == BUNKERAI_USERNAME),
        None,
    )

    other_clients = [
        c
        for c in imported_config.get("clients", [])
        if c.get("username") not in ("bunker", BUNKERAI_USERNAME)
    ]

    merged_config["clients"] = (
        [admin_user]
        + ([bunkerai_entry] if bunkerai_entry else [])
        + other_clients
    )

    admin_role = copy.deepcopy(DEFAULT_CONFIG["roles"][0])
    non_admin_roles = [
        r for r in imported_config.get("roles", []) if r.get("rolename") != "admin"
    ]
    merged_config["roles"] = [admin_role] + non_admin_roles
    merged_config["groups"] = imported_config.get("groups", [])

    if isinstance(imported_config.get("defaultACLAccess"), dict):
        merged_config["defaultACLAccess"] = imported_config["defaultACLAccess"]

    return merged_config


def create_backup() -> str:
    try:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = os.path.join(
            BACKUP_DIR, f"dynamic-security.json.bak.{timestamp}"
        )
        if os.path.exists(DYNSEC_JSON_PATH):
            shutil.copy2(DYNSEC_JSON_PATH, backup_path)
            os.chmod(backup_path, 0o600)
            prune_backups(BACKUP_DIR, prefix="dynamic-security.json.bak.", keep=10)
            return backup_path
        return ""
    except Exception as exc:
        logger.error("Error creating backup: %s", exc)
        return ""


@router.get("/dynsec-json")
async def get_dynsec_json(api_key: str = Depends(verify_api_key)):
    data = read_dynsec_json()
    if not data:
        return {"success": False, "message": "Failed to read dynamic security JSON"}
    return {"success": True, "data": data}


@router.get("/export-dynsec-json")
async def export_dynsec_json(api_key: str = Depends(verify_api_key)):
    data = read_dynsec_json()
    if not data:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to read dynamic security JSON",
        )

    export_data = copy.deepcopy(data)
    if "clients" in export_data:
        export_data["clients"] = [
            c for c in export_data["clients"] if c.get("username") != "bunker"
        ]
    if "roles" in export_data:
        export_data["roles"] = [
            r for r in export_data["roles"] if r.get("rolename") != "admin"
        ]

    content = json.dumps(export_data, indent=4)
    filename = f"dynamic-security-export-{datetime.now().strftime('%Y%m%d%H%M%S')}.json"
    return Response(
        content=content,
        media_type="application/json",
        headers={
            "Content-Disposition": f"attachment; filename={filename}",
            "Content-Type": "application/json",
            "Content-Length": str(len(content)),
        },
    )


@router.post("/import-dynsec-json")
async def import_dynsec_json(
    file: UploadFile = File(...),
    api_key: str = Depends(verify_api_key),
):
    content = await file.read()
    try:
        imported_data = json.loads(content)
    except json.JSONDecodeError:
        return {"success": False, "message": "The uploaded file is not valid JSON"}

    try:
        imported_data = validate_dynsec_json(imported_data)
    except ValueError as exc:
        return {
            "success": False,
            "message": f"Invalid dynamic security JSON format: {exc}",
        }

    backup_path = create_backup()
    merged_config = merge_dynsec_configs(imported_data)

    if write_dynsec_json(merged_config):
        user_count = max(0, len(merged_config["clients"]) - 1)
        group_count = len(merged_config["groups"])
        role_count = max(0, len(merged_config["roles"]) - 1)
        return {
            "success": True,
            "message": "Successfully imported dynamic security configuration",
            "backup_path": backup_path,
            "stats": {"users": user_count, "groups": group_count, "roles": role_count},
            "need_restart": True,
        }
    return {
        "success": False,
        "message": "Failed to write dynamic security configuration",
    }


@router.post("/import-acl")
async def import_acl(
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    try:
        imported_data = await request.json()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body is not valid JSON",
        )

    try:
        imported_data = validate_dynsec_json(imported_data)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid ACL format: {exc}",
        )

    backup_path = create_backup()
    merged_config = merge_dynsec_configs(imported_data)

    if not write_dynsec_json(merged_config):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to write ACL configuration",
        )

    ok, msg = await restart_mosquitto()
    if not ok:
        logger.warning("Mosquitto restart after ACL import returned: %s", msg)

    user_count = max(0, len(merged_config["clients"]) - 1)
    group_count = len(merged_config["groups"])
    role_count = max(0, len(merged_config["roles"]) - 1)

    return {
        "success": True,
        "message": "ACL configuration imported. Broker restarted.",
        "backup_path": backup_path,
        "stats": {"clients": user_count, "groups": group_count, "roles": role_count},
    }


@router.post("/reset-dynsec-json")
async def reset_dynsec_json(api_key: str = Depends(verify_api_key)):
    backup_path = create_backup()
    # Preserve the live 'bunker' admin client hash across reset
    reset_cfg = merge_dynsec_configs(
        {
            "defaultACLAccess": DEFAULT_CONFIG["defaultACLAccess"],
            "clients": [],
            "groups": [],
            "roles": [],
        }
    )
    if write_dynsec_json(reset_cfg):
        return {
            "success": True,
            "message": "Successfully reset dynamic security configuration to default",
            "backup_path": backup_path,
            "need_restart": True,
        }
    return {
        "success": False,
        "message": "Failed to write default dynamic security configuration",
    }
