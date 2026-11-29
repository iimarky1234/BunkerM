# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# app/dynsec/password_import.py
import json
import logging
import os
import re
import secrets
import shutil
import string
import sys
from datetime import datetime
from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import verify_api_key  # noqa: E402
from common.files import atomic_write_json, prune_backups, safe_join  # noqa: E402
from common.mosquitto import restart_mosquitto as supervisor_restart_mosquitto  # noqa: E402

router = APIRouter(tags=["password_import"])
logger = logging.getLogger(__name__)

MOSQUITTO_PASSWD_PATH = os.getenv(
    "MOSQUITTO_PASSWD_PATH", "/etc/mosquitto/mosquitto_passwd"
)
DYNSEC_PATH = os.getenv("DYNSEC_PATH", "/var/lib/mosquitto/dynamic-security.json")
UPLOAD_DIR = "/tmp/mosquitto_uploads"
BACKUP_DIR = os.getenv("DYNSEC_BACKUP_DIR", "/var/lib/mosquitto/backups")

os.makedirs(UPLOAD_DIR, mode=0o700, exist_ok=True)
try:
    os.chmod(UPLOAD_DIR, 0o700)
except OSError:
    pass


def validate_mosquitto_passwd_file(file_path: str) -> tuple[bool, str, list[str]]:
    """Validate mosquitto_passwd format and extract usernames."""
    users: list[str] = []
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        if not lines:
            return False, "File is empty", []

        valid_pattern = re.compile(r"^[A-Za-z0-9._-]+:\$\d+\$[^:\s]+$")
        for i, line in enumerate(lines):
            stripped = line.strip()
            if not stripped:
                continue
            if not valid_pattern.match(stripped):
                return False, f"Invalid format at line {i + 1}", []
            users.append(stripped.split(":", 1)[0])

        return True, f"Valid mosquitto_passwd file with {len(users)} users", users
    except Exception as exc:
        logger.error("Error validating mosquitto_passwd file: %s", exc)
        return False, "Error reading password file", []


def generate_random_salt(length: int = 16) -> str:
    """Generate a cryptographically secure random salt."""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def update_dynsec_with_passwd_users(usernames: List[str]) -> tuple[bool, str, int]:
    """Update dynamic-security.json file with users from mosquitto_passwd."""
    try:
        if not os.path.exists(DYNSEC_PATH):
            return False, f"Dynamic security file not found at {DYNSEC_PATH}", 0

        with open(DYNSEC_PATH, "r", encoding="utf-8") as f:
            dynsec_data = json.load(f)

        current_clients = dynsec_data.setdefault("clients", [])
        current_usernames = {client.get("username") for client in current_clients}
        added_users: list[str] = []

        for username in usernames:
            if username not in current_usernames:
                current_clients.append(
                    {
                        "username": username,
                        "roles": [],
                        "salt": generate_random_salt(),
                        "iterations": 100000,
                    }
                )
                current_usernames.add(username)
                added_users.append(username)

        if added_users:
            os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_path = os.path.join(
                BACKUP_DIR, f"dynamic-security.json.bak.{timestamp}"
            )
            shutil.copy2(DYNSEC_PATH, backup_path)
            os.chmod(backup_path, 0o600)
            prune_backups(BACKUP_DIR, prefix="dynamic-security.json.bak.", keep=10)

            atomic_write_json(DYNSEC_PATH, dynsec_data, mode=0o640)
            logger.info("Updated dynamic security with %d users", len(added_users))
            return True, f"Added {len(added_users)} users to dynamic security", len(added_users)

        return True, "No new users to add to dynamic security", 0
    except Exception as exc:
        logger.error("Error updating dynamic security with passwd users: %s", exc)
        return False, "Error updating dynamic security", 0


@router.post("/import-password-file")
async def import_password_file(
    file: UploadFile = File(...),
    api_key: str = Depends(verify_api_key),
):
    """Import a mosquitto_passwd file and update dynamic security."""
    clean_name = os.path.basename(file.filename or "passwd")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    try:
        temp_file_path = str(safe_join(UPLOAD_DIR, f"{timestamp}_{clean_name}"))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    try:
        content = await file.read()
        with open(temp_file_path, "wb") as f:
            f.write(content)
        os.chmod(temp_file_path, 0o600)

        is_valid, message, users = validate_mosquitto_passwd_file(temp_file_path)
        if not is_valid:
            return {
                "success": False,
                "message": message,
                "results": {
                    "total": 0,
                    "imported": 0,
                    "skipped": 0,
                    "failed": 0,
                    "details": [],
                },
            }

        if os.path.exists(MOSQUITTO_PASSWD_PATH):
            os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
            backup_path = os.path.join(BACKUP_DIR, f"mosquitto_passwd.bak.{timestamp}")
            shutil.copy2(MOSQUITTO_PASSWD_PATH, backup_path)
            os.chmod(backup_path, 0o600)
            prune_backups(BACKUP_DIR, prefix="mosquitto_passwd.bak.", keep=10)

        shutil.copy2(temp_file_path, MOSQUITTO_PASSWD_PATH)
        os.chmod(MOSQUITTO_PASSWD_PATH, 0o640)

        dynsec_success, dynsec_message, dynsec_count = update_dynsec_with_passwd_users(users)

        details = [
            {"username": u, "status": "SUCCESS", "message": "User imported successfully"}
            for u in users
        ]
        result_message = f"Successfully imported password file with {len(users)} users"
        if dynsec_success and dynsec_count > 0:
            result_message += f" and added {dynsec_count} users to dynamic security"
        elif not dynsec_success:
            result_message += f" but failed to update dynamic security: {dynsec_message}"

        return {
            "success": True,
            "message": result_message,
            "results": {
                "total": len(users),
                "imported": len(users),
                "skipped": 0,
                "failed": 0,
                "details": details,
                "dynsec_updated": dynsec_success,
                "dynsec_added": dynsec_count,
            },
        }
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Error importing password file: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to import password file",
        )
    finally:
        if os.path.exists(temp_file_path):
            try:
                os.remove(temp_file_path)
            except OSError:
                pass


@router.post("/sync-passwd-to-dynsec")
async def sync_passwd_to_dynsec(api_key: str = Depends(verify_api_key)):
    """Sync all users from mosquitto_passwd file to dynamic security."""
    try:
        if not os.path.exists(MOSQUITTO_PASSWD_PATH):
            return {"success": False, "message": "Password file not found"}

        users: list[str] = []
        with open(MOSQUITTO_PASSWD_PATH, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if stripped and ":" in stripped:
                    users.append(stripped.split(":", 1)[0])

        if not users:
            return {"success": True, "message": "No users found in password file to sync"}

        success, message, count = update_dynsec_with_passwd_users(users)
        if success:
            return {
                "success": True,
                "message": message,
                "count": count,
                "users": users[:10] + (["..."] if len(users) > 10 else []),
            }
        return {"success": False, "message": message}
    except Exception as exc:
        logger.error("Error syncing passwd to dynsec: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to sync password file to dynamic security",
        )


@router.post("/restart-mosquitto")
async def restart_mosquitto(api_key: str = Depends(verify_api_key)):
    """Restart the Mosquitto broker service via supervisord."""
    ok, msg = await supervisor_restart_mosquitto()
    return {"success": ok, "message": msg}


@router.get("/password-file-status")
async def check_password_file_status(api_key: str = Depends(verify_api_key)):
    """Check if the password file exists and get basic stats."""
    try:
        if not os.path.exists(MOSQUITTO_PASSWD_PATH):
            return {"exists": False, "message": "Password file does not exist"}

        file_stats = os.stat(MOSQUITTO_PASSWD_PATH)
        user_count = 0
        with open(MOSQUITTO_PASSWD_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    user_count += 1

        return {
            "exists": True,
            "size_bytes": file_stats.st_size,
            "modified": datetime.fromtimestamp(file_stats.st_mtime).isoformat(),
            "user_count": user_count,
        }
    except Exception as exc:
        logger.error("Error checking password file status: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to check password file status",
        )
