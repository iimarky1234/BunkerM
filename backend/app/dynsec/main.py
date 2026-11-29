# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# app/dynsec/main.py
import asyncio
import logging
import os
import sys
from datetime import datetime
from enum import Enum
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, Security, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
import uvicorn

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import verify_api_key  # noqa: E402
from common.config import (  # noqa: E402
    get_allowed_origins,
    get_mqtt_host,
    get_mqtt_password,
    get_mqtt_port,
    get_mqtt_username,
    is_production,
)
from common.files import reject_newlines, validate_identifier  # noqa: E402
from password_import import router as password_import_router  # noqa: E402

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
_log_dir = Path(os.getenv("API_LOG_DIR", "/var/log/api"))
try:
    _log_dir.mkdir(parents=True, exist_ok=True)
    _log_path = _log_dir / "dynsec_api_activity.log"
    logger.addHandler(
        RotatingFileHandler(str(_log_path), maxBytes=10_000_000, backupCount=5)
    )
except OSError:
    pass

ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]

_VALID_ACL_TYPES = {
    "publishClientSend",
    "publishClientReceive",
    "subscribeLiteral",
    "subscribePattern",
    "unsubscribeLiteral",
    "unsubscribePattern",
}


def _build_dynsec_base_command() -> List[str]:
    return [
        "mosquitto_ctrl",
        "-h",
        get_mqtt_host(),
        "-p",
        str(get_mqtt_port()),
        "-u",
        get_mqtt_username(),
        "-P",
        get_mqtt_password(),
        "dynsec",
    ]


def _redact_command(cmd: List[str]) -> str:
    redacted: List[str] = []
    skip_next = False
    for idx, token in enumerate(cmd):
        if skip_next:
            redacted.append("***")
            skip_next = False
            continue
        if token == "-P":
            redacted.append(token)
            skip_next = True
            continue
        if token == "setClientPassword" and idx + 2 < len(cmd):
            redacted.append(token)
            redacted.append(cmd[idx + 1])
            redacted.append("***")
            # skip password two steps ahead via manual slice
            return " ".join(redacted)
        redacted.append(token)
    return " ".join(redacted)


def _validate_ident(value: str, field: str) -> str:
    try:
        return validate_identifier(value, field)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


def _validate_topic(topic: str) -> str:
    try:
        cleaned = reject_newlines(topic, "topic").strip()
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if not cleaned or cleaned.startswith("-"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Topic must be non-empty and must not start with '-'",
        )
    return cleaned


app = FastAPI(
    title="Mosquitto Management API",
    version="1.0.0",
    docs_url=None if is_production() else "/docs",
    openapi_url=None if is_production() else "/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if "*" not in ALLOWED_HOSTS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

app.include_router(password_import_router, prefix="/api/v1")


async def log_request(request: Request) -> None:
    client_host = request.client.host if request.client else "unknown"
    logger.info(
        "Request: %s %s Client: %s Time: %s",
        request.method,
        request.url.path,
        client_host,
        datetime.now().isoformat(),
    )


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


class ClientCreate(BaseModel):
    username: str
    password: str


class ClientResponse(BaseModel):
    username: str
    message: str
    success: bool


class RoleCreate(BaseModel):
    name: str
    textname: Optional[str] = None
    acls: Optional[List[Dict[str, Any]]] = None
    nonce: Optional[str] = None
    timestamp: Optional[int] = None


class GroupCreate(BaseModel):
    name: str
    textname: Optional[str] = None
    roles: Optional[List[str]] = None


class RoleAssignment(BaseModel):
    role_name: str
    priority: Optional[int] = 1


class ACLType(str, Enum):
    PUBLISH_SEND = "publishClientSend"
    PUBLISH_RECV = "publishClientReceive"
    SUBSCRIBE_LITERAL = "subscribeLiteral"
    SUBSCRIBE_PATTERN = "subscribePattern"
    UNSUBSCRIBE_LITERAL = "unsubscribeLiteral"
    UNSUBSCRIBE_PATTERN = "unsubscribePattern"


class Permission(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class ACLRequest(BaseModel):
    topic: str = Field(..., description="MQTT topic")
    aclType: str = Field(..., description="ACL type")
    permission: str = Field(..., description="Permission (allow or deny)")


async def execute_mosquitto_command(
    command: list[str], input_data: Optional[str] = None, timeout: int = 15
) -> tuple[bool, str]:
    try:
        full_command = _build_dynsec_base_command() + command
        logger.debug("Executing command: %s", _redact_command(full_command))
        proc = await asyncio.create_subprocess_exec(
            *full_command,
            stdin=asyncio.subprocess.PIPE if input_data is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdin_bytes = input_data.encode("utf-8") if input_data is not None else None
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=stdin_bytes), timeout=timeout
        )
        out_str = stdout.decode("utf-8", errors="replace").strip()
        err_str = stderr.decode("utf-8", errors="replace").strip()
        if proc.returncode == 0:
            return True, out_str
        logger.error("mosquitto_ctrl failed (%s): %s", proc.returncode, err_str)
        return False, err_str or "Command failed"
    except asyncio.TimeoutError:
        logger.error("mosquitto_ctrl timed out after %ss", timeout)
        return False, "Broker command timed out"
    except Exception as exc:
        logger.error("Error executing mosquitto_ctrl: %s", exc)
        return False, "Internal command execution error"


@app.post("/api/v1/clients", response_model=ClientResponse)
async def create_client(
    client: ClientCreate,
    request: Request,
    nonce: Optional[str] = None,
    timestamp: Optional[int] = None,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    username = _validate_ident(client.username, "username")
    try:
        password = reject_newlines(client.password, "password")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if not password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Password is required"
        )

    logger.info("Creating new client with username: %s", username)
    try:
        success, result = await execute_mosquitto_command(["createClient", username])
        if not success:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Error creating client: {result}",
            )

        success, result = await execute_mosquitto_command(
            ["setClientPassword", username, password]
        )
        if not success:
            await execute_mosquitto_command(["deleteClient", username])
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Error setting password: {result}",
            )

        return ClientResponse(
            username=username,
            message="Client created and password set successfully",
            success=True,
        )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Unexpected error creating client %s: %s", username, exc)
        try:
            await execute_mosquitto_command(["deleteClient", username])
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )


@app.get("/api/v1/clients")
async def list_clients(
    request: Request,
    nonce: Optional[str] = None,
    timestamp: Optional[int] = None,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    try:
        success, result = await execute_mosquitto_command(["listClients"])
        if not success:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
        return {"clients": result}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Unexpected error listing clients: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )


def _parse_name_priority(text: str) -> tuple[str, str]:
    if "(" in text and ")" in text:
        name_part, rest = text.split("(", 1)
        prio = rest.split(")", 1)[0].replace("priority:", "").strip()
        return name_part.strip(), prio
    return text.strip(), "0"


@app.get("/api/v1/clients/{username}")
async def get_client(
    username: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    username = _validate_ident(username, "username")
    try:
        success, result = await execute_mosquitto_command(["getClient", username])
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Client {username} not found",
            )

        client_info: Dict[str, Any] = {
            "username": "",
            "clientid": "",
            "disabled": False,
            "roles": [],
            "groups": [],
        }
        section: Optional[str] = None
        for raw_line in result.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("Username:"):
                client_info["username"] = line.split("Username:", 1)[1].strip()
                section = None
            elif line.startswith("Clientid:"):
                client_info["clientid"] = line.split("Clientid:", 1)[1].strip()
                section = None
            elif line.startswith("Disabled:"):
                client_info["disabled"] = (
                    line.split("Disabled:", 1)[1].strip().lower() == "true"
                )
                section = None
            elif line.startswith("Roles:"):
                section = "roles"
                entry = line.split("Roles:", 1)[1].strip()
                if entry:
                    name, prio = _parse_name_priority(entry)
                    if name:
                        client_info["roles"].append({"name": name, "priority": prio})
            elif line.startswith("Groups:"):
                section = "groups"
                entry = line.split("Groups:", 1)[1].strip()
                if entry:
                    name, prio = _parse_name_priority(entry)
                    if name:
                        client_info["groups"].append({"name": name, "priority": prio})
            elif "priority:" in line and section in ("roles", "groups"):
                name, prio = _parse_name_priority(line)
                if name:
                    client_info[section].append({"name": name, "priority": prio})

        return {"client": client_info}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Unexpected error getting client %s: %s", username, exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )


@app.put("/api/v1/clients/{username}/enable")
async def enable_client(
    username: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    username = _validate_ident(username, "username")
    success, result = await execute_mosquitto_command(["enableClient", username])
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Client {username} enabled successfully"}


@app.put("/api/v1/clients/{username}/disable")
async def disable_client(
    username: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    username = _validate_ident(username, "username")
    success, result = await execute_mosquitto_command(["disableClient", username])
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Client {username} disabled successfully"}


@app.delete("/api/v1/clients/{username}")
async def remove_client(
    username: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    username = _validate_ident(username, "username")
    if username == "BunkerAI":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="The BunkerAI system client cannot be removed.",
        )
    await log_request(request)
    success, result = await execute_mosquitto_command(["deleteClient", username])
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Client {username} removed successfully"}


@app.post("/api/v1/roles")
async def create_role(
    role: RoleCreate,
    request: Request,
    nonce: Optional[str] = None,
    timestamp: Optional[int] = None,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    role_name = _validate_ident(role.name, "role name")
    success, result = await execute_mosquitto_command(["createRole", role_name])
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Role {role_name} created successfully"}


@app.get("/api/v1/roles")
async def list_roles(
    request: Request,
    nonce: Optional[str] = None,
    timestamp: Optional[int] = None,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    try:
        success, result = await execute_mosquitto_command(["listRoles"])
        if not success:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
        return {"roles": result}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Unexpected error listing roles: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )


@app.get("/api/v1/roles/{role_name}")
async def get_role(
    role_name: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    role_name = _validate_ident(role_name, "role_name")
    success, result = await execute_mosquitto_command(["getRole", role_name])
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Role {role_name} not found",
        )

    acls = []
    for raw_line in result.splitlines():
        line = raw_line.strip()
        if "ACLs:" in line or any(t in line for t in _VALID_ACL_TYPES):
            acl_info = line.split("ACLs:", 1)[1].strip() if "ACLs:" in line else line
            parts = [p.strip() for p in acl_info.split(":", 2)]
            if len(parts) >= 3:
                acl_type = parts[0]
                permission = parts[1]
                topic_and_priority = parts[2]
                topic = topic_and_priority.split("(", 1)[0].strip()
                priority = 0
                if "(priority:" in topic_and_priority:
                    prio_raw = (
                        topic_and_priority.split("priority:", 1)[1]
                        .split(")", 1)[0]
                        .strip()
                    )
                    try:
                        priority = int(prio_raw)
                    except ValueError:
                        priority = 0
                acls.append(
                    {
                        "topic": topic,
                        "aclType": acl_type,
                        "permission": permission,
                        "priority": priority,
                    }
                )
    return {"role": role_name, "acls": acls}


@app.post("/api/v1/clients/{username}/roles")
async def add_client_role(
    username: str,
    role: RoleAssignment,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    username = _validate_ident(username, "username")
    role_name = _validate_ident(role.role_name, "role_name")
    priority = str(role.priority if role.priority is not None else 1)
    success, result = await execute_mosquitto_command(
        ["addClientRole", username, role_name, priority]
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Role {role_name} assigned to client {username}"}


@app.delete("/api/v1/clients/{username}/roles/{role_name}")
async def remove_client_role(
    username: str,
    role_name: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    username = _validate_ident(username, "username")
    role_name = _validate_ident(role_name, "role_name")
    success, result = await execute_mosquitto_command(
        ["removeClientRole", username, role_name]
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Role {role_name} removed from client {username}"}


@app.post("/api/v1/groups/{group_name}/roles")
async def add_group_role(
    group_name: str,
    role: RoleAssignment,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group_name, "group_name")
    role_name = _validate_ident(role.role_name, "role_name")
    cmd = ["addGroupRole", group_name, role_name]
    if role.priority is not None:
        cmd.append(str(role.priority))
    success, result = await execute_mosquitto_command(cmd)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Role {role_name} assigned to group {group_name}"}


@app.delete("/api/v1/groups/{group_name}/roles/{role_name}")
async def remove_group_role(
    group_name: str,
    role_name: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group_name, "group_name")
    role_name = _validate_ident(role_name, "role_name")
    success, result = await execute_mosquitto_command(
        ["removeGroupRole", group_name, role_name]
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Role {role_name} removed from group {group_name}"}


@app.post("/api/v1/groups")
async def create_group(
    group: GroupCreate,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group.name, "group name")
    success, result = await execute_mosquitto_command(["createGroup", group_name])
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Group {group_name} created successfully"}


@app.get("/api/v1/groups")
async def list_groups(
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    try:
        success, result = await execute_mosquitto_command(["listGroups"])
        if not success:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
        return {"groups": result}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Unexpected error listing groups: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )


@app.get("/api/v1/groups/{group_name}")
async def get_group(
    group_name: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group_name, "group_name")
    success, result = await execute_mosquitto_command(["getGroup", group_name])
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Group {group_name} not found",
        )

    group_info: Dict[str, Any] = {"name": "", "roles": [], "clients": []}
    section: Optional[str] = None
    for raw_line in result.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("Groupname:"):
            group_info["name"] = line.split("Groupname:", 1)[1].strip()
            section = None
        elif line.startswith("Roles:"):
            section = "roles"
            entry = line.split("Roles:", 1)[1].strip()
            if entry:
                name, prio = _parse_name_priority(entry)
                if name:
                    group_info["roles"].append({"name": name, "priority": prio})
        elif line.startswith("Clients:"):
            section = "clients"
            client_val = line.split("Clients:", 1)[1].strip()
            if client_val:
                group_info["clients"].append(client_val)
        elif section == "roles" and "priority:" in line:
            name, prio = _parse_name_priority(line)
            if name:
                group_info["roles"].append({"name": name, "priority": prio})
        else:
            group_info["clients"].append(line)

    return {"group": group_info}


@app.delete("/api/v1/groups/{group_name}")
async def delete_group(
    group_name: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group_name, "group_name")
    success, result = await execute_mosquitto_command(["deleteGroup", group_name])
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Group {group_name} deleted successfully"}


@app.post("/api/v1/groups/{group_name}/clients")
async def add_client_to_group(
    group_name: str,
    data: dict,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group_name, "group_name")
    raw_username = data.get("username")
    if not raw_username or not isinstance(raw_username, str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Username is required"
        )
    username = _validate_ident(raw_username, "username")
    priority = data.get("priority")

    command = ["addGroupClient", group_name, username]
    if priority is not None:
        command.extend(["--priority", str(int(priority))])

    success, result = await execute_mosquitto_command(command)
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Client {username} added to group {group_name} successfully"}


@app.delete("/api/v1/groups/{group_name}/clients/{username}")
async def remove_client_from_group(
    group_name: str,
    username: str,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    group_name = _validate_ident(group_name, "group_name")
    username = _validate_ident(username, "username")
    success, result = await execute_mosquitto_command(
        ["removeGroupClient", group_name, username]
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)
    return {"message": f"Client {username} removed from group {group_name} successfully"}


@app.post("/api/v1/roles/{role_name}/acls")
async def add_role_acl(
    role_name: str,
    acl: ACLRequest,
    request: Request,
    api_key: str = Depends(verify_api_key),
):
    await log_request(request)
    role_name = _validate_ident(role_name, "role_name")
    topic = _validate_topic(acl.topic)
    if acl.aclType not in _VALID_ACL_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid aclType. Must be one of: {', '.join(sorted(_VALID_ACL_TYPES))}",
        )
    if acl.permission not in ("allow", "deny"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid permission. Must be 'allow' or 'deny'",
        )

    success, result = await execute_mosquitto_command(
        ["addRoleACL", role_name, acl.aclType, topic, acl.permission]
    )
    if not success:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=result)

    return {
        "message": f"ACL added successfully to role {role_name}",
        "details": {
            "role": role_name,
            "topic": topic,
            "aclType": acl.aclType,
            "permission": acl.permission,
        },
    }


@app.delete("/api/v1/roles/{role_name}")
async def delete_role(
    role_name: str,
    api_key: str = Depends(verify_api_key),
):
    role_name = _validate_ident(role_name, "role_name")
    success, result = await execute_mosquitto_command(["deleteRole", role_name])
    if not success:
        raise HTTPException(status_code=400, detail=result)
    return {"message": f"Role {role_name} deleted successfully"}


@app.delete("/api/v1/roles/{role_name}/acls")
async def remove_role_acl(
    role_name: str,
    acl_type: ACLType,
    topic: str,
    api_key: str = Depends(verify_api_key),
):
    role_name = _validate_ident(role_name, "role_name")
    cleaned_topic = _validate_topic(topic)
    try:
        success, result = await execute_mosquitto_command(
            ["removeRoleACL", role_name, str(acl_type.value), cleaned_topic]
        )
        if not success:
            raise HTTPException(status_code=400, detail=result)
        return {"message": f"ACL removed from role {role_name} successfully"}
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Error removing ACL: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail="Failed to remove ACL")


@app.get("/api/v1/health")
async def health_check(request: Request):
    await log_request(request)
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0",
    }


if __name__ == "__main__":
    logger.info("Starting DynSec API")
    uvicorn.run(app, host="127.0.0.1", port=1000)
