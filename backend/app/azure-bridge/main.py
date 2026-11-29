# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# app/azure-bridge/main.py
import json
import logging
import os
import re
import sys
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List, Optional

import uvicorn
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import verify_api_key  # noqa: E402
from common.config import get_allowed_origins, is_production  # noqa: E402
from common.files import (  # noqa: E402
    atomic_write_json,
    atomic_write_text,
    reject_newlines,
    safe_join,
    validate_identifier,
)
from common.mosquitto import restart_mosquitto  # noqa: E402

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
_log_dir = Path(os.getenv("API_LOG_DIR", "/var/log/api"))
try:
    _log_dir.mkdir(parents=True, exist_ok=True)
    logger.addHandler(
        RotatingFileHandler(
            str(_log_dir / "azure_bridge_api.log"), maxBytes=10_000_000, backupCount=5
        )
    )
except OSError:
    pass

MOSQUITTO_CERT_PATH = os.getenv("MOSQUITTO_CERT_PATH", "/etc/mosquitto/certs")
MOSQUITTO_CONF_PATH = os.getenv("MOSQUITTO_CONF_PATH", "/etc/mosquitto/conf.d")
STATE_FILE = os.path.join(MOSQUITTO_CONF_PATH, ".azure_bridge_state.json")
ALLOWED_HOSTS = [
    h.strip()
    for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

_HUB_RE = re.compile(r"^[A-Za-z0-9.-]{1,128}$")
_API_VER_RE = re.compile(r"^[A-Za-z0-9.-]{1,32}$")


class BridgeConfig(BaseModel):
    hub_name: str
    device_id: str
    sas_token: str
    topics: List[str]
    api_version: str = "2019-03-31"


class AzureJsonConfig(BaseModel):
    connectionString: Optional[str] = ""
    hubName: Optional[str] = ""
    deviceId: Optional[str] = ""
    sasToken: Optional[str] = ""
    topic: Optional[str] = "#"


app = FastAPI(
    title="Azure IoT Hub Bridge API",
    version="1.0.0",
    docs_url=None if is_production() else "/api/v1/docs",
    openapi_url=None if is_production() else "/api/v1/openapi.json",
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


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


def validate_certificate(cert_content: bytes) -> bool:
    try:
        cert_str = cert_content.decode("utf-8")
        return (
            "-----BEGIN CERTIFICATE-----" in cert_str
            and "-----END CERTIFICATE-----" in cert_str
        )
    except Exception:
        return False


def save_certificate(cert_content: bytes, filename: str) -> str:
    os.makedirs(MOSQUITTO_CERT_PATH, mode=0o755, exist_ok=True)
    target = safe_join(MOSQUITTO_CERT_PATH, filename)
    atomic_write_text(target, cert_content.decode("utf-8"), mode=0o644)
    return str(target)


def _parse_connection_string(conn_str: str) -> tuple[str, str, str]:
    parts: dict[str, str] = {}
    for seg in conn_str.split(";"):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip()] = v.strip()
    hostname = parts.get("HostName", "")
    hub_name = hostname.split(".")[0] if hostname else ""
    device_id = parts.get("DeviceId", "")
    sas_or_key = parts.get("SharedAccessSignature") or parts.get("SharedAccessKey") or ""
    return hub_name, device_id, sas_or_key


def generate_bridge_config(
    bridge_name: str,
    hub_name: str,
    device_id: str,
    sas_token: str,
    topics: List[str],
    api_version: str,
    ca_path: Optional[str],
) -> str:
    lines = [
        f"connection {bridge_name}",
        f"address {hub_name}.azure-devices.net:8883",
        f"remote_username {hub_name}.azure-devices.net/{device_id}/?api-version={api_version}",
        f"remote_password {sas_token}",
        f"remote_clientid {device_id}",
    ]
    if ca_path:
        lines.append(f"bridge_cafile {ca_path}")
    lines.extend(
        [
            "cleansession true",
            "keepalive_interval 60",
            "start_type automatic",
            "retry_interval 10",
            "bridge_attempt_unsubscribe true",
            "",
        ]
    )
    for t in topics:
        if t.endswith("/#"):
            base_topic = t[:-2]
            lines.append(f"topic {base_topic}/# out 1")
        else:
            lines.append(f"topic {t} out 1")
    lines.append("")
    return "\n".join(lines)


async def _apply_azure_bridge(
    hub_name: str,
    device_id: str,
    sas_token: str,
    topics: List[str],
    api_version: str = "2019-03-31",
    ca_path: Optional[str] = None,
) -> dict:
    try:
        clean_hub = reject_newlines(hub_name, "hub_name").strip()
        if not _HUB_RE.match(clean_hub):
            raise ValueError("Invalid Azure IoT Hub name")
        clean_device = validate_identifier(device_id, "device_id")
        clean_sas = reject_newlines(sas_token, "sas_token").strip()
        if not clean_sas:
            raise ValueError("SAS token or key is required")
        clean_api_ver = reject_newlines(api_version, "api_version").strip()
        if not _API_VER_RE.match(clean_api_ver):
            raise ValueError("Invalid api_version")
        clean_topics = []
        for t in topics:
            ct = reject_newlines(t, "topic").strip()
            if ct:
                if any(ch.isspace() for ch in ct):
                    raise ValueError("Topic must not contain whitespace")
                clean_topics.append(ct)
        if not clean_topics:
            raise ValueError("At least one topic is required")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    bridge_name = f"azure_bridge_{clean_device}"
    config_content = generate_bridge_config(
        bridge_name,
        clean_hub,
        clean_device,
        clean_sas,
        clean_topics,
        clean_api_ver,
        ca_path,
    )

    config_path = safe_join(MOSQUITTO_CONF_PATH, f"{bridge_name}.conf")
    atomic_write_text(config_path, config_content, mode=0o600)

    atomic_write_json(
        STATE_FILE,
        {
            "hubName": clean_hub,
            "deviceId": clean_device,
            "topic": ",".join(clean_topics),
            "hasSasToken": True,
        },
        mode=0o600,
    )

    ok, msg = await restart_mosquitto()
    if not ok:
        logger.warning("Mosquitto restart returned: %s", msg)

    return {
        "status": "success",
        "message": "Azure IoT Hub bridge configured successfully",
    }


@app.get("/api/v1/config", dependencies=[Depends(verify_api_key)])
async def get_azure_config():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return {
                "connectionString": "",
                "hubName": data.get("hubName", ""),
                "deviceId": data.get("deviceId", ""),
                "sasToken": "",
                "topic": data.get("topic", "#"),
                "hasSasToken": bool(data.get("hasSasToken")),
            }
        except Exception:
            pass
    return {
        "connectionString": "",
        "hubName": "",
        "deviceId": "",
        "sasToken": "",
        "topic": "#",
        "hasSasToken": False,
    }


@app.post("/api/v1/config", dependencies=[Depends(verify_api_key)])
async def save_azure_config(body: AzureJsonConfig):
    hub_name = (body.hubName or "").strip()
    device_id = (body.deviceId or "").strip()
    sas_token = (body.sasToken or "").strip()

    if body.connectionString and body.connectionString.strip():
        parsed_hub, parsed_dev, parsed_sas = _parse_connection_string(
            body.connectionString.strip()
        )
        hub_name = hub_name or parsed_hub
        device_id = device_id or parsed_dev
        sas_token = sas_token or parsed_sas

    topics = [t.strip() for t in (body.topic or "#").split(",") if t.strip()] or ["#"]
    default_ca = "/etc/ssl/certs/ca-certificates.crt"
    ca_path = default_ca if os.path.exists(default_ca) else None
    return await _apply_azure_bridge(hub_name, device_id, sas_token, topics, ca_path=ca_path)


@app.post("/api/v1/azure-bridge", dependencies=[Depends(verify_api_key)])
async def create_azure_bridge(
    bridge_config: str = Form(...),
    ca_file: UploadFile = File(...),
):
    try:
        cfg = BridgeConfig(**json.loads(bridge_config))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid bridge_config: {exc}",
        )

    try:
        clean_device = validate_identifier(cfg.device_id, "device_id")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    content = await ca_file.read()
    if not validate_certificate(content):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid CA certificate"
        )
    ca_path = save_certificate(content, f"azure_{clean_device}_ca.pem")
    return await _apply_azure_bridge(
        cfg.hub_name, clean_device, cfg.sas_token, cfg.topics, cfg.api_version, ca_path
    )


@app.get("/api/v1/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0",
    }


if __name__ == "__main__":
    logger.info("Starting Azure Bridge API")
    uvicorn.run(app, host="127.0.0.1", port=1004)
