# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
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
            str(_log_dir / "aws_bridge_api.log"), maxBytes=10_000_000, backupCount=5
        )
    )
except OSError:
    pass

MOSQUITTO_CERT_PATH = os.getenv("MOSQUITTO_CERT_PATH", "/etc/mosquitto/certs")
MOSQUITTO_CONF_PATH = os.getenv("MOSQUITTO_CONF_PATH", "/etc/mosquitto/conf.d")
STATE_FILE = os.path.join(MOSQUITTO_CONF_PATH, ".aws_bridge_state.json")
ALLOWED_HOSTS = [
    h.strip()
    for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class BridgeConfig(BaseModel):
    aws_endpoint: str
    client_id: str
    topics: List[str]


app = FastAPI(
    title="AWS Bridge API",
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


def validate_certificate(content: bytes) -> bool:
    try:
        content_str = content.decode("utf-8")
        markers = (
            ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"),
            ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"),
            ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"),
            ("-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----"),
        )
        return any(start in content_str and end in content_str for start, end in markers)
    except Exception:
        return False


def save_certificate(content: bytes, filename: str) -> str:
    os.makedirs(MOSQUITTO_CERT_PATH, mode=0o700, exist_ok=True)
    target = safe_join(MOSQUITTO_CERT_PATH, filename)
    atomic_write_text(target, content.decode("utf-8"), mode=0o600)
    return str(target)


def _validate_endpoint(host: str) -> str:
    cleaned = reject_newlines(host, "aws_endpoint").strip()
    if not _HOST_RE.match(cleaned):
        raise ValueError("Invalid AWS IoT endpoint hostname")
    return cleaned


def _validate_topics(topics: List[str]) -> List[str]:
    out = []
    for t in topics:
        cleaned = reject_newlines(t, "topic").strip()
        if cleaned:
            if any(ch.isspace() for ch in cleaned):
                raise ValueError("Topic must not contain whitespace")
            out.append(cleaned)
    if not out:
        raise ValueError("At least one topic is required")
    return out


def generate_bridge_config(
    bridge_name: str,
    aws_endpoint: str,
    port: int,
    client_id: str,
    topics: List[str],
    cert_paths: dict,
) -> str:
    config_lines = [
        f"# AWS IoT Bridge Configuration for {bridge_name}",
        f"connection {bridge_name}",
        f"address {aws_endpoint}:{port}",
        "",
        "# Bridge settings",
        f"clientid {client_id}",
        "cleansession true",
        "start_type automatic",
        "",
        "# Security configuration",
        f"bridge_cafile {cert_paths['ca']}",
        f"bridge_certfile {cert_paths['cert']}",
        f"bridge_keyfile {cert_paths['key']}",
        "",
        "# Topic configuration",
    ]
    for topic in topics:
        config_lines.append(f"topic {topic} both 0")
    config_lines.extend(["", "# Additional settings", "try_private true", "notifications true", ""])
    return "\n".join(config_lines)


async def _apply_aws_bridge(
    host: str,
    port: int,
    client_id: str,
    topics: List[str],
    cert_file: Optional[UploadFile],
    key_file: Optional[UploadFile],
    ca_file: Optional[UploadFile],
) -> dict:
    try:
        clean_host = _validate_endpoint(host)
        clean_client_id = validate_identifier(client_id or "bunkerm-aws-bridge", "client_id")
        clean_topics = _validate_topics(topics)
        if not (1 <= port <= 65535):
            raise ValueError("Port must be between 1 and 65535")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    cert_paths: dict[str, str] = {}
    for file_obj, file_type in ((cert_file, "cert"), (key_file, "key"), (ca_file, "ca")):
        target_name = f"{clean_client_id}_{file_type}.pem"
        target_path = safe_join(MOSQUITTO_CERT_PATH, target_name)
        if file_obj is not None:
            content = await file_obj.read()
            if not validate_certificate(content):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid {file_type} certificate",
                )
            cert_paths[file_type] = save_certificate(content, target_name)
        elif target_path.exists():
            cert_paths[file_type] = str(target_path)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Missing required {file_type} certificate file",
            )

    bridge_name = f"aws_bridge_{clean_client_id}"
    config_content = generate_bridge_config(
        bridge_name, clean_host, port, clean_client_id, clean_topics, cert_paths
    )
    config_path = safe_join(MOSQUITTO_CONF_PATH, f"{bridge_name}.conf")
    atomic_write_text(config_path, config_content, mode=0o640)

    atomic_write_json(
        STATE_FILE,
        {
            "host": clean_host,
            "port": port,
            "clientId": clean_client_id,
            "topic": ",".join(clean_topics),
        },
        mode=0o600,
    )

    ok, msg = await restart_mosquitto()
    if not ok:
        logger.warning("Mosquitto restart returned: %s", msg)

    return {"status": "success", "message": "AWS IoT bridge configured successfully"}


@app.get("/api/v1/config", dependencies=[Depends(verify_api_key)])
async def get_aws_config():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            pass
    return {"host": "", "port": 8883, "clientId": "", "topic": "#"}


@app.post("/api/v1/config", dependencies=[Depends(verify_api_key)])
async def save_aws_config(
    host: str = Form(...),
    port: int = Form(8883),
    clientId: str = Form("bunkerm-aws-bridge"),
    topic: str = Form("#"),
    cert_file: Optional[UploadFile] = File(None),
    key_file: Optional[UploadFile] = File(None),
    ca_file: Optional[UploadFile] = File(None),
):
    topics = [t.strip() for t in topic.split(",") if t.strip()] or ["#"]
    return await _apply_aws_bridge(host, port, clientId, topics, cert_file, key_file, ca_file)


@app.post("/api/v1/aws-bridge", dependencies=[Depends(verify_api_key)])
async def create_aws_bridge(
    bridge_config: str = Form(...),
    cert_file: UploadFile = File(...),
    key_file: UploadFile = File(...),
    ca_file: UploadFile = File(...),
):
    try:
        config_data = json.loads(bridge_config)
        cfg = BridgeConfig(**config_data)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid bridge_config: {exc}",
        )
    return await _apply_aws_bridge(
        cfg.aws_endpoint, 8883, cfg.client_id, cfg.topics, cert_file, key_file, ca_file
    )


@app.get("/api/v1/health")
async def health_check():
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0",
    }


if __name__ == "__main__":
    logger.info("Starting AWS Bridge API")
    uvicorn.run(app, host="127.0.0.1", port=1003)
