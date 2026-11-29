# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
import asyncio
import logging
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Deque, Dict, Optional

import uvicorn
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel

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
from common.files import validate_identifier  # noqa: E402

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("clientlogs")

BROKER_LOG_PATH = os.getenv("BROKER_LOG_PATH", "/var/log/mosquitto/mosquitto.log")

_CONN_RE = re.compile(
    r"(\d+): New client connected from (\d+\.\d+\.\d+\.\d+):(\d+) as (\S+) \(p(\d+), c(\d+), k(\d+), u'([^']+)'\)"
)
_DISC_RE = re.compile(r"(\d+): Client (\S+) disconnected")


def _build_ctrl_command() -> list[str]:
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


class MQTTEvent(BaseModel):
    id: str
    timestamp: str
    event_type: str
    client_id: str
    details: str
    status: str
    protocol_level: str
    clean_session: bool
    keep_alive: int
    username: str
    ip_address: str
    port: int


class MQTTMonitor:
    def __init__(self, max_events: int = 1000):
        self._lock = threading.Lock()
        self.connected_clients: Dict[str, MQTTEvent] = {}
        self.events: Deque[MQTTEvent] = deque(maxlen=max_events)

    def parse_connection_log(self, log_line: str) -> Optional[MQTTEvent]:
        match = _CONN_RE.match(log_line)
        if not match:
            return None

        timestamp, ip, port, client_id, protocol, clean, keep_alive, username = (
            match.groups()
        )
        iso_timestamp = datetime.fromtimestamp(int(timestamp)).isoformat()
        protocol_versions = {"3": "3.1", "4": "3.1.1", "5": "5.0"}

        event = MQTTEvent(
            id=str(uuid.uuid4()),
            timestamp=iso_timestamp,
            event_type="Client Connection",
            client_id=client_id,
            details=f"Connected from {ip}:{port}",
            status="success",
            protocol_level=f"MQTT v{protocol_versions.get(protocol, 'unknown')}",
            clean_session=clean == "1",
            keep_alive=int(keep_alive),
            username=username,
            ip_address=ip,
            port=int(port),
        )

        with self._lock:
            self.connected_clients[client_id] = event
            self.events.append(event)
        return event

    def parse_disconnection_log(self, log_line: str) -> Optional[MQTTEvent]:
        match = _DISC_RE.match(log_line)
        if not match:
            return None

        timestamp, client_id = match.groups()
        with self._lock:
            connected_event = self.connected_clients.pop(client_id, None)
            if not connected_event:
                return None

            iso_timestamp = datetime.fromtimestamp(int(timestamp)).isoformat()
            event = MQTTEvent(
                id=str(uuid.uuid4()),
                timestamp=iso_timestamp,
                event_type="Client Disconnection",
                client_id=client_id,
                details=f"Disconnected from {connected_event.ip_address}:{connected_event.port}",
                status="warning",
                protocol_level=connected_event.protocol_level,
                clean_session=connected_event.clean_session,
                keep_alive=connected_event.keep_alive,
                username=connected_event.username,
                ip_address=connected_event.ip_address,
                port=connected_event.port,
            )
            self.events.append(event)
            return event

    def get_recent_events(self, limit: int = 100) -> list[dict]:
        with self._lock:
            snapshot = list(self.events)
        sorted_events = sorted(snapshot, key=lambda x: x.timestamp, reverse=True)[:limit]
        return [e.model_dump() for e in sorted_events]

    def get_connected_clients(self) -> list[dict]:
        with self._lock:
            snapshot = list(self.connected_clients.values())
        return [c.model_dump() for c in snapshot]


ALLOWED_HOSTS = [
    h.strip()
    for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

app = FastAPI(
    title="Mosquitto Client Logs API",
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

mqtt_monitor = MQTTMonitor()


async def execute_mosquitto_command(command: list[str], timeout: int = 15) -> None:
    full_command = _build_ctrl_command() + command
    try:
        proc = await asyncio.create_subprocess_exec(
            *full_command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        if proc.returncode != 0:
            err = stderr.decode("utf-8", errors="replace").strip()
            raise HTTPException(
                status_code=500, detail=f"Command failed: {err or proc.returncode}"
            )
    except HTTPException:
        raise
    except asyncio.TimeoutError:
        raise HTTPException(status_code=504, detail="Broker command timed out")
    except Exception as exc:
        logger.error("mosquitto_ctrl error: %s", exc)
        raise HTTPException(status_code=500, detail="Command execution error")


@app.post("/api/v1/enable/{username}", dependencies=[Depends(verify_api_key)])
async def enable_client(username: str):
    try:
        clean_user = validate_identifier(username, "username")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    await execute_mosquitto_command(["enableClient", clean_user])
    return {"status": "success", "message": f"Client {clean_user} Enabled"}


@app.post("/api/v1/disable/{username}", dependencies=[Depends(verify_api_key)])
async def disable_client(username: str):
    try:
        clean_user = validate_identifier(username, "username")
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    await execute_mosquitto_command(["disableClient", clean_user])
    return {"status": "success", "message": f"Client {clean_user} Disabled"}


@app.get("/api/v1/events", dependencies=[Depends(verify_api_key)])
async def get_mqtt_events():
    return {"events": mqtt_monitor.get_recent_events(100)}


@app.get("/api/v1/connected-clients", dependencies=[Depends(verify_api_key)])
async def get_connected_clients():
    return {"clients": mqtt_monitor.get_connected_clients()}


@app.get("/health")
async def health():
    return {"status": "ok"}


def monitor_mosquitto_logs():
    logger.info("Starting mosquitto log monitoring on %s", BROKER_LOG_PATH)
    while True:
        process = None
        try:
            process = subprocess.Popen(
                ["tail", "-F", "-n", "100", BROKER_LOG_PATH],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert process.stdout is not None
            for raw_line in process.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                if not mqtt_monitor.parse_connection_log(line):
                    mqtt_monitor.parse_disconnection_log(line)
        except Exception as exc:
            logger.warning("Log monitor tail error: %s", exc)
        finally:
            if process is not None:
                try:
                    process.terminate()
                    process.wait(timeout=2)
                except Exception:
                    pass
        time.sleep(2)


if __name__ == "__main__":
    log_thread = threading.Thread(target=monitor_mosquitto_logs, daemon=True)
    log_thread.start()
    uvicorn.run(app, host="127.0.0.1", port=1002)
