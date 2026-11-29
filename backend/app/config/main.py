# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# backend/app/config/main.py
import logging
import logging.handlers
import os
import sys
from datetime import datetime
from pathlib import Path

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.config import get_allowed_origins, is_production  # noqa: E402
from dynsec_config import router as dynsec_config_router  # noqa: E402
from mosquitto_config import router as mosquitto_config_router  # noqa: E402

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
_log_dir = Path(os.getenv("API_LOG_DIR", "/var/log/api"))
try:
    _log_dir.mkdir(parents=True, exist_ok=True)
    logger.addHandler(
        logging.handlers.RotatingFileHandler(
            str(_log_dir / "config_api_activity.log"),
            maxBytes=10_000_000,
            backupCount=5,
        )
    )
except OSError:
    pass

ALLOWED_HOSTS = [
    h.strip()
    for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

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

app.include_router(mosquitto_config_router, prefix="/api/v1")
app.include_router(dynsec_config_router, prefix="/api/v1")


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


@app.get("/api/v1/health")
async def health_check(request: Request):
    await log_request(request)
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "version": "1.0.0",
        "service": "mosquitto-config-api",
    }


if __name__ == "__main__":
    port = int(os.getenv("CONFIG_API_PORT", "1005"))
    logger.info("Starting Config API on port %s", port)
    uvicorn.run(app, host="127.0.0.1", port=port)
