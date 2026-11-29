# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# app/monitor/main.py
import json
import logging
import os
import sys
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Dict

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from paho.mqtt import client as mqtt_client
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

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
from common.files import atomic_write_json  # noqa: E402
from data_storage import HistoricalDataStorage  # noqa: E402

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
_log_file = os.getenv("API_LOG_FILE", "/var/log/api/api_activity.log")
try:
    os.makedirs(os.path.dirname(_log_file), exist_ok=True)
    logger.addHandler(
        RotatingFileHandler(_log_file, maxBytes=10_000_000, backupCount=5)
    )
except OSError:
    pass

MONITOR_DATA_DIR = os.getenv("MONITOR_DATA_DIR", "/var/lib/mosquitto/monitor_data")

MONITORED_TOPICS = {
    "$SYS/broker/messages/sent": "messages_sent",
    "$SYS/broker/subscriptions/count": "subscriptions",
    "$SYS/broker/retained messages/count": "retained_messages",
    "$SYS/broker/clients/connected": "connected_clients",
    "$SYS/broker/load/bytes/received/15min": "bytes_received_15min",
    "$SYS/broker/load/bytes/sent/15min": "bytes_sent_15min",
}


class MessageCounter:
    def __init__(self, file_path: str | None = None):
        self.file_path = file_path or os.path.join(
            MONITOR_DATA_DIR, "message_counts.json"
        )
        os.makedirs(os.path.dirname(self.file_path), exist_ok=True)
        self._lock = threading.Lock()
        self._dirty = False
        self._last_flush = time.monotonic()
        self.daily_counts = self._load_counts()

    def _load_counts(self) -> Dict[str, int]:
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return {
                    item["timestamp"].split()[0]: int(item["message_counter"])
                    for item in data
                }
            except Exception:
                return {}
        return {}

    def flush(self, force: bool = False) -> None:
        with self._lock:
            if not self._dirty:
                return
            now = time.monotonic()
            if not force and (now - self._last_flush) < 15.0:
                return
            data = [
                {"timestamp": f"{date} 00:00", "message_counter": count}
                for date, count in self.daily_counts.items()
            ]
            try:
                atomic_write_json(self.file_path, data, mode=0o640)
                self._dirty = False
                self._last_flush = now
            except Exception as exc:
                logger.error("Error persisting message counts: %s", exc)

    def increment_count(self):
        with self._lock:
            today = datetime.now().date().isoformat()
            self.daily_counts[today] = self.daily_counts.get(today, 0) + 1
            cutoff_date = (datetime.now() - timedelta(days=7)).date().isoformat()
            self.daily_counts = {
                date: count
                for date, count in self.daily_counts.items()
                if date >= cutoff_date
            }
            self._dirty = True
        self.flush(force=False)

    def get_total_count(self) -> int:
        with self._lock:
            return sum(self.daily_counts.values())


class MQTTStats:
    def __init__(self):
        self._lock = threading.Lock()
        self.messages_sent = 0
        self.subscriptions = 0
        self.retained_messages = 0
        self.connected_clients = 0
        self.bytes_received_15min = 0.0
        self.bytes_sent_15min = 0.0

        self.message_counter = MessageCounter()
        self.data_storage = HistoricalDataStorage()
        self.last_storage_update = datetime.now()

        self.messages_history = deque([0] * 15, maxlen=15)
        self.published_history = deque([0] * 15, maxlen=15)
        self.last_messages_sent = 0
        self.last_update = datetime.now()

    def format_number(self, number: int) -> str:
        if number >= 1_000_000:
            return f"{number / 1_000_000:.1f}M"
        if number >= 1_000:
            return f"{number / 1_000:.1f}K"
        return str(number)

    def increment_user_messages(self):
        self.message_counter.increment_count()

    def update_storage(self):
        now = datetime.now()
        with self._lock:
            if (now - self.last_storage_update).total_seconds() < 180:
                return
            rx = float(self.bytes_received_15min)
            tx = float(self.bytes_sent_15min)
            self.last_storage_update = now
        try:
            self.data_storage.add_hourly_data(rx, tx)
        except Exception as exc:
            logger.error("Error updating storage: %s", exc)

    def update_message_rates(self):
        now = datetime.now()
        with self._lock:
            if (now - self.last_update).total_seconds() >= 60:
                published_rate = max(0, self.messages_sent - self.last_messages_sent)
                self.published_history.append(published_rate)
                self.last_messages_sent = self.messages_sent
                self.last_update = now

    def get_stats(self) -> Dict:
        self.update_message_rates()
        self.update_storage()

        with self._lock:
            actual_subscriptions = max(0, self.subscriptions - 2)
            actual_connected_clients = max(0, self.connected_clients - 1)
            retained = self.retained_messages
            msg_hist = list(self.messages_history)
            pub_hist = list(self.published_history)
            raw_connected = self.connected_clients

        total_messages = self.message_counter.get_total_count()
        hourly_data = self.data_storage.get_hourly_data()
        daily_messages = self.data_storage.get_daily_messages()

        return {
            "total_connected_clients": actual_connected_clients,
            "total_messages_received": self.format_number(total_messages),
            "total_subscriptions": actual_subscriptions,
            "retained_messages": retained,
            "messages_history": msg_hist,
            "published_history": pub_hist,
            "bytes_stats": hourly_data,
            "daily_message_stats": daily_messages,
            "_raw_connected_clients": raw_connected,
        }


class NonceManager:
    MAX_NONCES = 10_000
    TTL_SECONDS = 300.0

    def __init__(self):
        self._lock = threading.Lock()
        self._used_nonces: Dict[str, float] = {}
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_expired_nonces, daemon=True
        )
        self._cleanup_thread.start()

    def validate_nonce(self, nonce: str, timestamp: float) -> bool:
        if not nonce or len(nonce) > 128:
            return False
        now = time.time()
        # Handle ms timestamps sent by browser callers seamlessly
        ts_sec = timestamp / 1000.0 if timestamp > 1e12 else float(timestamp)
        if abs(now - ts_sec) > self.TTL_SECONDS:
            return False

        with self._lock:
            if nonce in self._used_nonces:
                return False
            if len(self._used_nonces) >= self.MAX_NONCES:
                cutoff = now - self.TTL_SECONDS
                self._used_nonces = {
                    k: v for k, v in self._used_nonces.items() if v >= cutoff
                }
                if len(self._used_nonces) >= self.MAX_NONCES:
                    oldest_key = min(self._used_nonces, key=self._used_nonces.get)
                    del self._used_nonces[oldest_key]
            self._used_nonces[nonce] = now
            return True

    def _cleanup_expired_nonces(self):
        while True:
            time.sleep(60)
            try:
                cutoff = time.time() - self.TTL_SECONDS
                with self._lock:
                    self._used_nonces = {
                        k: v for k, v in self._used_nonces.items() if v >= cutoff
                    }
            except Exception as exc:
                logger.warning("Nonce cleanup error: %s", exc)


class TopicStore:
    MAX_TOPICS = 5_000
    MAX_PAYLOAD_LEN = 16_384

    def __init__(self):
        self._lock = threading.Lock()
        self._topics: Dict[str, dict] = {}

    def update(self, topic: str, payload: bytes, retained: bool = False, qos: int = 0):
        value = payload.decode("utf-8", errors="replace") if payload else ""
        if len(value) > self.MAX_PAYLOAD_LEN:
            value = value[: self.MAX_PAYLOAD_LEN] + "...[truncated]"
        with self._lock:
            if topic not in self._topics and len(self._topics) >= self.MAX_TOPICS:
                oldest_topic = min(
                    self._topics, key=lambda t: self._topics[t]["timestamp"]
                )
                del self._topics[oldest_topic]
            prev = self._topics.get(topic, {})
            self._topics[topic] = {
                "topic": topic,
                "value": value,
                "timestamp": datetime.now().isoformat(),
                "count": prev.get("count", 0) + 1,
                "retained": retained,
                "qos": qos,
            }

    def get_all(self) -> list:
        with self._lock:
            return sorted(self._topics.values(), key=lambda x: x["topic"])


mqtt_stats = MQTTStats()
nonce_manager = NonceManager()
topic_store = TopicStore()
limiter = Limiter(key_func=get_remote_address)

ALLOWED_HOSTS = [
    h.strip()
    for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")
    if h.strip()
]

_mqtt_client = None
_mqtt_connected = False
_stop_event = threading.Event()


def on_message(client, userdata, msg):
    if msg.topic in MONITORED_TOPICS:
        try:
            if msg.topic in (
                "$SYS/broker/load/bytes/received/15min",
                "$SYS/broker/load/bytes/sent/15min",
            ):
                value = float(msg.payload.decode())
            else:
                value = int(msg.payload.decode())
            attr_name = MONITORED_TOPICS[msg.topic]
            with mqtt_stats._lock:
                setattr(mqtt_stats, attr_name, value)
        except ValueError as exc:
            logger.error("Error processing $SYS message from %s: %s", msg.topic, exc)
    elif not msg.topic.startswith("$SYS/"):
        mqtt_stats.increment_user_messages()
        topic_store.update(
            msg.topic, msg.payload, getattr(msg, "retain", False), msg.qos
        )


def _create_mqtt_client():
    def on_connect(client, userdata, flags, rc, properties=None):
        global _mqtt_connected
        if rc == 0:
            _mqtt_connected = True
            logger.info(
                "Connected to MQTT Broker at %s:%s", get_mqtt_host(), get_mqtt_port()
            )
            client.subscribe([("$SYS/broker/#", 0), ("#", 0)])
        else:
            _mqtt_connected = False
            logger.error("Failed to connect to MQTT broker, return code %s", rc)

    def on_disconnect(client, userdata, disconnect_flags, rc=0, properties=None):
        global _mqtt_connected
        _mqtt_connected = False

    try:
        client = mqtt_client.Client(mqtt_client.CallbackAPIVersion.VERSION2)
    except AttributeError:
        client = mqtt_client.Client(
            client_id="mqtt-monitor", protocol=mqtt_client.MQTTv5
        )

    username = get_mqtt_username()
    password = get_mqtt_password()
    if username:
        client.username_pw_set(username, password)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_message = on_message
    return client


def _mqtt_runner():
    global _mqtt_client
    client = _create_mqtt_client()
    _mqtt_client = client
    while not _stop_event.is_set():
        try:
            client.connect(get_mqtt_host(), get_mqtt_port(), 60)
            client.loop_forever()
        except Exception as exc:
            logger.warning("MQTT connection retry in 3s: %s", exc)
        _stop_event.wait(3)


def _periodic_flush_runner():
    while not _stop_event.is_set():
        _stop_event.wait(15)
        mqtt_stats.message_counter.flush(force=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _stop_event.clear()
    mqtt_thread = threading.Thread(target=_mqtt_runner, daemon=True)
    flush_thread = threading.Thread(target=_periodic_flush_runner, daemon=True)
    mqtt_thread.start()
    flush_thread.start()
    yield
    _stop_event.set()
    if _mqtt_client is not None:
        try:
            _mqtt_client.disconnect()
        except Exception:
            pass
    mqtt_stats.message_counter.flush(force=True)


app = FastAPI(
    title="MQTT Monitor API",
    version="1.0.0",
    docs_url=None if is_production() else "/api/v1/docs",
    openapi_url=None if is_production() else "/api/v1/openapi.json",
    lifespan=lifespan,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if "*" not in ALLOWED_HOSTS:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)


async def log_request(request: Request):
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


@app.get("/api/v1/stats", dependencies=[Depends(verify_api_key)])
async def get_mqtt_stats(request: Request, nonce: str, timestamp: float):
    await log_request(request)
    if not nonce_manager.validate_nonce(nonce, timestamp):
        raise HTTPException(status_code=400, detail="Invalid nonce or timestamp")

    try:
        stats = mqtt_stats.get_stats()
        raw_connected = stats.pop("_raw_connected_clients", 0)
        mqtt_connected = _mqtt_connected or raw_connected > 0
        stats["mqtt_connected"] = mqtt_connected
        if not mqtt_connected:
            stats["connection_error"] = (
                f"MQTT broker connection failed on {get_mqtt_host()}:{get_mqtt_port()}"
            )
        return JSONResponse(content=stats)
    except Exception as exc:
        logger.error("Error in get_mqtt_stats: %s", exc, exc_info=True)
        return JSONResponse(
            content={
                "mqtt_connected": False,
                "connection_error": "Error retrieving MQTT statistics",
                "total_connected_clients": 0,
                "total_messages_received": "0",
                "total_subscriptions": 0,
                "retained_messages": 0,
                "messages_history": [0] * 15,
                "published_history": [0] * 15,
                "bytes_stats": {
                    "timestamps": [],
                    "bytes_received": [],
                    "bytes_sent": [],
                },
                "daily_message_stats": {"dates": [], "counts": []},
            }
        )


@app.get("/api/v1/topics", dependencies=[Depends(verify_api_key)])
async def get_topics(request: Request):
    await log_request(request)
    return {"topics": topic_store.get_all()}


class PublishRequest(BaseModel):
    topic: str
    payload: str = ""
    qos: int = 0
    retain: bool = False


@app.post("/api/v1/publish", dependencies=[Depends(verify_api_key)])
async def publish_message(request: Request, body: PublishRequest):
    await log_request(request)
    if _mqtt_client is None or not _mqtt_connected:
        raise HTTPException(status_code=503, detail="MQTT client not connected")
    if body.qos not in (0, 1, 2):
        raise HTTPException(status_code=400, detail="Invalid QoS level")
    result = _mqtt_client.publish(
        body.topic, body.payload, qos=body.qos, retain=body.retain
    )
    if result.rc != 0:
        raise HTTPException(status_code=500, detail=f"Publish failed (rc={result.rc})")
    return {"status": "published", "topic": body.topic}


@app.get("/health")
async def health_check():
    return {"status": "healthy"}


if __name__ == "__main__":
    port = int(os.getenv("APP_PORT", "1001"))
    host = os.getenv("APP_HOST", "127.0.0.1")
    logger.info("Starting MQTT Monitor API on %s:%s", host, port)
    uvicorn.run(app, host=host, port=port, log_level="warning")
