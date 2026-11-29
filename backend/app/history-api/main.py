"""
Message History & Replay API — port 1007
Subscribes to all MQTT topics (except $SYS/), stores messages in SQLite (WAL),
and provides authenticated query + replay endpoints.
"""

import base64
import logging
import os
import queue
import sqlite3
import sys
import threading
import time
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Optional

import paho.mqtt.client as mqtt
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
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

DB_PATH = os.getenv("HISTORY_DB_PATH", "/var/lib/history/history.db")
MAX_MESSAGES = int(os.getenv("HISTORY_MAX_MESSAGES", "50000"))
MAX_AGE_DAYS = int(os.getenv("HISTORY_MAX_AGE_DAYS", "7"))
PRUNE_INTERVAL_SEC = 300

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("history-api")


def get_db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db() -> None:
    with closing(get_db()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id      INTEGER PRIMARY KEY AUTOINCREMENT,
                ts      INTEGER NOT NULL,
                topic   TEXT    NOT NULL,
                payload TEXT,
                enc     TEXT    NOT NULL DEFAULT 'utf8',
                qos     INTEGER NOT NULL DEFAULT 0,
                retain  INTEGER NOT NULL DEFAULT 0,
                size    INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ts    ON messages (ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_topic ON messages (topic)")
        conn.commit()
    log.info("Database initialised at %s", DB_PATH)


def prune_db() -> None:
    """Remove oldest rows when the table exceeds MAX_MESSAGES or MAX_AGE_DAYS."""
    cutoff_ts = int(time.time() * 1000) - MAX_AGE_DAYS * 86400 * 1000
    with closing(get_db()) as conn:
        conn.execute("DELETE FROM messages WHERE ts < ?", (cutoff_ts,))
        count = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        if count > MAX_MESSAGES:
            excess = count - MAX_MESSAGES
            conn.execute(
                "DELETE FROM messages WHERE id IN (SELECT id FROM messages ORDER BY ts ASC LIMIT ?)",
                (excess,),
            )
        conn.commit()


_write_queue: queue.Queue = queue.Queue(maxsize=10_000)
_stop_event = threading.Event()
_mqtt_client: Optional[mqtt.Client] = None
_mqtt_connected = False


def _writer_loop() -> None:
    last_prune = time.monotonic()
    while not _stop_event.is_set() or not _write_queue.empty():
        batch = []
        try:
            first = _write_queue.get(timeout=0.5)
            batch.append(first)
            while len(batch) < 100:
                batch.append(_write_queue.get_nowait())
        except queue.Empty:
            pass

        if batch:
            try:
                with closing(get_db()) as conn:
                    conn.executemany(
                        "INSERT INTO messages (ts, topic, payload, enc, qos, retain, size) VALUES (?,?,?,?,?,?,?)",
                        batch,
                    )
                    conn.commit()
            except Exception as exc:
                log.error("DB batch insert error: %s", exc)

        if time.monotonic() - last_prune >= PRUNE_INTERVAL_SEC:
            try:
                prune_db()
            except Exception as exc:
                log.error("DB prune error: %s", exc)
            last_prune = time.monotonic()


def _on_connect(client, userdata, flags, rc):
    global _mqtt_connected
    if rc == 0:
        _mqtt_connected = True
        client.subscribe("#", qos=0)
        log.info("MQTT connected and subscribed to #")
    else:
        _mqtt_connected = False
        log.warning("MQTT connect failed rc=%d", rc)


def _on_disconnect(client, userdata, rc):
    global _mqtt_connected
    _mqtt_connected = False


def _on_message(client, userdata, msg):
    if msg.topic.startswith("$SYS/"):
        return

    ts = int(time.time() * 1000)
    raw = msg.payload or b""
    try:
        payload_str = raw.decode("utf-8")
        enc = "utf8"
    except UnicodeDecodeError:
        payload_str = base64.b64encode(raw).decode("ascii")
        enc = "base64"

    row = (ts, msg.topic, payload_str, enc, msg.qos, int(msg.retain), len(raw))
    try:
        _write_queue.put_nowait(row)
    except queue.Full:
        log.warning("History write queue full; dropping message on %s", msg.topic)


def start_mqtt() -> None:
    global _mqtt_client
    client = mqtt.Client(client_id="bunkerm-history-api", clean_session=True)
    username = get_mqtt_username()
    password = get_mqtt_password()
    if username:
        client.username_pw_set(username, password)
    client.on_connect = _on_connect
    client.on_disconnect = _on_disconnect
    client.on_message = _on_message

    def _loop():
        while not _stop_event.is_set():
            try:
                client.connect(get_mqtt_host(), get_mqtt_port(), keepalive=60)
                client.loop_forever()
            except Exception as exc:
                log.warning("MQTT error: %s — retrying in 5 s", exc)
                _stop_event.wait(5)

    _mqtt_client = client
    threading.Thread(target=_loop, daemon=True).start()
    log.info("MQTT subscriber thread started")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _stop_event.clear()
    init_db()
    threading.Thread(target=_writer_loop, daemon=True).start()
    start_mqtt()
    yield
    _stop_event.set()
    if _mqtt_client is not None:
        try:
            _mqtt_client.disconnect()
        except Exception:
            pass


app = FastAPI(
    title="History API",
    lifespan=lifespan,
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


class ReplayRequest(BaseModel):
    topic: str
    payload: Optional[str] = ""
    qos: int = 0
    retain: bool = False


@app.get("/api/v1/stats", dependencies=[Depends(verify_api_key)])
def get_stats():
    with closing(get_db()) as conn:
        row = conn.execute(
            "SELECT COUNT(*) as total, MIN(ts) as oldest_ts, MAX(ts) as newest_ts FROM messages"
        ).fetchone()
    db_size = os.path.getsize(DB_PATH) if os.path.exists(DB_PATH) else 0
    return {
        "total": row["total"],
        "oldest_ts": row["oldest_ts"],
        "newest_ts": row["newest_ts"],
        "db_size_bytes": db_size,
        "max_messages": MAX_MESSAGES,
        "max_age_days": MAX_AGE_DAYS,
    }


@app.get("/api/v1/topics", dependencies=[Depends(verify_api_key)])
def get_topics():
    with closing(get_db()) as conn:
        rows = conn.execute(
            "SELECT topic, COUNT(*) as count, MAX(ts) as last_seen FROM messages GROUP BY topic ORDER BY count DESC"
        ).fetchall()
    return {"topics": [dict(r) for r in rows]}


@app.get("/api/v1/messages", dependencies=[Depends(verify_api_key)])
def get_messages(
    topic: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    from_ts: Optional[int] = Query(None),
    to_ts: Optional[int] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    clauses = []
    params: list = []

    if topic:
        clauses.append("topic = ?")
        params.append(topic)
    if search:
        clauses.append("(topic LIKE ? OR payload LIKE ?)")
        params.extend([f"%{search}%", f"%{search}%"])
    if from_ts is not None:
        clauses.append("ts >= ?")
        params.append(from_ts)
    if to_ts is not None:
        clauses.append("ts <= ?")
        params.append(to_ts)

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    with closing(get_db()) as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM messages {where}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM messages {where} ORDER BY ts DESC LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()
    return {
        "total": total,
        "messages": [dict(r) for r in rows],
    }


@app.post("/api/v1/replay", dependencies=[Depends(verify_api_key)])
def replay_message(body: ReplayRequest):
    if _mqtt_client is None or not _mqtt_connected:
        raise HTTPException(status_code=503, detail="MQTT client not ready")
    if body.qos not in (0, 1, 2):
        raise HTTPException(status_code=400, detail="Invalid QoS level")
    payload_bytes = (body.payload or "").encode("utf-8")
    info = _mqtt_client.publish(
        body.topic, payload_bytes, qos=body.qos, retain=body.retain
    )
    if info.rc != mqtt.MQTT_ERR_SUCCESS:
        raise HTTPException(status_code=500, detail=f"Publish failed rc={info.rc}")
    return {"status": "published", "topic": body.topic}


@app.delete("/api/v1/messages", dependencies=[Depends(verify_api_key)])
def clear_history():
    with closing(get_db()) as conn:
        conn.execute("DELETE FROM messages")
        conn.commit()
    return {"status": "cleared"}


@app.get("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=1007)
