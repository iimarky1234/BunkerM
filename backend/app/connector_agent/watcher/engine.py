"""
MQTT Watcher Engine — runs on the BunkerM side.
"""

import asyncio
import json
import logging
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

import paho.mqtt.client as mqtt

_APP_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.config import (  # noqa: E402
    get_mqtt_host,
    get_mqtt_password,
    get_mqtt_port,
    get_mqtt_username,
)

logger = logging.getLogger(__name__)

FireCallback = Callable[[str, str, str], Awaitable[None]]


class WatcherEngine:
    def __init__(self, on_fire: FireCallback, client_id: str = "bunkerm-ai-watcher"):
        self._lock = threading.Lock()
        self._watchers: dict[str, dict] = {}
        self._cooldowns: dict[str, datetime] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._on_fire = on_fire
        self._subscribed_topics: set[str] = set()
        self._stop_event = threading.Event()
        self._connected = False

        self._client = mqtt.Client(
            client_id=client_id,
            clean_session=True,
            protocol=mqtt.MQTTv311,
        )
        self._client.username_pw_set(get_mqtt_username(), get_mqtt_password())
        self._client.on_connect = self._on_connect
        self._client.on_disconnect = self._on_disconnect
        self._client.on_message = self._on_message

    def _connect_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._client.connect(get_mqtt_host(), get_mqtt_port(), keepalive=60)
                self._client.loop_forever()
            except Exception as exc:
                logger.warning("Watcher engine MQTT retry in 3s: %s", exc)
            self._stop_event.wait(3)

    def start(self, loop: asyncio.AbstractEventLoop):
        self._loop = loop
        self._stop_event.clear()
        threading.Thread(target=self._connect_loop, daemon=True).start()
        logger.info(
            "Watcher engine connecting to MQTT broker at %s:%s",
            get_mqtt_host(),
            get_mqtt_port(),
        )

    def stop(self):
        self._stop_event.set()
        try:
            self._client.disconnect()
        except Exception:
            pass

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        if rc == 0:
            self._connected = True
            logger.info("Watcher engine MQTT connected")
            with self._lock:
                topics = list(self._subscribed_topics)
            for topic in topics:
                client.subscribe(topic)
        else:
            self._connected = False
            logger.warning("Watcher engine MQTT connect failed rc=%s", rc)

    def _on_disconnect(self, client, userdata, rc, properties=None):
        self._connected = False
        logger.warning("Watcher engine MQTT disconnected rc=%s", rc)

    def _on_message(self, client, userdata, msg):
        if self._loop is None:
            return
        topic = msg.topic
        try:
            payload = msg.payload.decode("utf-8", errors="replace")
        except Exception:
            return
        asyncio.run_coroutine_threadsafe(self._process(topic, payload), self._loop)

    async def _process(self, topic: str, payload: str):
        with self._lock:
            watchers_snapshot = list(self._watchers.items())

        for watcher_id, w in watchers_snapshot:
            if not w.get("active", True) or w["topic"] != topic:
                continue

            last_fired = self._cooldowns.get(watcher_id)
            if last_fired:
                elapsed = (datetime.now(timezone.utc) - last_fired).total_seconds()
                if elapsed < w.get("cooldown_seconds", 10):
                    continue

            try:
                value = _extract_value(payload, w.get("condition_field"))
                if not _evaluate(value, w["condition_operator"], w["condition_value"]):
                    continue
            except Exception:
                continue

            now_iso = datetime.now(timezone.utc).isoformat()
            rendered = (
                w.get("response_template", "Watcher fired on {{topic}}: {{value}}")
                .replace("{{value}}", str(value))
                .replace("{{topic}}", topic)
                .replace("{{timestamp}}", now_iso)
            )
            self._cooldowns[watcher_id] = datetime.now(timezone.utc)

            if w.get("one_shot", False):
                with self._lock:
                    self._watchers.pop(watcher_id, None)
                    self._maybe_unsubscribe_locked(topic)

            logger.info("Watcher %s fired: %s", watcher_id, rendered[:80])
            await self._on_fire(watcher_id, rendered, w.get("created_by", "webchat:web"))

    def sync(self, watchers: list[dict]):
        with self._lock:
            old_topics = {w["topic"] for w in self._watchers.values()}
            self._watchers = {w["id"]: w for w in watchers if w.get("active", True)}
            self._cooldowns = {}
            new_topics = {w["topic"] for w in self._watchers.values()}

            for topic in old_topics - new_topics:
                if self._connected:
                    self._client.unsubscribe(topic)
                self._subscribed_topics.discard(topic)

            for topic in new_topics - old_topics:
                if self._connected:
                    self._client.subscribe(topic)
                self._subscribed_topics.add(topic)

        logger.info("Watcher sync: %d active watchers", len(self._watchers))

    def add(self, watcher: dict):
        watcher_id = watcher["id"]
        topic = watcher["topic"]
        with self._lock:
            self._watchers[watcher_id] = watcher
            if topic not in self._subscribed_topics:
                if self._connected:
                    self._client.subscribe(topic)
                self._subscribed_topics.add(topic)
        logger.info("Watcher added: %s -> %s", watcher_id, topic)

    def remove(self, watcher_id: str):
        with self._lock:
            watcher = self._watchers.pop(watcher_id, None)
            self._cooldowns.pop(watcher_id, None)
            if watcher:
                self._maybe_unsubscribe_locked(watcher["topic"])
        logger.info("Watcher removed: %s", watcher_id)

    def _maybe_unsubscribe_locked(self, topic: str):
        still_needed = any(w["topic"] == topic for w in self._watchers.values())
        if not still_needed:
            if self._connected:
                self._client.unsubscribe(topic)
            self._subscribed_topics.discard(topic)


def _extract_value(payload: str, field: str | None):
    if field is None:
        try:
            return float(payload.strip())
        except ValueError:
            return payload.strip()
    data = json.loads(payload)
    for key in field.split("."):
        data = data[key]
    return data


def _evaluate(value, operator: str, condition_value: str) -> bool:
    if operator == "any_change":
        return True
    try:
        nv = float(value)
        nc = float(condition_value)
        if operator == ">":
            return nv > nc
        if operator == "<":
            return nv < nc
        if operator == ">=":
            return nv >= nc
        if operator == "<=":
            return nv <= nc
        if operator == "==":
            return nv == nc
        if operator == "!=":
            return nv != nc
    except (ValueError, TypeError):
        sv = str(value)
        if operator == "==":
            return sv == condition_value
        if operator == "!=":
            return sv != condition_value
        if operator == "contains":
            return condition_value in sv
        if operator == "starts_with":
            return sv.startswith(condition_value)
    return False
