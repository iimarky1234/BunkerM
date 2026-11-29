import asyncio
import logging
from collections import OrderedDict
from datetime import datetime, timezone

import httpx

from app.auth import get_active_api_key
from app.config import settings
from app.database.connection import AsyncSessionLocal
from app.database.models import DEFAULT_TENANT_ID, MessageMetadata
from app.ingestion.processor import _to_naive_utc, process_message
from app.ingestion.schema import IngestPayload

logger = logging.getLogger(__name__)

_MAX_SEEN_EVENTS = 10_000
_seen_event_ids: OrderedDict[str, None] = OrderedDict()
_last_seen_topics: dict[str, tuple[str, str]] = {}


def _mark_event_seen(event_id: str) -> bool:
    """Return True if already seen; otherwise record and cap size."""
    if not event_id:
        return False
    if event_id in _seen_event_ids:
        return True
    _seen_event_ids[event_id] = None
    if len(_seen_event_ids) > _MAX_SEEN_EVENTS:
        _seen_event_ids.popitem(last=False)
    return False


async def poll_topics() -> None:
    """Poll monitor-api for topic updates and ingest only changed messages."""
    url = f"{settings.BUNKERM_MONITOR_URL}/api/v1/topics"
    api_key = get_active_api_key()
    headers = {"X-API-Key": api_key} if api_key else {}

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            logger.warning("poll_topics failed: %s", exc)
            return

    topics = data if isinstance(data, list) else data.get("topics", [])

    async with AsyncSessionLocal() as db:
        for entry in topics:
            topic = entry.get("topic") or entry.get("name", "")
            if not topic:
                continue
            value = str(entry.get("value", entry.get("last_value", "")))
            ts_raw = str(entry.get("timestamp") or entry.get("last_seen") or "")

            # Skip unchanged entries so polling doesn't duplicate stale samples every 10s
            prev = _last_seen_topics.get(topic)
            if prev == (ts_raw, value):
                continue
            _last_seen_topics[topic] = (ts_raw, value)

            try:
                ts = _to_naive_utc(
                    datetime.fromisoformat(ts_raw)
                    if ts_raw
                    else datetime.now(timezone.utc)
                )
            except (ValueError, TypeError):
                ts = datetime.now(timezone.utc).replace(tzinfo=None)

            payload = IngestPayload(
                topic=topic,
                timestamp=ts,
                value=value,
                qos=int(entry.get("qos", 0)),
                retain=bool(entry.get("retained", entry.get("retain", False))),
            )
            try:
                await process_message(payload, db)
            except Exception as exc:
                logger.warning("process_message failed for topic %s: %s", topic, exc)
                await db.rollback()


async def poll_events() -> None:
    """Poll clientlogs-api for connection events and ingest them."""
    url = f"{settings.BUNKERM_CLIENTLOGS_URL}/api/v1/events"
    api_key = get_active_api_key()
    headers = {"X-API-Key": api_key} if api_key else {}

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            resp = await client.get(url, headers=headers)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            logger.warning("poll_events failed: %s", exc)
            return

    events = data if isinstance(data, list) else data.get("events", [])

    async with AsyncSessionLocal() as db:
        for event in events:
            event_id = str(event.get("id", ""))
            if _mark_event_seen(event_id):
                continue

            client_id = event.get("client_id", "")
            ts_raw = event.get("timestamp") or event.get("time")
            try:
                ts = _to_naive_utc(
                    datetime.fromisoformat(ts_raw)
                    if ts_raw
                    else datetime.now(timezone.utc)
                )
            except (ValueError, TypeError):
                ts = datetime.now(timezone.utc).replace(tzinfo=None)

            payload = IngestPayload(
                topic=f"$events/client/{client_id}" if client_id else "$events/client",
                client_id=client_id,
                timestamp=ts,
                value=event.get("event_type", ""),
            )
            try:
                record = MessageMetadata(
                    tenant_id=DEFAULT_TENANT_ID,
                    entity_type="client",
                    entity_id=client_id or "unknown",
                    topic=payload.topic,
                    client_id=client_id,
                    timestamp=ts,
                    raw_value=payload.value,
                    numeric_fields={},
                    metadata_={
                        "event_id": event_id,
                        "event_type": event.get("event_type", ""),
                    },
                )
                db.add(record)
                await db.commit()
            except Exception as exc:
                logger.warning("event ingest failed for client %s: %s", client_id, exc)
                await db.rollback()


async def run_topics_poller() -> None:
    while True:
        await poll_topics()
        await asyncio.sleep(settings.POLL_INTERVAL_TOPICS)


async def run_events_poller() -> None:
    while True:
        await poll_events()
        await asyncio.sleep(settings.POLL_INTERVAL_EVENTS)
