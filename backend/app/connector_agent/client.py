"""
WebSocket client for BunkerM Cloud.
"""

import asyncio
import json
import logging
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx
import websockets

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import get_current_api_key  # noqa: E402
from common.files import atomic_write_json  # noqa: E402
from connector_agent.alert_forwarder import AlertForwarder  # noqa: E402
from connector_agent.tools import dispatcher  # noqa: E402
from connector_agent.watcher.engine import WatcherEngine  # noqa: E402

DYNSEC_URL = "http://127.0.0.1:1000"
AI_CLIENT_ID = "BunkerAI"

logger = logging.getLogger(__name__)
STATUS_FILE = Path("/nextjs/data/.bunkerai_status.json")


class ConnectorClient:
    MAX_BACKOFF = 60

    def __init__(self, api_key: str, ws_url: str, internal_api_key: str):
        self.api_key = api_key
        self.ws_url = ws_url
        self.internal_api_key = internal_api_key
        self._ws_ref = None

        async def _watcher_fire(
            watcher_id: str, rendered_message: str, created_by: str
        ):
            if self._ws_ref:
                await self._ws_ref.send(
                    json.dumps(
                        {
                            "type": "watcher_fired",
                            "watcher_id": watcher_id,
                            "message": rendered_message,
                            "created_by": created_by,
                        }
                    )
                )

        self._watcher_engine = WatcherEngine(
            on_fire=_watcher_fire, client_id="bunkerm-cloud-watcher"
        )

        async def _alert_send(payload: dict):
            if self._ws_ref:
                await self._ws_ref.send(json.dumps(payload))

        self._alert_forwarder = AlertForwarder(send_fn=_alert_send)

    async def run_forever(self):
        backoff = 2
        while True:
            try:
                await self._connect_and_serve()
                backoff = 2
            except ValueError as exc:
                logger.error(str(exc))
                self._write_status(connected=False)
                return
            except Exception as exc:
                logger.warning("Disconnected: %s. Reconnecting in %ss", exc, backoff)
                self._write_status(connected=False)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, self.MAX_BACKOFF)

    async def _ensure_ai_mqtt_client(self):
        for attempt in range(1, 6):
            headers = {"X-API-Key": get_current_api_key()}
            try:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    r = await client.get(
                        f"{DYNSEC_URL}/api/v1/clients/{AI_CLIENT_ID}", headers=headers
                    )
                    if (
                        r.status_code == 200
                        and r.json().get("client", {}).get("username") == AI_CLIENT_ID
                    ):
                        return

                    password = secrets.token_urlsafe(32)
                    await client.post(
                        f"{DYNSEC_URL}/api/v1/clients",
                        headers=headers,
                        json={"username": AI_CLIENT_ID, "password": password},
                    )
                    await client.post(
                        f"{DYNSEC_URL}/api/v1/clients/{AI_CLIENT_ID}/roles",
                        headers=headers,
                        json={"role_name": "admin"},
                    )
                    logger.info("Created MQTT client '%s' with admin role.", AI_CLIENT_ID)
                    return
            except Exception as exc:
                if attempt < 5:
                    logger.warning(
                        "Could not ensure AI MQTT client (attempt %d/5): %s", attempt, exc
                    )
                    await asyncio.sleep(3)
                else:
                    logger.warning("Could not ensure AI MQTT client after 5 attempts")

    async def _connect_and_serve(self):
        async with websockets.connect(self.ws_url) as ws:
            self._ws_ref = ws
            await ws.send(
                json.dumps(
                    {
                        "type": "auth",
                        "api_key": self.api_key,
                        "version": "1.0",
                    }
                )
            )

            resp = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
            if resp.get("type") == "auth_error":
                raise ValueError(
                    f"Auth failed: {resp.get('reason')} — check BUNKERAI_API_KEY"
                )

            tenant_id = resp.get("tenant_id")
            tier = resp.get("plan") or resp.get("tier", "unknown")
            logger.info("Connected to BunkerM Cloud. Tenant: %s Plan: %s", tenant_id, tier)
            self._write_status(connected=True, tenant_id=tenant_id, tier=tier)

            asyncio.create_task(self._ensure_ai_mqtt_client())
            self._watcher_engine.start(asyncio.get_running_loop())
            self._alert_forwarder.start()

            try:
                await asyncio.gather(
                    self._heartbeat(ws),
                    self._listen(ws),
                )
            finally:
                self._ws_ref = None
                self._watcher_engine.stop()
                self._alert_forwarder.stop()

    async def _listen(self, ws):
        async for raw in ws:
            try:
                msg = json.loads(raw)
                if not isinstance(msg, dict):
                    continue
            except json.JSONDecodeError:
                logger.warning("Ignoring malformed WebSocket frame")
                continue

            msg_type = msg.get("type")
            if msg_type == "tool_call":
                asyncio.create_task(self._handle_tool_call(ws, msg))
            elif msg_type == "pong":
                pass
            elif msg_type == "watcher_sync":
                self._watcher_engine.sync(msg.get("watchers", []))
            elif msg_type == "watcher_add":
                watcher = msg.get("watcher")
                if watcher:
                    self._watcher_engine.add(watcher)
            elif msg_type == "watcher_remove":
                watcher_id = msg.get("watcher_id")
                if watcher_id:
                    self._watcher_engine.remove(watcher_id)

    async def _handle_tool_call(self, ws, msg: dict):
        call_id = msg.get("call_id")
        tool_name = msg.get("tool")
        if not call_id or not tool_name:
            logger.warning("Ignoring malformed tool_call message: %s", msg)
            return

        result = await dispatcher.dispatch(
            tool_name=tool_name,
            params=msg.get("params") or {},
            api_key=get_current_api_key() or self.internal_api_key,
        )
        await ws.send(
            json.dumps(
                {
                    "type": "tool_result",
                    "call_id": call_id,
                    "success": result["success"],
                    "data": result.get("data"),
                    "error": result.get("error"),
                }
            )
        )

    async def _heartbeat(self, ws):
        while True:
            await asyncio.sleep(30)
            await ws.send(json.dumps({"type": "ping"}))

    def _write_status(
        self, connected: bool, tenant_id: str | None = None, tier: str | None = None
    ):
        try:
            atomic_write_json(
                STATUS_FILE,
                {
                    "connected": connected,
                    "tenant_id": tenant_id,
                    "tier": tier,
                    "connected_at": datetime.now(timezone.utc).isoformat()
                    if connected
                    else None,
                },
                mode=0o600,
            )
        except Exception as exc:
            logger.warning("Could not write status file: %s", exc)
