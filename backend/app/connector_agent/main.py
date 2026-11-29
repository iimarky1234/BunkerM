"""
BunkerM Cloud connector agent.

Priority for API key / WS URL:
  1. Environment variables (BUNKERAI_API_KEY, BUNKERAI_WS_URL)
  2. Persistent config file written by the Settings UI
     (/nextjs/data/bunkerai_config.json)
"""

import asyncio
import json
import logging
import os
import sys
from pathlib import Path

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import get_current_api_key  # noqa: E402
from common.files import atomic_write_json  # noqa: E402
from connector_agent.client import ConnectorClient, STATUS_FILE  # noqa: E402

logging.basicConfig(
    level=logging.INFO, format="%(levelname)s [connector-agent] %(message)s"
)
logger = logging.getLogger(__name__)

CONFIG_FILE = Path("/nextjs/data/bunkerai_config.json")


def _load_config() -> tuple[str, str]:
    api_key = os.environ.get("BUNKERAI_API_KEY", "").strip()
    ws_url = os.environ.get("BUNKERAI_WS_URL", "wss://api.bunkerai.dev/connect").strip()

    if not api_key and CONFIG_FILE.exists():
        try:
            config = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            api_key = config.get("api_key", "").strip()
            if config.get("ws_url"):
                ws_url = str(config["ws_url"]).strip()
            logger.info("Loaded API key from config file.")
        except Exception as exc:
            logger.warning("Could not read config file: %s", exc)

    return api_key, ws_url


def main():
    api_key, ws_url = _load_config()

    if not api_key:
        logger.info("BUNKERAI_API_KEY not set — BunkerM Cloud agent inactive.")
        try:
            atomic_write_json(
                STATUS_FILE,
                {
                    "connected": False,
                    "tenant_id": None,
                    "tier": None,
                    "connected_at": None,
                },
                mode=0o600,
            )
        except Exception:
            pass
        sys.exit(0)

    allow_insecure = os.environ.get("ALLOW_INSECURE_WS", "").lower() == "true"
    if not ws_url.startswith("wss://") and not (
        allow_insecure and ws_url.startswith("ws://")
    ):
        logger.error("Refusing insecure WebSocket URL (must use wss://): %s", ws_url)
        sys.exit(1)

    client = ConnectorClient(
        api_key=api_key,
        ws_url=ws_url,
        internal_api_key=get_current_api_key(),
    )
    asyncio.run(client.run_forever())


if __name__ == "__main__":
    main()
