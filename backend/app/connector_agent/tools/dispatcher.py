import logging
import sys
from pathlib import Path

import httpx

_APP_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.auth import get_current_api_key  # noqa: E402
from connector_agent.tools import (  # noqa: E402
    acl,
    anomalies,
    messages,
    metrics,
    publish,
    topic_tree,
)

logger = logging.getLogger(__name__)

DYNSEC_URL = "http://127.0.0.1:1000"
AI_CLIENT_ID = "BunkerAI"


def _get_current_api_key() -> str:
    return get_current_api_key()


HANDLERS = {
    "get_topic_tree": topic_tree.handle,
    "query_metrics": metrics.handle,
    "get_anomalies": anomalies.handle,
    "get_recent_messages": messages.handle,
    "publish_message": publish.handle,
    "list_clients": acl.handle_list_clients,
    "get_client": acl.handle_get_client,
    "create_client": acl.handle_create_client,
    "delete_client": acl.handle_delete_client,
    "disable_client": acl.handle_disable_client,
    "enable_client": acl.handle_enable_client,
    "list_roles": acl.handle_list_roles,
    "get_role": acl.handle_get_role,
    "create_role": acl.handle_create_role,
    "delete_role": acl.handle_delete_role,
    "list_groups": acl.handle_list_groups,
    "get_group": acl.handle_get_group,
    "create_group": acl.handle_create_group,
    "delete_group": acl.handle_delete_group,
    "add_client_role": acl.handle_add_client_role,
    "remove_client_role": acl.handle_remove_client_role,
    "add_client_to_group": acl.handle_add_client_to_group,
    "remove_client_from_group": acl.handle_remove_client_from_group,
    "add_group_role": acl.handle_add_group_role,
    "remove_group_role": acl.handle_remove_group_role,
    "add_role_acl": acl.handle_add_role_acl,
    "remove_role_acl": acl.handle_remove_role_acl,
}


async def _is_client_disabled() -> bool:
    api_key = _get_current_api_key()
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            r = await client.get(
                f"{DYNSEC_URL}/api/v1/clients/{AI_CLIENT_ID}",
                headers={"X-API-Key": api_key},
            )
            if r.status_code == 200:
                return r.json().get("client", {}).get("disabled", False)
    except Exception as exc:
        logger.warning("Could not check BunkerAI client status: %s", exc)
    return False


async def dispatch(tool_name: str, params: dict, api_key: str) -> dict:
    handler = HANDLERS.get(tool_name)
    if not handler:
        return {"success": False, "error": f"Unknown tool: {tool_name}"}

    resolved_key = _get_current_api_key() or api_key

    if await _is_client_disabled():
        return {
            "success": False,
            "error": "BunkerAI client is disabled. Enable it in ACL -> Clients to allow tool execution.",
        }

    try:
        data = await handler(params, resolved_key)
        return {"success": True, "data": data}
    except Exception as exc:
        logger.exception("Tool '%s' raised an exception", tool_name)
        return {"success": False, "error": str(exc)}
