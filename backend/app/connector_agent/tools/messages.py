import httpx

HISTORY_URL = "http://127.0.0.1:1007"
TIMEOUT = 5.0


async def handle(params: dict, api_key: str) -> dict:
    """Get recent MQTT messages from history-api service."""
    topic = params.get("topic")
    limit = params.get("limit", 20)

    query_params: dict = {"limit": limit}
    if topic:
        query_params["topic"] = topic

    async with httpx.AsyncClient(timeout=TIMEOUT) as client:
        resp = await client.get(
            f"{HISTORY_URL}/api/v1/messages",
            params=query_params,
            headers={"X-API-Key": api_key},
        )
        resp.raise_for_status()
        return resp.json()
