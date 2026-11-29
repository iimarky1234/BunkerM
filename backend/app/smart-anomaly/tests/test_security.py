import pytest

from app.ingestion.processor import _extract_numeric


@pytest.mark.asyncio
async def test_health_allows_unauthenticated(unauth_client):
    resp = await unauth_client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_protected_routes_require_api_key(unauth_client):
    for path in ("/anomalies", "/alerts"):
        resp = await unauth_client.get(path)
        assert resp.status_code == 403


@pytest.mark.asyncio
async def test_wrong_api_key_rejected(unauth_client):
    resp = await unauth_client.get("/anomalies", headers={"X-API-Key": "wrong-key"})
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_valid_api_key_allowed(client):
    resp = await client.get("/anomalies")
    assert resp.status_code == 200


def test_boolean_excluded_from_numeric_extraction():
    extracted = _extract_numeric('{"online": true, "alarm": false, "temp": 21.5}')
    assert extracted == {"temp": 21.5}
