import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException
from httpx import ASGITransport, AsyncClient

APP_ROOT = Path(__file__).resolve().parent.parent / "app"


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, str(file_path))
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.asyncio
async def test_common_auth_rejects_missing_wrong_and_default_and_supports_rotation(
    tmp_path, monkeypatch
):
    from common import auth

    key_file = tmp_path / ".api_key"
    monkeypatch.setenv("API_KEY_FILE", str(key_file))
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("BUNKERM_API_KEY", raising=False)

    # Rejects default placeholder even if configured in env
    monkeypatch.setenv("API_KEY", auth.DEFAULT_API_KEY)
    with pytest.raises(HTTPException) as exc_info:
        await auth.verify_api_key("default_api_key_replace_in_production")
    assert exc_info.value.status_code == 503

    # Writes initial rotated key to file
    key_file.write_text("first-rotated-key-123456\n", encoding="utf-8")
    assert await auth.verify_api_key("first-rotated-key-123456") == "first-rotated-key-123456"

    with pytest.raises(HTTPException) as bad_exc:
        await auth.verify_api_key("wrong-key")
    assert bad_exc.value.status_code == 403

    with pytest.raises(HTTPException) as missing_exc:
        await auth.verify_api_key(None)
    assert missing_exc.value.status_code == 403

    # Hot-rotates key file with new content and ensures old key is rejected
    import os
    import time

    key_file.write_text("second-rotated-key-abcdef\n", encoding="utf-8")
    now = time.time_ns() + 1_000_000_000
    os.utime(key_file, ns=(now, now))

    with pytest.raises(HTTPException) as old_exc:
        await auth.verify_api_key("first-rotated-key-123456")
    assert old_exc.value.status_code == 403
    assert await auth.verify_api_key("second-rotated-key-abcdef") == "second-rotated-key-abcdef"


def test_common_files_validation_guards(tmp_path):
    from common.files import reject_newlines, safe_join, validate_identifier

    assert safe_join(tmp_path, "bridge.conf") == (tmp_path / "bridge.conf").resolve()
    for malicious in ("../escape.conf", "/etc/passwd", "sub/dir.conf", "..", "."):
        with pytest.raises(ValueError):
            safe_join(tmp_path, malicious)

    assert validate_identifier("sensor_01-prod.edge") == "sensor_01-prod.edge"
    for bad_id in ("-rf", "--help", "../admin", "bad id", "a/b", "a\\b", ""):
        with pytest.raises(ValueError):
            validate_identifier(bad_id)

    assert reject_newlines("safe_value_123") == "safe_value_123"
    for injected in ("ok\nplugin /tmp/evil.so", "ok\rallow_anonymous true", "ok\x00bad"):
        with pytest.raises(ValueError):
            reject_newlines(injected)


def test_mosquitto_config_blocks_directive_injection_and_accepts_extra_listener(monkeypatch, tmp_path):
    config_dir = APP_ROOT / "config"
    if str(config_dir) not in sys.path:
        sys.path.insert(0, str(config_dir))
    monkeypatch.setenv("MOSQUITTO_BACKUP_DIR", str(tmp_path / "mosq_bak"))
    mosq_cfg = _load_module("mosquitto_config_test", config_dir / "mosquitto_config.py")

    # Strips user-supplied 'plugin' override and rejects disallowed/multiline directives
    stripped = mosq_cfg.generate_mosquitto_conf({"plugin": "/tmp/evil.so"}, [{"port": 1900}])
    assert "/tmp/evil.so" not in stripped
    assert "plugin /usr/lib/mosquitto_dynamic_security.so" in stripped

    with pytest.raises(ValueError):
        mosq_cfg.generate_mosquitto_conf({"auth_plugin": "/tmp/evil.so"}, [{"port": 1900}])
    with pytest.raises(ValueError):
        mosq_cfg.generate_mosquitto_conf({"allow_anonymous": "false\nplugin /tmp/evil.so"}, [{"port": 1900}])

    # Accepts port 1900 + extra valid listener
    rendered = mosq_cfg.generate_mosquitto_conf(
        {"allow_anonymous": False, "max_connections": 200},
        [
            {"port": 1900, "bind_address": "0.0.0.0", "max_connections": -1},
            {"port": 1884, "bind_address": "127.0.0.1", "max_connections": 50},
        ],
    )
    assert "listener 1900 0.0.0.0" in rendered
    assert "listener 1884 127.0.0.1" in rendered
    assert "plugin /usr/lib/mosquitto_dynamic_security.so" in rendered


def test_dynsec_config_preserves_existing_bunker_admin_hash(monkeypatch, tmp_path):
    config_dir = APP_ROOT / "config"
    if str(config_dir) not in sys.path:
        sys.path.insert(0, str(config_dir))
    monkeypatch.setenv("DYNSEC_BACKUP_DIR", str(tmp_path / "dyn_bak"))
    dynsec_path = tmp_path / "dynamic-security.json"
    monkeypatch.setenv("DYNSEC_JSON_PATH", str(dynsec_path))
    dynsec_cfg = _load_module("dynsec_config_test", config_dir / "dynsec_config.py")
    dynsec_cfg.DYNSEC_JSON_PATH = str(dynsec_path)

    live_data = {
        "defaultACLAccess": {
            "publishClientSend": False,
            "publishClientReceive": False,
            "subscribe": False,
            "unsubscribe": False,
        },
        "clients": [
            {
                "username": "bunker",
                "textname": "Live Admin",
                "roles": [{"rolename": "admin"}],
                "password": "CUSTOM_LIVE_HASHED_PASSWORD==",
                "salt": "CUSTOM_SALT==",
                "iterations": 100000,
            }
        ],
        "groups": [],
        "roles": [],
    }
    dynsec_path.write_text(json.dumps(live_data), encoding="utf-8")

    imported = {
        "clients": [
            {
                "username": "bunker",
                "password": "OVERWRITE_ATTEMPT",
                "salt": "BAD_SALT",
                "iterations": 1,
                "roles": [],
            },
            {"username": "device1", "roles": [{"rolename": "reader"}]},
        ],
        "roles": [{"rolename": "reader", "acls": []}],
        "groups": [],
    }

    merged = dynsec_cfg.merge_dynsec_configs(imported)
    bunker_client = next(c for c in merged["clients"] if c["username"] == "bunker")
    assert bunker_client["password"] == "CUSTOM_LIVE_HASHED_PASSWORD=="
    assert bunker_client["iterations"] == 100000
    assert any(c["username"] == "device1" for c in merged["clients"])


@pytest.mark.asyncio
async def test_history_api_and_clientlogs_require_api_key(monkeypatch, tmp_path):
    key_file = tmp_path / ".api_key"
    key_file.write_text("valid-test-key-xyz987", encoding="utf-8")
    monkeypatch.setenv("API_KEY_FILE", str(key_file))
    monkeypatch.setenv("HISTORY_DB_PATH", str(tmp_path / "hist.db"))
    monkeypatch.setenv("BROKER_LOG_PATH", str(tmp_path / "mosquitto.log"))
    monkeypatch.setenv("CLIENT_LOG_PATH", str(tmp_path / "api_activity.log"))

    history_mod = _load_module("history_api_test", APP_ROOT / "history-api" / "main.py")
    clientlogs_mod = _load_module("clientlogs_test", APP_ROOT / "clientlogs" / "main.py")

    async with AsyncClient(transport=ASGITransport(app=history_mod.app), base_url="http://test") as h_client:
        unauth_resp = await h_client.get("/api/v1/messages")
        assert unauth_resp.status_code == 403
        health_resp = await h_client.get("/health")
        assert health_resp.status_code == 200

    async with AsyncClient(transport=ASGITransport(app=clientlogs_mod.app), base_url="http://localhost") as c_client:
        unauth_resp = await c_client.get("/api/v1/events")
        assert unauth_resp.status_code == 403
        health_resp = await c_client.get("/health")
        assert health_resp.status_code == 200


@pytest.mark.asyncio
async def test_connector_agent_alert_forwarder_and_tools_paths():
    from connector_agent.alert_forwarder import AlertForwarder, SMART_ANOMALY_URL
    from connector_agent.tools import anomalies as anomalies_tool
    from connector_agent.tools import metrics as metrics_tool

    assert SMART_ANOMALY_URL == "http://127.0.0.1:8100"

    sent_payloads = []

    async def fake_send(payload):
        sent_payloads.append(payload)

    forwarder = AlertForwarder(fake_send)

    mock_resp = MagicMock()
    mock_resp.is_success = True
    mock_resp.status_code = 201  # Non-200 2xx success must be accepted via is_success
    mock_resp.json.return_value = {
        "alerts": [
            {
                "id": "a1",
                "severity": "critical",
                "entity_type": "topic",
                "entity_id": "factory/temp",
                "anomaly_type": "z_score",
                "score": 4.2,
                "message": "High spike",
                "created_at": "2026-01-01T00:00:00Z",
            }
        ]
    }

    mock_http = AsyncMock()
    mock_http.get.return_value = mock_resp
    mock_cm = AsyncMock()
    mock_cm.__aenter__.return_value = mock_http
    mock_cm.__aexit__.return_value = False

    with patch("connector_agent.alert_forwarder.httpx.AsyncClient", return_value=mock_cm):
        with patch("connector_agent.alert_forwarder.get_current_api_key", return_value="k"):
            await forwarder._poll()

    assert len(sent_payloads) == 1
    assert sent_payloads[0]["type"] == "anomaly_alert"
    mock_http.get.assert_awaited_once()
    assert mock_http.get.call_args.args[0] == "http://127.0.0.1:8100/alerts"

    # Verify tool endpoints match smart-anomaly routes (/anomalies and /metrics)
    tool_resp = MagicMock()
    tool_resp.json.return_value = {"items": []}
    tool_resp.raise_for_status.return_value = None
    tool_http = AsyncMock()
    tool_http.get.return_value = tool_resp
    tool_cm = AsyncMock()
    tool_cm.__aenter__.return_value = tool_http
    tool_cm.__aexit__.return_value = False

    with patch("connector_agent.tools.anomalies.httpx.AsyncClient", return_value=tool_cm):
        await anomalies_tool.handle({"limit": 5}, "test-key")
    assert tool_http.get.call_args.args[0] == "http://127.0.0.1:8100/anomalies"

    with patch("connector_agent.tools.metrics.httpx.AsyncClient", return_value=tool_cm):
        await metrics_tool.handle({"topic": "factory/temp", "window": "1h"}, "test-key")
    assert tool_http.get.call_args.args[0] == "http://127.0.0.1:8100/metrics"
