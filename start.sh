#!/bin/sh
set -eu

# Ensure required runtime directories exist with tight permissions
mkdir -p \
    /run/nginx \
    /var/run \
    /var/log/mosquitto \
    /var/log/api \
    /var/log/supervisor \
    /var/log/nginx \
    /var/lib/mosquitto/db \
    /var/lib/mosquitto/backups/dynsec \
    /var/lib/mosquitto/backups/mosquitto \
    /var/lib/mosquitto/monitor_data \
    /var/lib/history \
    /etc/mosquitto/conf.d \
    /nextjs/data

# Restore Mosquitto defaults when mounted volumes start empty (POSIX, no cp -n)
if [ ! -f /etc/mosquitto/mosquitto.conf ] && [ -f /defaults/mosquitto/mosquitto.conf ]; then
    cp /defaults/mosquitto/mosquitto.conf /etc/mosquitto/mosquitto.conf
fi

if [ -d /defaults/mosquitto/conf.d ]; then
    for src in /defaults/mosquitto/conf.d/*; do
        [ -e "$src" ] || continue
        dst="/etc/mosquitto/conf.d/$(basename "$src")"
        if [ ! -f "$dst" ]; then
            cp "$src" "$dst"
        fi
    done
fi

DYNSEC_INITIALIZED="false"
if [ ! -f /var/lib/mosquitto/dynamic-security.json ] && [ -f /defaults/mosquitto_data/dynamic-security.json ]; then
    cp /defaults/mosquitto_data/dynamic-security.json /var/lib/mosquitto/dynamic-security.json
    DYNSEC_INITIALIZED="true"
fi

# Bootstrap MQTT admin credentials in dynamic-security.json on first initialization
if [ "$DYNSEC_INITIALIZED" = "true" ] && [ -n "${MQTT_PASSWORD:-}" ] && [ "${MQTT_PASSWORD}" != "bunker" ]; then
    /opt/venv/bin/python - <<'PY'
import base64
import hashlib
import json
import os
import secrets

dynsec_path = "/var/lib/mosquitto/dynamic-security.json"
username = os.environ.get("MQTT_USERNAME") or "bunker"
password = os.environ["MQTT_PASSWORD"]
iterations = 100000
salt = secrets.token_bytes(12)
digest = hashlib.pbkdf2_hmac("sha512", password.encode("utf-8"), salt, iterations)

with open(dynsec_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)

clients = data.get("clients", [])
updated = False
for client in clients:
    if client.get("username") in (username, "bunker"):
        client["username"] = username
        client["password"] = base64.b64encode(digest).decode("ascii")
        client["salt"] = base64.b64encode(salt).decode("ascii")
        client["iterations"] = iterations
        updated = True
        break

if updated:
    tmp_path = dynsec_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp_path, dynsec_path)
PY
fi

# Ensure mosquitto_passwd exists cleanly with restrictive permissions
if [ ! -f /etc/mosquitto/mosquitto_passwd ]; then
    touch /etc/mosquitto/mosquitto_passwd
fi
chmod 640 /etc/mosquitto/mosquitto_passwd

# Enforce ownership and permissions for broker, history, logs, and Next.js data
chown -R mosquitto:mosquitto /var/lib/mosquitto /etc/mosquitto /var/log/mosquitto
chmod 750 /var/lib/mosquitto /var/lib/history /nextjs/data
chmod 640 /var/lib/mosquitto/dynamic-security.json 2>/dev/null || true

# Bootstrap persisted Next.js session signing secret
AUTH_SECRET_FILE="/nextjs/data/.auth_secret"
is_placeholder_secret() {
    case "${1:-}" in
        ""|"bunkerm-secret-please-change-in-production"|"replace_with_a_strong_random_secret"|"build-time-placeholder")
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

if is_placeholder_secret "${AUTH_SECRET:-}"; then
    if [ ! -s "$AUTH_SECRET_FILE" ]; then
        /opt/venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48), end="")' > "$AUTH_SECRET_FILE"
        chmod 600 "$AUTH_SECRET_FILE"
    fi
    AUTH_SECRET="$(cat "$AUTH_SECRET_FILE")"
fi
export AUTH_SECRET

# Bootstrap persisted internal API key & lock state (supports UI hot-rotation unless env-locked)
API_KEY_FILE="/nextjs/data/.api_key"
is_placeholder_api_key() {
    case "${1:-}" in
        ""|"default_api_key_replace_in_production"|"replace_with_a_strong_random_key")
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

if is_placeholder_api_key "${API_KEY:-}"; then
    if [ ! -s "$API_KEY_FILE" ]; then
        /opt/venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(36), end="")' > "$API_KEY_FILE"
        chmod 600 "$API_KEY_FILE"
    fi
    unset API_KEY
    export API_KEY_LOCKED="false"
else
    printf '%s' "$API_KEY" > "$API_KEY_FILE"
    chmod 600 "$API_KEY_FILE"
    export API_KEY_LOCKED="true"
fi

# Clean up stale PID files from an unclean container shutdown
rm -f /run/nginx/nginx.pid /var/run/supervisord.pid /var/run/supervisor.sock

exec /usr/bin/supervisord -n -c /etc/supervisor/conf.d/supervisord.conf
