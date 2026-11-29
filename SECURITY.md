# Security Policy

## Supported Versions

The following versions of BunkerM are currently supported with security updates:

| Version | Supported          |
| ------- | ------------------ |
| 2.x     | :white_check_mark: |
| 1.x     | :x:                |
| < 1.0   | :x:                |

## Reporting a Vulnerability

I take the security of BunkerM seriously. If you believe you've found a security vulnerability, please follow these steps:

1. **Do not disclose the vulnerability publicly** until it has been addressed.
2. **Submit your findings** via email to [m.idrissi@bunkeriot.com](mailto:m.idrissi@bunkeriot.com) with the subject line "BunkerM Security Vulnerability".
3. **Include detailed information** about the vulnerability:
   - Description of the issue
   - Steps to reproduce
   - Potential impact
   - Version of BunkerM where you discovered the issue
   - Any relevant screenshots or logs

### What to Expect

- **Initial Response**: I aim to acknowledge receipt of your vulnerability report within 48 hours.
- **Status Updates**: You will receive updates as I work on addressing the vulnerability.
- **Resolution Timeframe**: My goal is to resolve critical vulnerabilities within 14 days of verification.
- **Credit**: With your permission, I will credit you for the discovery in the release notes.

### Security Architecture & Hardening

- **Single ingress BFF proxy**: All external web & API requests terminate at Nginx on port `2000` and flow through the Next.js server, which enforces HttpOnly session verification (`AUTH_SECRET` HMAC-SHA256 + `tokenVersion` revocation) and admin RBAC before forwarding requests to internal `127.0.0.1` backend services with `X-API-Key`.
- **No default/fallback runtime secrets**: `start.sh` generates strong cryptographic secrets in `/nextjs/data/.auth_secret` and `/nextjs/data/.api_key` (`0600`) when explicit environment secrets are not provided.
- **Dynamic Security & Mosquitto hardening**: Anonymous MQTT access is disabled by default (`allow_anonymous false`), all default dynsec ACLs deny access unless granted explicitly, `mosquitto.conf` updates validate listener/directive allowlists, and `MQTT_PASSWORD` can initialize the `bunker` dynsec admin hash on first run.
- **Credential rotation**: Always rotate `AUTH_SECRET`, `API_KEY`, `MQTT_PASSWORD`, and any cloud bridge certificates before deploying a fork or after exposing secrets in git history.
