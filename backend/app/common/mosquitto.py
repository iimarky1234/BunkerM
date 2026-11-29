"""Unified Mosquitto restart helper via supervisord."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from typing import Tuple

SUPERVISOR_CONFIG = "/etc/supervisor/conf.d/supervisord.conf"


def _build_restart_cmd() -> list[str]:
    if Path(SUPERVISOR_CONFIG).exists():
        return ["supervisorctl", "-c", SUPERVISOR_CONFIG, "restart", "mosquitto"]
    return ["supervisorctl", "restart", "mosquitto"]


def restart_mosquitto_sync(timeout: int = 15) -> Tuple[bool, str]:
    """Synchronously restart Mosquitto via supervisorctl."""
    cmd = _build_restart_cmd()
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        output = (res.stdout or res.stderr or "").strip()
        if res.returncode == 0:
            return True, output or "mosquitto restarted"
        return False, output or f"supervisorctl exited with code {res.returncode}"
    except Exception as exc:
        return False, str(exc)


async def restart_mosquitto(timeout: int = 15) -> Tuple[bool, str]:
    """Asynchronously restart Mosquitto via supervisorctl without blocking the event loop."""
    cmd = _build_restart_cmd()
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        output = (stdout.decode(errors="replace") or stderr.decode(errors="replace")).strip()
        if proc.returncode == 0:
            return True, output or "mosquitto restarted"
        return False, output or f"supervisorctl exited with code {proc.returncode}"
    except asyncio.TimeoutError:
        return False, "Timed out restarting mosquitto"
    except Exception as exc:
        return False, str(exc)
