# Copyright (c) 2025 BunkerM
#
# Licensed under the Apache License, Version 2.0 (the "License");
# You may not use this file except in compliance with the License.
# http://www.apache.org/licenses/LICENSE-2.0
# Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.
#
# app/monitor/data_storage.py
import json
import logging
import os
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path

_APP_ROOT = str(Path(__file__).resolve().parent.parent)
if _APP_ROOT not in sys.path:
    sys.path.insert(0, _APP_ROOT)

from common.files import atomic_write_json  # noqa: E402

logger = logging.getLogger(__name__)


def _default_historical_path() -> str:
    data_dir = os.getenv("MONITOR_DATA_DIR", "/var/lib/mosquitto/monitor_data")
    return os.path.join(data_dir, "historical_data.json")


class HistoricalDataStorage:
    def __init__(self, filename: str | None = None):
        self.filename = filename or _default_historical_path()
        self.max_age_days = 7
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(self.filename), exist_ok=True)
        self.ensure_file_exists()

    def ensure_file_exists(self):
        with self._lock:
            if not os.path.exists(self.filename):
                self._save_unlocked(
                    {"daily_messages": [], "hourly": [], "daily": []}
                )

    def _load_unlocked(self):
        try:
            with open(self.filename, "r", encoding="utf-8") as f:
                data = json.load(f)
            data.setdefault("daily_messages", [])
            data.setdefault("hourly", [])
            data.setdefault("daily", [])
            return data
        except Exception as exc:
            logger.error("Error loading historical data: %s", exc)
            return {"daily_messages": [], "hourly": [], "daily": []}

    def _save_unlocked(self, data):
        try:
            atomic_write_json(self.filename, data, mode=0o640)
        except Exception as exc:
            logger.error("Error saving historical data: %s", exc)

    def load_data(self):
        with self._lock:
            return self._load_unlocked()

    def save_data(self, data):
        with self._lock:
            self._save_unlocked(data)

    def update_daily_messages(self, message_count: int):
        with self._lock:
            data = self._load_unlocked()
            current_date = datetime.now().strftime("%Y-%m-%d")
            for entry in data["daily_messages"]:
                if entry["date"] == current_date:
                    entry["count"] += message_count
                    break
            else:
                data["daily_messages"].append(
                    {"date": current_date, "count": message_count}
                )
            cutoff_date = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d")
            data["daily_messages"] = [
                e for e in data["daily_messages"] if e["date"] >= cutoff_date
            ]
            self._save_unlocked(data)

    def add_hourly_data(self, bytes_received: float, bytes_sent: float):
        with self._lock:
            data = self._load_unlocked()
            current_time = datetime.now().strftime("%Y-%m-%d %H:%M")
            data["hourly"].append(
                {
                    "timestamp": current_time,
                    "bytes_received": bytes_received,
                    "bytes_sent": bytes_sent,
                }
            )
            cutoff_time = (datetime.now() - timedelta(hours=24)).strftime(
                "%Y-%m-%d %H:%M"
            )
            data["hourly"] = [
                e for e in data["hourly"] if e["timestamp"] >= cutoff_time
            ]
            self._save_unlocked(data)

    def get_hourly_data(self):
        data = self.load_data()
        hourly_data = data.get("hourly", [])
        return {
            "timestamps": [entry["timestamp"] for entry in hourly_data],
            "bytes_received": [entry["bytes_received"] for entry in hourly_data],
            "bytes_sent": [entry["bytes_sent"] for entry in hourly_data],
        }

    def get_daily_messages(self):
        try:
            data = self.load_data()
            if not data["daily_messages"]:
                return {"dates": [], "counts": []}
            daily_data = sorted(data["daily_messages"], key=lambda x: x["date"])[-7:]
            return {
                "dates": [entry["date"] for entry in daily_data],
                "counts": [entry["count"] for entry in daily_data],
            }
        except Exception as exc:
            logger.error("Error getting daily messages: %s", exc)
            return {"dates": [], "counts": []}
