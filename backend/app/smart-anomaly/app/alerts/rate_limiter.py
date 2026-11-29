import uuid
from datetime import datetime, timedelta, timezone


class AlertRateLimiter:
    """In-memory deduplication: one alert per (tenant_id, entity_id, anomaly_type) per cooldown window."""

    def __init__(self, max_entries: int = 1000) -> None:
        self._last_alert: dict[tuple, datetime] = {}
        self._max_entries = max_entries

    def should_alert(
        self,
        tenant_id: uuid.UUID,
        entity_id: str,
        anomaly_type: str,
        cooldown_minutes: int = 5,
    ) -> bool:
        key = (tenant_id, entity_id, anomaly_type)
        now = datetime.now(timezone.utc)
        window = timedelta(minutes=cooldown_minutes)

        if len(self._last_alert) >= self._max_entries:
            cutoff = now - window
            self._last_alert = {
                k: ts for k, ts in self._last_alert.items() if ts >= cutoff
            }

        last = self._last_alert.get(key)
        if last and (now - last) < window:
            return False
        self._last_alert[key] = now
        return True

    def reset(self) -> None:
        self._last_alert.clear()


rate_limiter = AlertRateLimiter()
