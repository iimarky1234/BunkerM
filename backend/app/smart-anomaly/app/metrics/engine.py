import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.connection import AsyncSessionLocal
from app.database.models import DEFAULT_TENANT_ID, MetricsAggregate
from app.metrics.queries import compute_window_stats, get_distinct_entities

logger = logging.getLogger(__name__)

WINDOWS = {
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
}


async def _upsert_metric(
    db: AsyncSession,
    tenant_id: uuid.UUID,
    entity_type: str,
    entity_id: str,
    window: str,
    field_name: str,
    mean: float | None,
    std: float | None,
    count: int,
) -> None:
    """Atomically upsert a MetricsAggregate row using dialect ON CONFLICT."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    dialect_name = db.bind.dialect.name if db.bind is not None else "sqlite"
    insert_fn = pg_insert if dialect_name == "postgresql" else sqlite_insert

    stmt = insert_fn(MetricsAggregate).values(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        entity_type=entity_type,
        entity_id=entity_id,
        window=window,
        field_name=field_name,
        mean=mean,
        std=std,
        count=count,
        computed_at=now,
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=["tenant_id", "entity_id", "window", "field_name"],
        set_={
            "mean": mean,
            "std": std,
            "count": count,
            "computed_at": now,
        },
    )
    await db.execute(stmt)
    await db.commit()


async def compute_metrics(tenant_id: uuid.UUID = DEFAULT_TENANT_ID) -> None:
    """Compute metrics for all active topics across all windows."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    async with AsyncSessionLocal() as db:
        entity_ids = await get_distinct_entities(
            db, tenant_id, "topic", now - timedelta(hours=24)
        )
        for entity_id in entity_ids:
            for window_label, delta in WINDOWS.items():
                since = now - delta
                stats = await compute_window_stats(
                    db, tenant_id, "topic", entity_id, since
                )
                for field_name, (mean, std, count) in stats.items():
                    try:
                        await _upsert_metric(
                            db,
                            tenant_id,
                            "topic",
                            entity_id,
                            window_label,
                            field_name,
                            mean,
                            std,
                            count,
                        )
                    except Exception as exc:
                        logger.warning(
                            "upsert_metric failed %s/%s/%s: %s",
                            entity_id,
                            window_label,
                            field_name,
                            exc,
                        )
                        await db.rollback()


async def run_metrics_loop() -> None:
    while True:
        try:
            await compute_metrics()
        except Exception as exc:
            logger.error("metrics loop error: %s", exc)
        await asyncio.sleep(60)
