import asyncio
import logging
import os
import sys
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI
from sqlalchemy import delete

from app.auth import verify_api_key
from app.config import settings
from app.database.connection import AsyncSessionLocal, engine
from app.database.models import Alert, Anomaly, Base, DEFAULT_TENANT_ID, MessageMetadata, Tenant

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s [%(name)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)


async def _run_migrations() -> None:
    from alembic import command
    from alembic.config import Config

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", settings.DATABASE_URL)
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(None, command.upgrade, cfg, "head")


async def _ensure_default_tenant() -> None:
    from sqlalchemy import select

    async with AsyncSessionLocal() as db:
        result = await db.execute(select(Tenant).where(Tenant.id == DEFAULT_TENANT_ID))
        if not result.scalars().first():
            tenant = Tenant(
                id=DEFAULT_TENANT_ID,
                name="Default Community Tenant",
                tier="community",
            )
            db.add(tenant)
            await db.commit()
            logger.info("Created default tenant %s", DEFAULT_TENANT_ID)


async def _run_retention_loop() -> None:
    while True:
        await asyncio.sleep(3600)
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
            days=settings.RETENTION_DAYS
        )
        try:
            async with AsyncSessionLocal() as db:
                await db.execute(
                    delete(MessageMetadata).where(MessageMetadata.timestamp < cutoff)
                )
                await db.execute(delete(Alert).where(Alert.created_at < cutoff))
                await db.execute(delete(Anomaly).where(Anomaly.detected_at < cutoff))
                await db.commit()
        except Exception as exc:
            logger.warning("Retention cleanup failed: %s", exc)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.DATABASE_URL.startswith("sqlite"):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        logger.info("SQLite tables created")
    else:
        await _run_migrations()
        logger.info("Migrations complete")
    await _ensure_default_tenant()

    from app.anomaly.detector import run_anomaly_loop
    from app.ingestion.poller import run_events_poller, run_topics_poller
    from app.metrics.engine import run_metrics_loop

    tasks = [
        asyncio.create_task(run_topics_poller(), name="topics-poller"),
        asyncio.create_task(run_events_poller(), name="events-poller"),
        asyncio.create_task(run_metrics_loop(), name="metrics-loop"),
        asyncio.create_task(run_anomaly_loop(), name="anomaly-loop"),
        asyncio.create_task(_run_retention_loop(), name="retention-loop"),
    ]
    logger.info("Background tasks started")

    yield

    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    logger.info("Background tasks stopped")


_is_prod = os.getenv("ENV", "production").lower() == "production" and os.getenv(
    "ENABLE_DOCS", ""
).lower() != "true"

app = FastAPI(
    title="BunkerM AI Service",
    version="1.0.0",
    lifespan=lifespan,
    docs_url=None if _is_prod else "/docs",
    openapi_url=None if _is_prod else "/openapi.json",
)

from app.alerts.router import router as alerts_router  # noqa: E402
from app.anomaly.router import router as anomaly_router  # noqa: E402
from app.ingestion.router import router as ingestion_router  # noqa: E402
from app.license.feature_gate import require_feature  # noqa: E402
from app.metrics.router import router as metrics_router  # noqa: E402

auth_deps = [Depends(verify_api_key)]
app.include_router(ingestion_router, dependencies=auth_deps)
app.include_router(metrics_router, dependencies=auth_deps)
app.include_router(anomaly_router, dependencies=auth_deps)
app.include_router(alerts_router, dependencies=auth_deps)


@app.get("/health")
async def health():
    return {"status": "ok", "tier": settings.TIER}


@app.get("/assistant/query", dependencies=auth_deps)
async def assistant_query(_: None = require_feature("llm_assistant")):
    return {"result": "LLM response here"}
