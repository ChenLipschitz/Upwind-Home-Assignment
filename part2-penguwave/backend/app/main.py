"""Application factory. Run with: uvicorn app.main:create_app --factory --port 3001"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api import auth_router, events_router, users_router
from app.api.error_handlers import ErrorHandlers
from app.api.middleware import OriginCheckMiddleware, SecurityHeadersMiddleware
from app.config import Settings
from app.container import Container
from app.repositories.event_repository import EventRepository
from app.seed import Seeder


def create_app(settings: Settings | None = None, events: EventRepository | None = None) -> FastAPI:
    settings = settings or Settings()
    container = Container(settings, events)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        container.database.create_schema()
        Seeder(container.database, container.hasher, settings).seed_if_empty()
        yield
        container.database.dispose()

    docs = settings.enable_docs
    app = FastAPI(
        title="PenguWave API",
        lifespan=lifespan,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    app.state.container = container

    ErrorHandlers.register(app)
    app.add_middleware(OriginCheckMiddleware, allowed_origins=settings.allowed_origins)
    app.add_middleware(SecurityHeadersMiddleware)
    for module in (auth_router, events_router, users_router):
        app.include_router(module.router)
    return app
