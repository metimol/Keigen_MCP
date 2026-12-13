"""Starlette ASGI application and Uvicorn runner for Keigen MCP."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import ASGIApp

from keigen_mcp.config import Settings
from keigen_mcp.kleinanzeigen.client import KleinanzeigenAPI
from keigen_mcp.oauth import BearerAuthASGI, OAuthStore, build_oauth_routes
from keigen_mcp.tools import ApiProvider, register_tools


def create_app(
    settings: Settings | None = None,
    *,
    api_provider: ApiProvider | None = None,
    oauth_store: OAuthStore | None = None,
) -> Starlette:
    """Create the Starlette ASGI app hosting /mcp, /health, and OAuth 2.1 endpoints."""
    resolved_settings = settings or Settings.from_env()

    owned_api: KleinanzeigenAPI | None = None
    if api_provider is None:
        owned_api = KleinanzeigenAPI(
            rate_limit=resolved_settings.kleinanzeigen_rate_limit,
            app_version=resolved_settings.app_version,
            timeout=resolved_settings.kleinanzeigen_timeout,
            max_retries=resolved_settings.kleinanzeigen_max_retries,
            basic_user=resolved_settings.app_user,
            basic_pw=resolved_settings.app_password,
        )
        resolved_api_provider: ApiProvider = owned_api
    else:
        resolved_api_provider = api_provider

    owned_store: OAuthStore | None = None
    resolved_store: OAuthStore | None = oauth_store
    if resolved_store is None and resolved_settings.auth_enabled:
        owned_store = OAuthStore(resolved_settings.oauth_data_dir)
        resolved_store = owned_store

    mcp = MCPServer("keigen-mcp")
    register_tools(mcp, resolved_api_provider)

    mcp_http_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=resolved_settings.mcp_stateless_http,
        json_response=resolved_settings.mcp_json_response,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    if resolved_settings.auth_enabled:
        assert resolved_store is not None
        mcp_asgi_app: ASGIApp = BearerAuthASGI(
            mcp_http_app,
            resolved_settings,
            resolved_store,
        )
    else:
        mcp_asgi_app = mcp_http_app

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "auth_enabled": resolved_settings.auth_enabled,
            }
        )

    routes: list[BaseRoute] = [
        Route("/health", health, methods=["GET"]),
        *build_oauth_routes(resolved_settings, resolved_store),
        Mount("/", app=mcp_asgi_app),
    ]

    def _cors_middleware(app: Any, /) -> Any:
        return CORSMiddleware(
            app,
            allow_origins=["*"],
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "Accept",
                "Mcp-Session-Id",
                "Mcp-Protocol-Version",
                "Last-Event-ID",
            ],
            expose_headers=["Mcp-Session-Id"],
        )

    middleware = [Middleware(_cors_middleware)]

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        try:
            async with mcp.session_manager.run():
                yield
        finally:
            if owned_api is not None:
                await owned_api.close()
            if owned_store is not None:
                owned_store.close()

    return Starlette(
        routes=routes,
        middleware=middleware,
        lifespan=lifespan,
    )


def main() -> None:
    """CLI / module entry point starting the Uvicorn ASGI server."""
    settings = Settings.from_env()
    log_level_name = "WARNING" if settings.log_level == "WARN" else settings.log_level
    logging.basicConfig(
        level=getattr(logging, log_level_name, logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    uvicorn.run(
        create_app(settings),
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level=log_level_name.lower(),
    )


__all__ = ["create_app", "main"]
