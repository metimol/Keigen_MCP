from __future__ import annotations

import base64
import hashlib
import inspect
import json
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pytest
from anyio.abc import TaskStatus
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from keigen_mcp.config import ENV_VARS, Settings
from keigen_mcp.kleinanzeigen import categories as _catalog
from keigen_mcp.kleinanzeigen.client import (
    ADS_NS,
    LOCATIONS_NS,
    SEARCH_META_NS,
    KleinanzeigenAPI,
)

CAT_NS = "{http://www.ebayclassifiedsgroup.com/schema/category/v1}categories"
SINGLE_AD_NS = "{http://www.ebayclassifiedsgroup.com/schema/ad/v1}ad"


class FakeResponse:
    """Minimal async-compatible HTTP response mock."""

    def __init__(
        self,
        status_code: int = 200,
        json_data: Any = None,
        text: str | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        if text is not None:
            self.text = text
        elif json_data is not None:
            self.text = json.dumps(json_data)
        else:
            self.text = ""

    def json(self) -> Any:
        if isinstance(self._json_data, Exception):
            raise self._json_data
        if self._json_data is None and self.text:
            return json.loads(self.text)
        return self._json_data

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}: {self.text[:120]}")


class FakeSession:
    """Mock curl_cffi AsyncSession recording requests and dispatching responses."""

    def __init__(self, responder=None) -> None:
        self.responder = responder
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def get(
        self,
        url: str,
        params: dict[str, Any] | None = None,
        headers: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> FakeResponse:
        call = {
            "url": url,
            "params": dict(params) if params else {},
            "headers": dict(headers) if headers else {},
            "timeout": timeout,
        }
        self.calls.append(call)
        if self.responder is None:
            return FakeResponse(404, {"error": "no responder configured"})
        result = self.responder(url, call["params"], call["headers"])
        if inspect.isawaitable(result):
            result = await result
        if isinstance(result, Exception):
            raise result
        return result

    async def close(self) -> None:
        self.closed = True


def sample_categories_payload() -> dict[str, Any]:
    return {
        CAT_NS: {
            "value": {
                "category": [
                    {
                        "id-name": {"value": "Alle Kategorien"},
                        "localized-name": {"value": "Alle Kategorien"},
                        "category": [
                            {
                                "id": "195",
                                "id-name": {"value": "Immobilien"},
                                "localized-name": {"value": "Immobilien"},
                                "category": [
                                    {
                                        "id": "203",
                                        "id-name": {"value": "Mietwohnungen"},
                                        "localized-name": {"value": "Mietwohnungen"},
                                    },
                                    {
                                        "id": "205",
                                        "id-name": {"value": "Häuser zur Miete"},
                                        "localized-name": {"value": "Häuser zur Miete"},
                                    },
                                    {
                                        "id": "299",
                                        "id-name": {"value": "Sonstiges"},
                                        "localized-name": {"value": "Sonstiges"},
                                    },
                                ],
                            },
                            {
                                "id": "210",
                                "id-name": {"value": "Auto, Rad & Boot"},
                                "localized-name": {"value": "Auto, Rad & Boot"},
                                "category": [
                                    {
                                        "id": "217",
                                        "id-name": {"value": "Fahrräder & Zubehör"},
                                        "localized-name": {"value": "Fahrräder & Zubehör"},
                                    },
                                    {
                                        "id": "241",
                                        "id-name": {"value": "Sonstiges"},
                                        "localized-name": {"value": "Sonstiges"},
                                    },
                                ],
                            },
                            {
                                "id": "161",
                                "id-name": {"value": "Elektronik"},
                                "localized-name": {"value": "Elektronik"},
                                "category": [
                                    {
                                        "id": "173",
                                        "id-name": {"value": "Handy & Telefon"},
                                        "localized-name": {"value": "Handy & Telefon"},
                                    },
                                    {
                                        "id": "278",
                                        "id-name": {"value": "Notebooks"},
                                        "localized-name": {"value": "Notebooks"},
                                    },
                                ],
                            },
                        ],
                    }
                ]
            }
        }
    }


def sample_locations_payload() -> dict[str, Any]:
    return {
        LOCATIONS_NS: {
            "value": {
                "location": [
                    {
                        "id": {"value": "3331"},
                        "localized-name": {"value": "Berlin"},
                        "location": [
                            {
                                "id": {"value": "3335"},
                                "localized-name": {"value": "Berlin - Mitte"},
                            },
                            {
                                "id": {"value": "3337"},
                                "localized-name": {"value": "10115 Berlin"},
                            },
                        ],
                    }
                ]
            }
        }
    }


def sample_ad_dict(
    ad_id: str = "123456789",
    title: str = "Schöne Wohnung &amp; Balkon",
    description: str = "Ruhige Lage &quot;Mitte&quot;, keine Haustiere",
    amount: str | None = "1150",
    size_qm: str = "65",
    rooms: str = "2.5",
) -> dict[str, Any]:
    return {
        "id": ad_id,
        "title": {"value": title},
        "description": {"value": description},
        "price": {
            "amount": {"value": amount} if amount is not None else None,
            "price-type": {"value": "FIXED"},
        },
        "ad-address": {
            "state": {"value": "Berlin"},
            "zip-code": {"value": "10115"},
            "latitude": {"value": "52.532"},
            "longitude": {"value": "13.384"},
        },
        "attributes": {
            "attribute": [
                {
                    "name": "wohnung_mieten.qm",
                    "localized-label": "Wohnfläche",
                    "value": [{"value": size_qm}],
                },
                {
                    "name": "wohnung_mieten.zimmer",
                    "localized-label": "Zimmer",
                    "value": [{"value": rooms}],
                },
            ]
        },
        "link": [
            {"rel": "self", "href": f"https://api.kleinanzeigen.de/api/ads/{ad_id}.json"},
            {
                "rel": "self-public-website",
                "href": f"https://www.kleinanzeigen.de/s-anzeige/{ad_id}",
            },
        ],
        "pictures": {
            "picture": [
                {
                    "link": [
                        {"rel": "teaser", "href": f"https://img.example/{ad_id}_sm.jpg"},
                        {"rel": "XXL", "href": f"https://img.example/{ad_id}_xxl.jpg"},
                    ]
                }
            ]
        },
        "search-distance": {"display-distance": {"value": "2 km"}},
        "start-date-time": {"value": "2026-12-01T10:00:00.000+0100"},
        "poster-type": {"value": "PRIVATE"},
    }


def sample_ads_payload(
    ads: list[dict[str, Any]] | dict[str, Any] | None = None,
    total: int | None = None,
) -> dict[str, Any]:
    if ads is None:
        ads = [
            sample_ad_dict(ad_id="101", title="Altbauwohnung Mitte", amount="1200"),
            sample_ad_dict(
                ad_id="102",
                title="Tauschwohnung Kreuzberg",
                description="Nur Tausch gegen 4 Zimmer",
                amount="900",
            ),
        ]
    if total is None:
        total = len(ads) if isinstance(ads, list) else 1
    return {
        ADS_NS: {
            "value": {
                "paging": {"numFound": total},
                "ad": ads,
            }
        }
    }


def sample_single_ad_payload(ad_id: str = "123456789") -> dict[str, Any]:
    return {SINGLE_AD_NS: {"value": sample_ad_dict(ad_id=ad_id)}}


def sample_search_metadata_payload() -> dict[str, Any]:
    return {
        SEARCH_META_NS: {
            "value": {
                "priceType": {
                    "localized-label": "Preistyp",
                    "type": "ENUM",
                    "search-param": "priceType",
                    "supported-value": [
                        {"value": "FIXED", "localized-label": "Festpreis"},
                        {"value": "NEGOTIABLE", "localized-label": "VB"},
                    ],
                },
                "adType": {
                    "localized-label": "Angebotstyp",
                    "type": "ENUM",
                    "search-param": "adType",
                    "supported-value": {
                        "value": "OFFERED",
                        "localized-label": "Angebote",
                    },
                },
                "minPrice": {
                    "localized-label": "Mindestpreis",
                    "type": "INTEGER",
                    "search-param": "minPrice",
                },
            }
        }
    }


def make_mock_api(responder=None) -> tuple[KleinanzeigenAPI, FakeSession]:
    """Create a KleinanzeigenAPI wired to an in-memory FakeSession."""
    if responder is None:

        def default_responder(url: str, _params: dict, _headers: dict) -> FakeResponse:
            if url.endswith("/api/categories.json"):
                return FakeResponse(200, sample_categories_payload())
            if url.endswith("/api/locations.json"):
                return FakeResponse(200, sample_locations_payload())
            if url.endswith("/api/ads.json"):
                return FakeResponse(200, sample_ads_payload())
            if "/api/ads/search-metadata/" in url:
                return FakeResponse(200, sample_search_metadata_payload())
            if "/api/ads/" in url:
                ad_id = url.rsplit("/", 1)[-1].removesuffix(".json")
                return FakeResponse(200, sample_single_ad_payload(ad_id=ad_id))
            return FakeResponse(404, {"error": f"unhandled url {url}"})

        responder = default_responder

    session = FakeSession(responder)
    api = KleinanzeigenAPI(
        rate_limit=0.0,
        app_version="2026.23.1",
        timeout=5,
        max_retries=2,
        basic_user="test-user",
        basic_pw="test-password",
        session=session,
    )
    return api, session


def build_test_app(settings: Settings, api_client: KleinanzeigenAPI | None = None):
    """Build the ASGI app injecting a mocked KleinanzeigenAPI if provided."""
    from keigen_mcp import app as app_mod

    sig = inspect.signature(app_mod.create_app)
    kwargs: dict[str, Any] = {}
    if api_client is not None:
        if "api_provider" in sig.parameters:
            kwargs["api_provider"] = api_client
        elif "api_client" in sig.parameters:
            kwargs["api_client"] = api_client
        elif "api" in sig.parameters:
            kwargs["api"] = api_client
    return app_mod.create_app(settings, **kwargs)


def make_pkce_pair() -> tuple[str, str]:
    """Return (code_verifier, code_challenge) using RFC 7636 S256."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


@asynccontextmanager
async def app_lifespan(app):
    """Drive Starlette ASGI lifespan events around ASGITransport tests."""
    startup_complete = anyio.Event()
    shutdown_send, shutdown_recv = anyio.create_memory_object_stream(1)
    startup_error: BaseException | None = None
    sent_startup = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_startup
        if not sent_startup:
            sent_startup = True
            return {"type": "lifespan.startup"}
        return await shutdown_recv.receive()

    async def send(message: dict[str, Any]) -> None:
        nonlocal startup_error
        msg_type = message["type"]
        if msg_type == "lifespan.startup.complete":
            startup_complete.set()
        elif msg_type == "lifespan.startup.failed":
            startup_error = RuntimeError(message.get("message", "ASGI lifespan startup failed"))
            startup_complete.set()

    async def run_lifespan(
        *,
        task_status: TaskStatus[None] = anyio.TASK_STATUS_IGNORED,
    ) -> None:
        nonlocal startup_error
        task_status.started()
        try:
            await app(
                {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}},
                receive,
                send,
            )
        except BaseException as exc:
            if not startup_complete.is_set():
                startup_error = exc
                startup_complete.set()
            raise

    async with anyio.create_task_group() as tg:
        await tg.start(run_lifespan)
        await startup_complete.wait()
        if startup_error is not None:
            raise startup_error
        try:
            yield
        finally:
            try:
                await shutdown_send.send({"type": "lifespan.shutdown"})
            finally:
                await shutdown_send.aclose()
                await shutdown_recv.aclose()


@asynccontextmanager
async def open_mcp_session(
    app,
    *,
    headers: dict[str, str] | None = None,
    base_url: str = "http://testserver",
):
    """Open an MCP Streamable HTTP ClientSession over ASGI transport."""
    async with (
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app),
            base_url=base_url,
            headers=headers or {},
        ) as http_client,
        streamable_http_client(
            f"{base_url}/mcp",
            http_client=http_client,
        ) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        yield session


@pytest.fixture(autouse=True)
def _reset_categories_cache():
    _catalog.clear_categories()
    yield
    _catalog.clear_categories()


@pytest.fixture
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear all keigen_mcp environment variables for deterministic config tests."""
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def oauth_data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "oauth_data"
    d.mkdir(parents=True, exist_ok=True)
    return d
