from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from keigen_mcp.kleinanzeigen import categories as _catalog
from keigen_mcp.kleinanzeigen.client import (
    ADS_NS,
    KleinanzeigenAPI,
    KleinanzeigenAPIError,
    Listing,
)
from tests.conftest import (
    FakeResponse,
    FakeSession,
    make_mock_api,
    sample_ad_dict,
    sample_ads_payload,
    sample_categories_payload,
    sample_locations_payload,
    sample_single_ad_payload,
)


def test_import_safe_without_kleinanzeigen_env_vars() -> None:
    env = {
        k: v for k, v in os.environ.items() if k not in {"APP_USER", "APP_PASSWORD", "APP_VERSION"}
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import keigen_mcp.kleinanzeigen as k; "
                "from keigen_mcp.kleinanzeigen.client import KleinanzeigenAPI, KleinanzeigenAPIError; "
                "api = KleinanzeigenAPI(); "
                "assert api is not None"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Import failed without APP_* env vars: {proc.stderr}"


@pytest.mark.asyncio
async def test_missing_credentials_without_session_raises_api_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in ("APP_USER", "APP_PASSWORD", "APP_VERSION"):
        monkeypatch.delenv(var, raising=False)

    api = KleinanzeigenAPI(
        rate_limit=0.0,
        app_version="",
        basic_user=None,
        basic_pw=None,
        session=None,
    )
    try:
        with pytest.raises(KleinanzeigenAPIError, match="APP_VERSION|APP_USER|APP_PASSWORD"):
            await api.get_ad("123456")
    finally:
        await api.close()


@pytest.mark.asyncio
async def test_injected_session_works_without_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in ("APP_USER", "APP_PASSWORD"):
        monkeypatch.delenv(var, raising=False)

    session = FakeSession(
        lambda url, params, headers: FakeResponse(200, sample_single_ad_payload("987654"))
    )
    api = KleinanzeigenAPI(
        rate_limit=0.0,
        basic_user=None,
        basic_pw=None,
        session=session,
    )
    listing = await api.get_ad("987654")
    assert listing.id == "987654"
    await api.close()
    assert session.closed is False  # caller owns injected session


def test_parse_ad_extracts_fields_and_unescapes_html() -> None:
    raw = sample_ad_dict(
        ad_id="555111",
        title="Fahrrad &amp; Helm",
        description="Top Zustand &quot;wie neu&quot;",
        amount="250",
        size_qm="42",
        rooms="1.5",
    )
    listing = KleinanzeigenAPI._parse_ad(raw)

    assert isinstance(listing, Listing)
    assert listing.id == "555111"
    assert listing.title == "Fahrrad & Helm"
    assert listing.description == 'Top Zustand "wie neu"'
    assert listing.price == 250.0
    assert listing.price_type == "FIXED"
    assert listing.city == "Berlin"
    assert listing.zip_code == "10115"
    assert listing.latitude == 52.532
    assert listing.longitude == 13.384
    assert listing.size_m2 == 42.0
    assert listing.rooms == 1.5
    assert listing.url == "https://www.kleinanzeigen.de/s-anzeige/555111"
    assert listing.images == ["https://img.example/555111_xxl.jpg"]
    assert listing.distance == "2 km"
    assert listing.attributes["Wohnfläche"] == "42"
    assert listing.to_dict()["id"] == "555111"

    raw_no_price = sample_ad_dict(amount=None)
    assert KleinanzeigenAPI._parse_ad(raw_no_price).price is None


@pytest.mark.asyncio
async def test_search_page_handles_single_dict_and_list() -> None:
    single_payload = sample_ads_payload(
        ads=sample_ad_dict(ad_id="777"),
        total=1,
    )
    api, session = make_mock_api(lambda url, params, headers: FakeResponse(200, single_payload))

    total, listings = await api.search_page(
        category_id="203",
        location_id="3331",
        distance_km=10,
        min_price=500,
        max_price=1500,
        q="Balkon",
        sort_type="PRICE_ASCENDING",
        page=0,
        size=25,
    )

    assert total == 1
    assert [item.id for item in listings] == ["777"]
    sent = session.calls[-1]["params"]
    assert sent["categoryId"] == "203"
    assert sent["locationId"] == "3331"
    assert sent["distance"] == 10
    assert sent["minPrice"] == 500
    assert sent["maxPrice"] == 1500
    assert sent["q"] == "Balkon"
    assert sent["sortType"] == "PRICE_ASCENDING"


@pytest.mark.asyncio
async def test_search_page_handles_null_ad_and_close_handles_non_callable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    null_ad_payload = {ADS_NS: {"value": {"paging": {"numFound": 0}, "ad": None}}}
    api_null, _ = make_mock_api(lambda _url, _params, _headers: FakeResponse(200, null_ad_payload))
    total, listings = await api_null.search_page(q="leer")
    assert total == 0
    assert listings == []

    for fake_session in (SimpleNamespace(), SimpleNamespace(close="not-callable")):
        monkeypatch.setattr(
            "keigen_mcp.kleinanzeigen.client.AsyncSession",
            lambda session_obj=fake_session, **_: session_obj,
        )
        owned_api = KleinanzeigenAPI(
            rate_limit=0.0,
            app_version="2026.23.1",
            basic_user="u",
            basic_pw="p",
        )
        await owned_api.close()
        with pytest.raises(KleinanzeigenAPIError, match="closed"):
            await owned_api.get_ad("123")


@pytest.mark.asyncio
async def test_search_invokes_sync_and_async_on_progress_callbacks() -> None:
    def responder(_url: str, params: dict, _headers: dict) -> FakeResponse:
        page = params["page"]
        return FakeResponse(
            200,
            sample_ads_payload(ads=[sample_ad_dict(ad_id=str(page + 1))], total=2),
        )

    api, _ = make_mock_api(responder)
    sync_calls: list[tuple[int, int, int]] = []
    async_calls: list[tuple[int, int, int]] = []

    def on_sync(page: int, total_pages: int, count: int) -> None:
        sync_calls.append((page, total_pages, count))

    async def on_async(page: int, total_pages: int, count: int) -> None:
        async_calls.append((page, total_pages, count))

    listings_sync = await api.search(pages=2, size=1, on_progress=on_sync)
    listings_async = await api.search(pages=2, size=1, on_progress=on_async)

    assert [item.id for item in listings_sync] == ["1", "2"]
    assert [item.id for item in listings_async] == ["1", "2"]
    assert sync_calls == [(1, 2, 1), (2, 2, 2)]
    assert async_calls == [(1, 2, 1), (2, 2, 2)]


@pytest.mark.asyncio
async def test_search_pagination_exclude_and_location_id() -> None:
    page_calls: list[dict] = []

    def responder(url: str, params: dict, _headers: dict) -> FakeResponse:
        if url.endswith("/api/locations.json"):
            return FakeResponse(200, sample_locations_payload())
        if url.endswith("/api/ads.json"):
            page_calls.append(params)
            page = params["page"]
            if page == 0:
                return FakeResponse(
                    200,
                    sample_ads_payload(
                        ads=[
                            sample_ad_dict(ad_id="1", title="Schönes Rad"),
                            sample_ad_dict(
                                ad_id="2",
                                title="Defektes Rad",
                                description="Bastlerware",
                            ),
                        ],
                        total=4,
                    ),
                )
            if page == 1:
                return FakeResponse(
                    200,
                    sample_ads_payload(
                        ads=[
                            sample_ad_dict(ad_id="1", title="Schönes Rad"),
                            sample_ad_dict(
                                ad_id="3",
                                title="Citybike",
                                description="Kein TAUSCH",
                            ),
                            sample_ad_dict(ad_id="4", title="Rennrad"),
                        ],
                        total=4,
                    ),
                )
        return FakeResponse(404, {})

    api, _ = make_mock_api(responder)
    listings = await api.search(
        location="10115",
        exclude=["defekt", "tausch"],
        pages=3,
        size=2,
        sort_by_price=True,
    )

    # Page 0 + Page 1 cover total=4 (size=2 -> 2 * 2 >= 4 stops before page 2)
    assert len(page_calls) == 2
    assert page_calls[0]["locationId"] == "3331"
    assert page_calls[0]["sortType"] == "PRICE_ASCENDING"
    assert [item.id for item in listings] == ["1", "4"]

    # Direct location_id skips resolve_location (no exclude filter -> both page-0 ads)
    page_calls.clear()
    direct = await api.search(location_id="9999", pages=1, size=2)
    assert page_calls[0]["locationId"] == "9999"
    assert [item.id for item in direct] == ["1", "2"]

    # Validation errors
    with pytest.raises(ValueError):
        await api.search(location="10115", location_id="3331")
    with pytest.raises(ValueError):
        await api.search(location="Berlin")
    with pytest.raises(ValueError):
        await api.search(category="203", category_id=203)


@pytest.mark.asyncio
async def test_search_rentals_default_and_custom_category_id() -> None:
    seen_categories: list[str | None] = []

    def responder(_url: str, params: dict, _headers: dict) -> FakeResponse:
        seen_categories.append(str(params.get("categoryId")))
        return FakeResponse(200, sample_ads_payload(ads=[sample_ad_dict(ad_id="11")], total=1))

    api, _ = make_mock_api(responder)
    await api.search_rentals()
    await api.search_rentals(category_id=205)

    assert seen_categories == ["203", "205"]


@pytest.mark.asyncio
async def test_resolve_location_api_web_fallback_and_errors() -> None:
    # 1. API path flattens nested tree & single dict
    api, _ = make_mock_api()
    locs = await api.resolve_location("Berlin")
    assert locs == [
        ("3331", "Berlin"),
        ("3335", "Berlin - Mitte"),
        ("3337", "10115 Berlin"),
    ]

    # 2. Fallback to website when API returns 401
    def fallback_responder(url: str, _params: dict, _headers: dict) -> FakeResponse:
        if "/api/locations.json" in url:
            return FakeResponse(401, {"error": "rotated"})
        if "/s-ort-empfehlungen.json" in url:
            return FakeResponse(
                200,
                {"_0": "Ganz Deutschland", "_3331": "Berlin", "_6443": "München"},
            )
        return FakeResponse(404, {})

    api_fb, _ = make_mock_api(fallback_responder)
    locs_fb = await api_fb.resolve_location("Berlin")
    assert locs_fb == [("3331", "Berlin"), ("6443", "München")]

    # 3. Web fallback non-200 or non-dict JSON raises KleinanzeigenAPIError
    def bad_web_status(url: str, _params: dict, _headers: dict) -> FakeResponse:
        if "/api/locations.json" in url:
            return FakeResponse(500, {})
        return FakeResponse(503, text="Service Unavailable")

    api_bad_status, _ = make_mock_api(bad_web_status)
    with pytest.raises(KleinanzeigenAPIError):
        await api_bad_status.resolve_location("Berlin")

    def bad_web_shape(url: str, _params: dict, _headers: dict) -> FakeResponse:
        if "/api/locations.json" in url:
            return FakeResponse(401, {})
        return FakeResponse(200, ["not", "a", "dict"])

    api_bad_shape, _ = make_mock_api(bad_web_shape)
    with pytest.raises(KleinanzeigenAPIError):
        await api_bad_shape.resolve_location("Berlin")


@pytest.mark.asyncio
async def test_categories_catalog_loading_resolution_and_ambiguity() -> None:
    assert _catalog.is_loaded() is False
    with pytest.raises(RuntimeError):
        _catalog.all_categories()

    cat_calls = 0

    def responder(url: str, _params: dict, _headers: dict) -> FakeResponse:
        nonlocal cat_calls
        if url.endswith("/api/categories.json"):
            cat_calls += 1
            return FakeResponse(200, sample_categories_payload())
        return FakeResponse(404, {})

    api, _ = make_mock_api(responder)
    await api.ensure_categories()
    assert _catalog.is_loaded() is True
    assert cat_calls == 1

    # Second call should use cache without fetching again
    await api.ensure_categories()
    assert cat_calls == 1

    cat_203 = api.get_category("203")
    assert cat_203 is not None
    assert cat_203.name == "Mietwohnungen"
    assert cat_203.real_estate is True
    cat_217 = api.get_category("217")
    assert cat_217 is not None
    assert cat_217.real_estate is False
    assert api.get_category("999999") is None

    matches = api.find_categories("Fahrräder")
    assert matches and matches[0].id == "217"

    assert api.resolve_category("Mietwohnungen") == "203"
    assert api.resolve_category("217") == "217"
    assert api.resolve_category(None) is None

    # Ambiguous exact match ("Sonstiges" exists in two branches)
    with pytest.raises(ValueError, match="ambiguous"):
        api.resolve_category("Sonstiges")

    # Unknown category
    with pytest.raises(ValueError, match="Unknown category"):
        api.resolve_category("Raumschiffe")

    _catalog.clear_categories()
    assert _catalog.is_loaded() is False


@pytest.mark.asyncio
async def test_search_metadata_parsing_and_validation() -> None:
    api, _ = make_mock_api()
    await api.ensure_categories()

    meta = await api.search_metadata(category="Mietwohnungen")
    assert meta["priceType"]["values"] == [
        ("FIXED", "Festpreis"),
        ("NEGOTIABLE", "VB"),
    ]
    assert meta["adType"]["values"] == [("OFFERED", "Angebote")]
    assert "values" not in meta["minPrice"]

    with pytest.raises(ValueError):
        await api.search_metadata(category="Mietwohnungen", category_id="203")
    with pytest.raises(ValueError):
        await api.search_metadata()


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [401, 403, 404])
async def test_http_client_errors_raise_immediately_without_retry(
    status_code: int,
) -> None:
    attempts = 0

    def responder(_url: str, _params: dict, _headers: dict) -> FakeResponse:
        nonlocal attempts
        attempts += 1
        return FakeResponse(status_code, text="denied or missing")

    session = FakeSession(responder)
    api = KleinanzeigenAPI(
        rate_limit=0.0,
        max_retries=3,
        basic_user="u",
        basic_pw="p",
        session=session,
    )
    with pytest.raises(KleinanzeigenAPIError) as exc_info:
        await api.get_ad("123")

    assert exc_info.value.status_code == status_code
    assert attempts == 1


@pytest.mark.asyncio
async def test_http_429_and_5xx_retries_then_succeeds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("asyncio.sleep", AsyncMock())
    statuses = [429, 503, 200]
    attempts = 0

    def responder(_url: str, _params: dict, _headers: dict) -> FakeResponse:
        nonlocal attempts
        code = statuses[attempts]
        attempts += 1
        if code == 200:
            return FakeResponse(200, sample_single_ad_payload("321"))
        return FakeResponse(code, text="temporary error")

    session = FakeSession(responder)
    api = KleinanzeigenAPI(
        rate_limit=0.0,
        max_retries=3,
        basic_user="u",
        basic_pw="p",
        session=session,
    )
    listing = await api.get_ad("321")
    assert listing.id == "321"
    assert attempts == 3

    # Exhausting max_retries raises KleinanzeigenAPIError
    always_500 = FakeSession(lambda u, p, h: FakeResponse(500, text="boom"))
    api_fail = KleinanzeigenAPI(
        rate_limit=0.0,
        max_retries=2,
        basic_user="u",
        basic_pw="p",
        session=always_500,
    )
    with pytest.raises(KleinanzeigenAPIError):
        await api_fail.get_ad("321")
    assert len(always_500.calls) == 2


def test_multi_event_loop_lock_safety() -> None:
    api, _ = make_mock_api()

    async def call_once() -> str:
        await api.ensure_categories()
        ad = await api.get_ad("111")
        return ad.id

    assert asyncio.run(call_once()) == "111"
    assert asyncio.run(call_once()) == "111"
