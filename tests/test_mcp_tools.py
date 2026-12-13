from __future__ import annotations

import json
from typing import Any

import pytest

from keigen_mcp.config import Settings
from tests.conftest import (
    FakeResponse,
    app_lifespan,
    build_test_app,
    make_mock_api,
    open_mcp_session,
    sample_categories_payload,
    sample_locations_payload,
    sample_search_metadata_payload,
    sample_single_ad_payload,
)

EXPECTED_TOOLS = {
    "search_listings",
    "search_rentals",
    "get_ad",
    "resolve_location",
    "find_categories",
    "get_category_filters",
}


def _parse_tool_result(result) -> Any:
    if getattr(result, "structured_content", None) is not None:
        return result.structured_content
    assert result.content, "Expected non-empty MCP tool content"
    return json.loads(result.content[0].text)


def _error_text(result) -> str:
    return " ".join(getattr(block, "text", "") for block in (result.content or [])).strip()


@pytest.mark.asyncio
async def test_list_tools_exposes_six_readonly_tools(oauth_data_dir) -> None:
    api, _ = make_mock_api()
    settings = Settings(mcp_auth_password="", oauth_data_dir=oauth_data_dir)
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app), open_mcp_session(app) as session:
        resp = await session.list_tools()

    names = {tool.name for tool in resp.tools}
    assert names == EXPECTED_TOOLS
    for tool in resp.tools:
        assert tool.annotations is not None, f"{tool.name} missing annotations"
        assert (
            tool.annotations.read_only_hint is True
        ), f"{tool.name} must advertise read_only_hint=True"
        assert tool.annotations.model_dump(by_alias=True).get("readOnlyHint") is True


@pytest.mark.asyncio
async def test_call_all_six_tools_end_to_end(oauth_data_dir) -> None:
    api, session_mock = make_mock_api()
    settings = Settings(mcp_auth_password="", oauth_data_dir=oauth_data_dir)
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app), open_mcp_session(app) as session:
        # 1. search_listings
        r_listings = await session.call_tool(
            "search_listings",
            {
                "q": "Wohnung",
                "location": "10115",
                "exclude": ["tausch"],
                "category_id": 203,
            },
        )
        assert not r_listings.is_error, _error_text(r_listings)
        d_listings = _parse_tool_result(r_listings)
        assert d_listings["count"] == 1
        assert d_listings["listings"][0]["id"] == "101"

        # 2. search_rentals (default category_id 203 + custom category_id 205)
        r_rentals = await session.call_tool(
            "search_rentals",
            {"location": "10115", "max_price": 1500},
        )
        assert not r_rentals.is_error, _error_text(r_rentals)
        d_rentals = _parse_tool_result(r_rentals)
        assert str(d_rentals["category_id"]) == "203"
        assert d_rentals["count"] == 2

        r_rentals_custom = await session.call_tool(
            "search_rentals",
            {"category_id": 205},
        )
        assert not r_rentals_custom.is_error, _error_text(r_rentals_custom)
        assert str(_parse_tool_result(r_rentals_custom)["category_id"]) == "205"

        # 3. get_ad
        r_ad = await session.call_tool("get_ad", {"ad_id": "987654321"})
        assert not r_ad.is_error, _error_text(r_ad)
        d_ad = _parse_tool_result(r_ad)
        assert d_ad["id"] == "987654321"
        assert d_ad["title"] == "Schöne Wohnung & Balkon"

        # 4. resolve_location
        r_loc = await session.call_tool("resolve_location", {"query": "Berlin"})
        assert not r_loc.is_error, _error_text(r_loc)
        d_loc = _parse_tool_result(r_loc)
        assert d_loc["query"] == "Berlin"
        assert d_loc["locations"][0] == {"id": "3331", "label": "Berlin"}

        # 5. find_categories
        r_cats_query = await session.call_tool("find_categories", {"query": "Mietwohnungen"})
        assert not r_cats_query.is_error, _error_text(r_cats_query)
        d_cats_query = _parse_tool_result(r_cats_query)
        assert d_cats_query["count"] >= 1
        assert d_cats_query["categories"][0]["id"] == "203"

        r_cats_id = await session.call_tool("find_categories", {"category_id": "217"})
        assert not r_cats_id.is_error, _error_text(r_cats_id)
        assert _parse_tool_result(r_cats_id)["categories"][0]["id"] == "217"

        # 6. get_category_filters
        r_filters = await session.call_tool("get_category_filters", {"category": "Mietwohnungen"})
        assert not r_filters.is_error, _error_text(r_filters)
        d_filters = _parse_tool_result(r_filters)
        assert str(d_filters["category_id"]) == "203"
        assert d_filters["filters"]["priceType"]["values"] == [
            {"value": "FIXED", "label": "Festpreis"},
            {"value": "NEGOTIABLE", "label": "VB"},
        ]

    assert any("/api/ads.json" in c["url"] for c in session_mock.calls)
    assert any("/api/categories.json" in c["url"] for c in session_mock.calls)


@pytest.mark.asyncio
async def test_call_tool_invalid_arguments_return_is_error(oauth_data_dir) -> None:
    api, _ = make_mock_api()
    settings = Settings(mcp_auth_password="", oauth_data_dir=oauth_data_dir)
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app), open_mcp_session(app) as session:
        bad_calls = [
            ("get_ad", {"ad_id": "not-digits"}),
            ("get_ad", {"ad_id": "   "}),
            ("search_listings", {"location": "Berlin"}),
            ("search_listings", {"location": "10115", "location_id": "3331"}),
            ("search_listings", {"min_price": 1000, "max_price": 500}),
            ("resolve_location", {"query": "   "}),
            ("get_category_filters", {}),
            (
                "get_category_filters",
                {"category": "Mietwohnungen", "category_id": 203},
            ),
        ]
        for tool_name, args in bad_calls:
            res = await session.call_tool(tool_name, args)
            assert res.is_error is True, f"Expected is_error=True for {tool_name}({args})"
            assert _error_text(res)


@pytest.mark.asyncio
async def test_call_tool_upstream_api_error_returns_is_error(oauth_data_dir) -> None:
    def error_responder(url: str, _params: dict, _headers: dict) -> FakeResponse:
        if url.endswith("/api/categories.json"):
            return FakeResponse(200, sample_categories_payload())
        if url.endswith("/api/locations.json"):
            return FakeResponse(200, sample_locations_payload())
        if "/api/ads/search-metadata/" in url:
            return FakeResponse(200, sample_search_metadata_payload())
        if "/api/ads/999.json" in url:
            return FakeResponse(404, text="ad not found")
        if url.endswith("/api/ads.json"):
            return FakeResponse(401, text="invalid basic auth")
        return FakeResponse(200, sample_single_ad_payload("1"))

    api, _ = make_mock_api(error_responder)
    settings = Settings(mcp_auth_password="", oauth_data_dir=oauth_data_dir)
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app), open_mcp_session(app) as session:
        r_not_found = await session.call_tool("get_ad", {"ad_id": "999"})
        assert r_not_found.is_error is True
        assert "404" in _error_text(r_not_found)

        r_unauthorized = await session.call_tool("search_listings", {"q": "rad"})
        assert r_unauthorized.is_error is True
        assert "401" in _error_text(r_unauthorized)
