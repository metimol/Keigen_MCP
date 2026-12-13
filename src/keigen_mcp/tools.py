"""MCP tool definitions and registration for Kleinanzeigen search and lookup."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from typing import Any, Literal, TypeAlias

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .kleinanzeigen.categories import resolve_category as _resolve_category
from .kleinanzeigen.client import KleinanzeigenAPI, KleinanzeigenAPIError

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)

ApiProvider: TypeAlias = (
    KleinanzeigenAPI | Callable[[], Awaitable[KleinanzeigenAPI]] | Callable[[], KleinanzeigenAPI]
)


def _normalize_optional_str(value: str | int | None) -> str | None:
    if value is None:
        return None
    cleaned = str(value).strip()
    return cleaned or None


def _validate_search_bounds(
    *,
    distance_km: int | None,
    min_price: int | None,
    max_price: int | None,
    pages: int,
    size: int,
) -> None:
    if distance_km is not None and distance_km < 0:
        raise ValueError("distance_km must be >= 0.")
    if min_price is not None and min_price < 0:
        raise ValueError("min_price must be >= 0.")
    if max_price is not None and max_price < 0:
        raise ValueError("max_price must be >= 0.")
    if min_price is not None and max_price is not None and max_price < min_price:
        raise ValueError("max_price must be >= min_price.")
    if not (1 <= pages <= 10):
        raise ValueError("pages must be between 1 and 10.")
    if not (1 <= size <= 50):
        raise ValueError("size must be between 1 and 50.")


def _validate_location_args(
    location: str | int | None,
    location_id: str | None,
) -> tuple[str | None, str | None]:
    loc_clean = _normalize_optional_str(location)
    loc_id_clean = _normalize_optional_str(location_id)
    if loc_clean is not None and loc_id_clean is not None:
        raise ValueError("Pass either 'location' or 'location_id', not both.")
    if loc_clean is not None and not loc_clean.isdigit():
        raise ValueError(
            "location must be a numeric German postal code (PLZ). "
            "Use resolve_location for place names."
        )
    return loc_clean, loc_id_clean


async def _resolve_api(api_provider: ApiProvider) -> Any:
    if hasattr(api_provider, "search") and hasattr(api_provider, "get_ad"):
        return api_provider
    if callable(api_provider):
        result = api_provider()
        if inspect.isawaitable(result):
            return await result
        return result
    raise RuntimeError("Invalid Kleinanzeigen API provider.")


def register_tools(mcp: MCPServer, api_provider: ApiProvider) -> None:
    """Register all 6 read-only Kleinanzeigen MCP tools on `mcp`."""

    @mcp.tool(
        name="search_listings",
        title="Search Kleinanzeigen listings",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def search_listings(
        q: str | None = None,
        location: str | int | None = None,
        location_id: str | None = None,
        category: str | None = None,
        category_id: int | str | None = None,
        distance_km: int | None = None,
        min_price: int | None = None,
        max_price: int | None = None,
        ad_type: Literal["OFFERED", "WANTED"] = "OFFERED",
        sort_type: Literal[
            "PRICE_ASCENDING",
            "PRICE_DESCENDING",
            "DATE_DESCENDING",
            "DISTANCE_ASCENDING",
        ]
        | None = None,
        sort_by_price: bool = False,
        exclude: list[str] | str | None = None,
        pages: int = 1,
        size: int = 25,
    ) -> dict[str, Any]:
        """Search Kleinanzeigen listings across categories and locations."""
        try:
            loc_clean, loc_id_clean = _validate_location_args(location, location_id)
            cat_clean = _normalize_optional_str(category)
            cat_id_clean = _normalize_optional_str(category_id)
            if cat_clean is not None and cat_id_clean is not None:
                raise ValueError("Pass either 'category' or 'category_id', not both.")
            if cat_id_clean is not None and not cat_id_clean.isdigit():
                raise ValueError("category_id must be a numeric category ID.")
            _validate_search_bounds(
                distance_km=distance_km,
                min_price=min_price,
                max_price=max_price,
                pages=pages,
                size=size,
            )

            api = await _resolve_api(api_provider)
            if cat_clean is not None and not cat_clean.isdigit():
                await api.ensure_categories()

            q_clean = _normalize_optional_str(q)
            listings = await api.search(
                location=loc_clean,
                location_id=loc_id_clean,
                q=q_clean,
                exclude=exclude,
                category=cat_clean,
                category_id=cat_id_clean,
                distance_km=distance_km,
                min_price=min_price,
                max_price=max_price,
                ad_type=ad_type,
                sort_type=sort_type,
                pages=pages,
                size=size,
                sort_by_price=sort_by_price,
            )
            return {
                "count": len(listings),
                "listings": [item.to_dict() for item in listings],
            }
        except (ValueError, KleinanzeigenAPIError, RuntimeError) as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(
        name="search_rentals",
        title="Search Kleinanzeigen apartment rentals",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def search_rentals(
        q: str | None = None,
        location: str | int | None = None,
        location_id: str | None = None,
        category_id: int | str = 203,
        distance_km: int | None = None,
        min_price: int | None = None,
        max_price: int | None = None,
        ad_type: Literal["OFFERED", "WANTED"] = "OFFERED",
        sort_type: Literal[
            "PRICE_ASCENDING",
            "PRICE_DESCENDING",
            "DATE_DESCENDING",
            "DISTANCE_ASCENDING",
        ]
        | None = None,
        sort_by_price: bool = False,
        exclude: list[str] | str | None = None,
        pages: int = 1,
        size: int = 25,
    ) -> dict[str, Any]:
        """Search apartment/rental listings (default category_id 203: Mietwohnungen)."""
        try:
            loc_clean, loc_id_clean = _validate_location_args(location, location_id)
            cat_id_clean = _normalize_optional_str(category_id)
            if cat_id_clean is None or not cat_id_clean.isdigit():
                raise ValueError("category_id must be a non-empty numeric category ID.")
            _validate_search_bounds(
                distance_km=distance_km,
                min_price=min_price,
                max_price=max_price,
                pages=pages,
                size=size,
            )

            api = await _resolve_api(api_provider)
            q_clean = _normalize_optional_str(q)
            listings = await api.search_rentals(
                location=loc_clean,
                location_id=loc_id_clean,
                category_id=cat_id_clean,
                q=q_clean,
                exclude=exclude,
                distance_km=distance_km,
                min_price=min_price,
                max_price=max_price,
                ad_type=ad_type,
                sort_type=sort_type,
                pages=pages,
                size=size,
                sort_by_price=sort_by_price,
            )
            return {
                "count": len(listings),
                "category_id": cat_id_clean,
                "listings": [item.to_dict() for item in listings],
            }
        except (ValueError, KleinanzeigenAPIError, RuntimeError) as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(
        name="get_ad",
        title="Get Kleinanzeigen ad details",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def get_ad(ad_id: str) -> dict[str, Any]:
        """Fetch full details for a single Kleinanzeigen ad by numeric ad ID."""
        try:
            ad_id_clean = _normalize_optional_str(ad_id)
            if ad_id_clean is None or not ad_id_clean.isdigit():
                raise ValueError("ad_id must be a non-empty numeric Kleinanzeigen ad ID.")

            api = await _resolve_api(api_provider)
            listing = await api.get_ad(ad_id_clean)
            return listing.to_dict()
        except (ValueError, KleinanzeigenAPIError, RuntimeError) as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(
        name="resolve_location",
        title="Resolve Kleinanzeigen location",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def resolve_location(query: str) -> dict[str, Any]:
        """Resolve a German place name or postal code to Kleinanzeigen location IDs."""
        try:
            query_clean = _normalize_optional_str(query)
            if query_clean is None:
                raise ValueError("query must not be empty.")

            api = await _resolve_api(api_provider)
            matches = await api.resolve_location(query_clean)
            return {
                "query": query_clean,
                "locations": [{"id": str(lid), "label": str(label)} for lid, label in matches],
            }
        except (ValueError, KleinanzeigenAPIError, RuntimeError) as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(
        name="find_categories",
        title="Find Kleinanzeigen categories",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def find_categories(
        query: str | None = None,
        category_id: str | int | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Browse or search the Kleinanzeigen category catalog."""
        try:
            if not (1 <= limit <= 200):
                raise ValueError("limit must be between 1 and 200.")

            api = await _resolve_api(api_provider)
            await api.ensure_categories()

            cat_id_clean = _normalize_optional_str(category_id)
            query_clean = _normalize_optional_str(query)

            if cat_id_clean is not None:
                cat = api.get_category(cat_id_clean)
                cats = [cat] if cat is not None else []
            elif query_clean is not None:
                cats = api.find_categories(query_clean, limit=limit)
            else:
                cats = api.categories()[:limit]

            return {
                "count": len(cats),
                "categories": [cat.to_dict() for cat in cats],
            }
        except (ValueError, KleinanzeigenAPIError, RuntimeError) as exc:
            raise ToolError(str(exc)) from exc

    @mcp.tool(
        name="get_category_filters",
        title="Get Kleinanzeigen category search filters",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    async def get_category_filters(
        category: str | None = None,
        category_id: int | str | None = None,
    ) -> dict[str, Any]:
        """Retrieve available search filters and allowed option values for a category."""
        try:
            cat_clean = _normalize_optional_str(category)
            cat_id_clean = _normalize_optional_str(category_id)
            if (cat_clean is None) == (cat_id_clean is None):
                raise ValueError("Provide exactly one of 'category' or 'category_id'.")
            if cat_id_clean is not None and not cat_id_clean.isdigit():
                raise ValueError("category_id must be a numeric category ID.")

            api = await _resolve_api(api_provider)
            if cat_clean is not None and not cat_clean.isdigit():
                await api.ensure_categories()

            if cat_id_clean is not None:
                resolved_cid = cat_id_clean
            elif cat_clean is not None and cat_clean.isdigit():
                resolved_cid = cat_clean
            else:
                resolver = getattr(api, "resolve_category", _resolve_category)
                resolved_cid = str(resolver(cat_clean))

            raw_filters = await api.search_metadata(
                category=cat_clean,
                category_id=cat_id_clean,
            )
            formatted: dict[str, dict[str, Any]] = {}
            for filter_name, spec in raw_filters.items():
                entry = dict(spec)
                if "values" in entry and entry["values"] is not None:
                    entry["values"] = [
                        {"value": item[0], "label": item[1]}
                        if isinstance(item, (tuple, list)) and len(item) >= 2
                        else item
                        for item in entry["values"]
                    ]
                formatted[filter_name] = entry

            return {
                "category_id": resolved_cid,
                "filters": formatted,
            }
        except (ValueError, KleinanzeigenAPIError, RuntimeError) as exc:
            raise ToolError(str(exc)) from exc


__all__ = [
    "READ_ONLY_ANNOTATIONS",
    "ApiProvider",
    "register_tools",
]
