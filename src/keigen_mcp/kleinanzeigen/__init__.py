"""Core Kleinanzeigen mobile API client and category catalog."""

from __future__ import annotations

from .categories import (
    Category,
    all_categories,
    clear_categories,
    find_categories,
    flatten_api_categories,
    get_category,
    is_loaded,
    resolve_category,
    set_categories,
)
from .client import KleinanzeigenAPI, KleinanzeigenAPIError, Listing

__all__ = [
    "Category",
    "KleinanzeigenAPI",
    "KleinanzeigenAPIError",
    "Listing",
    "all_categories",
    "clear_categories",
    "find_categories",
    "flatten_api_categories",
    "get_category",
    "is_loaded",
    "resolve_category",
    "set_categories",
]
