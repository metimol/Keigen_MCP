"""Category catalog: look up categories, search by name, and convert names to IDs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

_CAT_NS = "{http://www.ebayclassifiedsgroup.com/schema/category/v1}categories"


@dataclass(frozen=True)
class Category:
    """Single Kleinanzeigen category entry."""

    id: str
    name: str
    path: str  # e.g. "Auto, Rad & Boot > Fahrräder & Zubehör"
    real_estate: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_CATEGORIES_CACHE: list[Category] = []
_BY_ID_CACHE: dict[str, Category] = {}


def is_loaded() -> bool:
    """Return True if the category catalog cache has been populated."""
    return bool(_CATEGORIES_CACHE)


def clear_categories() -> None:
    """Clear the cached category catalog (primarily for test isolation)."""
    global _CATEGORIES_CACHE, _BY_ID_CACHE
    _CATEGORIES_CACHE = []
    _BY_ID_CACHE = {}


def set_categories(categories: list[Category]) -> None:
    """Replace the in-memory category catalog cache."""
    global _CATEGORIES_CACHE, _BY_ID_CACHE
    sorted_cats = sorted(categories, key=lambda c: c.name.lower())
    _CATEGORIES_CACHE = sorted_cats
    _BY_ID_CACHE = {c.id: c for c in sorted_cats}


def all_categories() -> list[Category]:
    """Return the catalog as a list of Category objects."""
    if not _CATEGORIES_CACHE:
        msg = "Categories not loaded. Call api.update_categories() first."
        raise RuntimeError(msg)
    return list(_CATEGORIES_CACHE)


def _by_id() -> dict[str, Category]:
    if not _BY_ID_CACHE:
        msg = "Categories not loaded. Call api.update_categories() first."
        raise RuntimeError(msg)
    return _BY_ID_CACHE


def get_category(category_id: str | int | None) -> Category | None:
    """Return the Category with this id, or None if the id is not found."""
    if category_id is None:
        return None
    return _by_id().get(str(category_id).strip())


def find_categories(query: str, limit: int = 8) -> list[Category]:
    """Return up to `limit` categories that match `query`, best matches first.

    Matches are ranked in this order: exact name, name starts with the query,
    name contains the query, then path contains the query.
    """
    q = (query or "").lower().strip()
    if not q or limit <= 0:
        return []
    scored: list[tuple[int, int, Category]] = []
    for cat in all_categories():
        name, path = cat.name.lower(), cat.path.lower()
        if name == q:
            score = 0
        elif name.startswith(q):
            score = 1
        elif q in name:
            score = 2
        elif q in path:
            score = 3
        else:
            continue
        scored.append((score, len(cat.name), cat))
    scored.sort(key=lambda item: (item[0], item[1]))
    return [cat for _, _, cat in scored[:limit]]


def resolve_category(value: str | int | None) -> str | None:
    """Convert a category name or id into an id string.

    Rules:
    - None or "" returns None, which means "search all categories".
    - A number or numeric string is returned unchanged.
    - A name is looked up. A case-insensitive exact match is used first,
      otherwise the single best match from find_categories().

    Raises ValueError if the name is unknown or matches more than one category.
    The error message lists the possible matches.
    """
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    if s.isdigit():
        return s

    exact = [c for c in all_categories() if c.name.lower() == s.lower()]
    if len(exact) == 1:
        return exact[0].id
    if len(exact) > 1:
        opts = ", ".join(f"{c.id} ({c.path})" for c in exact)
        msg = f"Category name {value!r} is ambiguous: {opts}. " "Pass the numeric id instead."
        raise ValueError(msg)

    candidates = find_categories(s, limit=6)
    if len(candidates) == 1:
        return candidates[0].id
    if not candidates:
        msg = (
            f"Unknown category {value!r}. Browse with find_categories({value!r}) "
            f"or KleinanzeigenAPI().find_categories({value!r})."
        )
        raise ValueError(msg)
    opts = "; ".join(f"{c.name} (id {c.id})" for c in candidates)
    msg = (
        f"Ambiguous category {value!r}. Did you mean: {opts}? "
        "Pass an exact name or the numeric id."
    )
    raise ValueError(msg)


def flatten_api_categories(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert a raw /api/categories.json response into flat category dicts:
    [{"id", "name", "path", "real_estate"}, ...].
    """
    root = payload[_CAT_NS]
    node = root.get("value", root) if isinstance(root, dict) else root

    def name_of(cat: dict[str, Any]) -> str:
        return (
            (cat.get("localized-name") or {}).get("value")
            or (cat.get("id-name") or {}).get("value")
            or ""
        )

    out: list[dict[str, Any]] = []

    def walk(cat: dict[str, Any], parts: list[str], *, real_estate: bool) -> None:
        nm = name_of(cat)
        path_parts = [*parts, nm] if nm else parts
        cid = cat.get("id")
        if cid:  # skip the synthetic "Alle Kategorien" root (no id)
            out.append(
                {
                    "id": str(cid),
                    "name": nm,
                    "path": " > ".join(path_parts),
                    "real_estate": real_estate,
                }
            )
        for child in cat.get("category", []) or []:
            walk(child, path_parts, real_estate=real_estate)

    for alle in (node.get("category", []) or []) if isinstance(node, dict) else []:
        for branch in alle.get("category", []) or []:
            is_re = (branch.get("id-name") or {}).get("value") == "Immobilien"
            walk(branch, [], real_estate=is_re)
    return out


__all__ = [
    "Category",
    "all_categories",
    "clear_categories",
    "find_categories",
    "flatten_api_categories",
    "get_category",
    "is_loaded",
    "resolve_category",
    "set_categories",
]
