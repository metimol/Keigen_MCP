"""Async client for the Kleinanzeigen mobile JSON API."""

from __future__ import annotations

import asyncio
import base64
import html
import inspect
import logging
import os
import random
import time
import uuid
import weakref
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from types import TracebackType
from typing import Any, Self

try:
    from curl_cffi.requests import AsyncSession
except ImportError:  # pragma: no cover
    AsyncSession = None  # type: ignore[assignment,misc]

from . import categories as _catalog

logger = logging.getLogger(__name__)

API_HOST = "https://api.kleinanzeigen.de"
WEB_HOST = "https://www.kleinanzeigen.de"
ADS_NS = "{http://www.ebayclassifiedsgroup.com/schema/ad/v1}ads"
AD_NS = "{http://www.ebayclassifiedsgroup.com/schema/ad/v1}ad"
LOCATIONS_NS = "{http://www.ebayclassifiedsgroup.com/schema/location/v1}locations"
SEARCH_META_NS = "{http://www.ebayclassifiedsgroup.com/schema/ad/v1}ads-search-options"


class KleinanzeigenAPIError(RuntimeError):
    """Raised when the Kleinanzeigen API returns an error or invalid response."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


# --------------------------------------------------------------------------- #
# capi (eBay-Classifieds) JSON helpers — values are wrapped in {"value": ...}
# --------------------------------------------------------------------------- #
def _val(node: Any) -> Any:
    """Pull the scalar value out of a capi node (handles {'value': ...} nesting)."""
    if isinstance(node, dict) and "value" in node:
        return _val(node["value"])
    return node


def _num(x: Any) -> float | None:
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def _as_terms(exclude: list[str] | str | None) -> list[str]:
    """Turn the exclude argument (str, list, or None) into a list of lowercase terms."""
    if not exclude:
        return []
    if isinstance(exclude, str):
        exclude = [exclude]
    return [str(t).strip().lower() for t in exclude if t and str(t).strip()]


def _excluded(listing: Listing, terms: list[str]) -> bool:
    """Return True if the title or description contains any of the excluded terms."""
    if not terms:
        return False
    hay = f"{listing.title}\n{listing.description}".lower()
    return any(t in hay for t in terms)


def _parse_json(response: Any, context: str) -> Any:
    """Parse JSON from an HTTP response, raising KleinanzeigenAPIError on failure."""
    try:
        return response.json()
    except Exception as exc:
        status = getattr(response, "status_code", None)
        raise KleinanzeigenAPIError(
            f"Invalid JSON from {context}: {exc}",
            status_code=status,
        ) from exc


@dataclass
class Listing:
    """One ad returned by the API."""

    id: str
    title: str
    description: str
    price: float | None
    price_type: str
    url: str
    city: str
    zip_code: str
    latitude: float | None
    longitude: float | None
    size_m2: float | None
    rooms: float | None
    posted: str
    poster_type: str
    images: list[str] = field(default_factory=list)
    attributes: dict[str, Any] = field(default_factory=dict)  # localized-label -> value
    distance: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_global_last_request = 0.0
_RATE_LIMIT_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)
_CATEGORY_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)


def _get_loop_lock(
    lock_map: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock],
) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = lock_map.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        lock_map[loop] = lock
    return lock


class KleinanzeigenAPI:
    """Client for the Kleinanzeigen mobile JSON API.

    Arguments:
        rate_limit: minimum seconds to wait between requests (plus random jitter).
        app_version: version string sent in the app headers (defaults to APP_VERSION env).
        timeout: per-request timeout in seconds.
        max_retries: maximum attempts on temporary errors (429, 5xx, or network problems).
        basic_user / basic_pw: Basic-auth credentials (defaults to APP_USER / APP_PASSWORD env).
        session: optional pre-built async HTTP session (not closed by close()).
    """

    def __init__(
        self,
        rate_limit: float = 1.0,
        app_version: str | None = None,
        timeout: float = 25,
        max_retries: int = 3,
        basic_user: str | None = None,
        basic_pw: str | None = None,
        session: Any | None = None,
    ) -> None:
        self.rate_limit = rate_limit
        self.app_version = app_version if app_version is not None else os.environ.get("APP_VERSION")
        self.timeout = timeout
        self.max_retries = max_retries
        self._last = 0.0
        # Build one install id per client, matching the mobile app behavior
        self._xapp = f"{uuid.uuid4()}{int(time.time() * 1000)}"
        self._basic_user = basic_user if basic_user is not None else os.environ.get("APP_USER")
        self._basic_pw = basic_pw if basic_pw is not None else os.environ.get("APP_PASSWORD")
        self._owns_session = session is None
        if session is not None:
            self._s = session
        else:
            if AsyncSession is None:
                raise ImportError(
                    "curl-cffi is required when creating a default KleinanzeigenAPI session."
                )
            self._s = AsyncSession(impersonate="chrome")

    async def close(self) -> None:
        if self._owns_session and self._s is not None:
            close_fn = getattr(self._s, "close", None)
            if callable(close_fn):
                res = close_fn()
                if inspect.isawaitable(res):
                    await res
            self._s = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    # -- transport ---------------------------------------------------------- #
    def _headers(self) -> dict[str, str]:
        version = self.app_version or ""
        headers = {
            "X-EBAYK-APP": self._xapp,
            "X-ECG-USER-AGENT": f"ebayk-android-app-{version}",
            "X-ECG-USER-VERSION": version,
            "User-Agent": f"Kleinanzeigen/{version} (Android 13; Pixel 7)",
            "Accept": "application/json",
            "Accept-Language": "de-DE",
        }
        if self._basic_user and self._basic_pw:
            token = base64.b64encode(f"{self._basic_user}:{self._basic_pw}".encode()).decode(
                "ascii"
            )
            headers["Authorization"] = f"Basic {token}"
        return headers

    async def _get(self, url: str, params: dict[str, Any] | None = None) -> Any:
        global _global_last_request
        if self._owns_session and (
            not self._basic_user or not self._basic_pw or not self.app_version
        ):
            raise KleinanzeigenAPIError(
                "Set APP_VERSION, APP_USER and APP_PASSWORD environment variables."
            )

        if self._s is None:
            raise KleinanzeigenAPIError("HTTP session is closed.")

        attempts = max(1, int(self.max_retries))
        last_error: Exception | None = None

        for attempt in range(1, attempts + 1):
            retry_delay: float | None = None
            async with _get_loop_lock(_RATE_LIMIT_LOCKS):
                if self.rate_limit > 0:
                    wait = self.rate_limit - (time.time() - _global_last_request)
                    if wait > 0:
                        await asyncio.sleep(wait)
                    await asyncio.sleep(random.uniform(0.3, 0.7))

                session = self._s
                if session is None:
                    raise KleinanzeigenAPIError("HTTP session is closed.")

                try:
                    r = await session.get(
                        url,
                        params=params,
                        headers=self._headers(),
                        timeout=self.timeout,
                    )
                    _global_last_request = time.time()
                except (OSError, TimeoutError, RuntimeError) as exc:
                    last_error = exc
                    _global_last_request = time.time()
                    if attempt < attempts:
                        retry_delay = 1.2 * attempt
                else:
                    if r.status_code == 200:
                        return r
                    snippet = (getattr(r, "text", "") or "")[:160]
                    if r.status_code in (401, 403):
                        msg = (
                            f"{r.status_code} from API — Basic-auth "
                            "credentials likely rotated. Supply fresh ones via "
                            "basic_user/basic_pw or the APP_USER/APP_PASSWORD "
                            f"env vars. Body: {snippet}"
                        )
                        raise KleinanzeigenAPIError(msg, status_code=r.status_code)
                    if r.status_code == 429 or 500 <= r.status_code < 600:
                        last_error = KleinanzeigenAPIError(
                            f"HTTP {r.status_code} from API: {snippet}",
                            status_code=r.status_code,
                        )
                        if attempt < attempts:
                            retry_delay = 1.5 * attempt + random.uniform(0, 1.5)
                    elif 400 <= r.status_code < 500:
                        raise KleinanzeigenAPIError(
                            f"HTTP {r.status_code} from API: {snippet}",
                            status_code=r.status_code,
                        )
                    else:
                        raise KleinanzeigenAPIError(
                            f"Unexpected HTTP {r.status_code} from API: {snippet}",
                            status_code=r.status_code,
                        )

            if retry_delay is not None:
                await asyncio.sleep(retry_delay)

        status_code = (
            last_error.status_code if isinstance(last_error, KleinanzeigenAPIError) else None
        )
        msg = f"GET failed after {attempts} tries: {url} ({last_error})"
        raise KleinanzeigenAPIError(msg, status_code=status_code) from last_error

    # -- location resolution ------------------------------------------------ #
    async def resolve_location(self, query: str) -> list[tuple[str, str]]:
        """Look up a place name and return a list of (location_id, label) matches.

        Asks the app's location endpoint first. If that call fails for any reason
        (e.g. credentials stopped working), it falls back to the website endpoint.
        """
        try:
            candidates = await self._resolve_location_api(query)
            if candidates:
                return candidates
        except (KleinanzeigenAPIError, OSError, TimeoutError, ValueError, RuntimeError) as exc:
            logger.debug("API location lookup failed, falling back to web: %s", exc)
        return await self._resolve_location_web(query)

    async def _resolve_location_api(self, query: str) -> list[tuple[str, str]]:
        """Look up a place name using the app's /api/locations.json endpoint."""
        r = await self._get(f"{API_HOST}/api/locations.json", params={"q": query})
        data = _parse_json(r, "/api/locations.json")
        if not isinstance(data, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected payload type from /api/locations.json: {type(data).__name__}",
                status_code=r.status_code,
            )
        loc_wrap = data.get(LOCATIONS_NS)
        if loc_wrap is None:
            return []
        root = _val(loc_wrap)
        if not isinstance(root, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected locations payload type from /api/locations.json: {type(root).__name__}",
                status_code=r.status_code,
            )
        nodes = root.get("location")
        if nodes is None:
            return []
        if isinstance(nodes, dict):  # one match comes back as a single item, not a list
            nodes = [nodes]
        elif not isinstance(nodes, list):
            raise KleinanzeigenAPIError(
                f"Unexpected location list type from /api/locations.json: {type(nodes).__name__}",
                status_code=r.status_code,
            )
        out: list[tuple[str, str]] = []
        self._flatten_locations(nodes, out)
        return out

    def _flatten_locations(self, nodes: Any, out: list[tuple[str, str]]) -> None:
        """Turn the nested location tree into a flat list of (id, label) pairs."""
        for n in nodes or []:
            if not isinstance(n, dict):
                continue
            lid = _val(n.get("id"))
            label = _val(n.get("localized-name")) or _val(n.get("id-name"))
            if lid is not None and label:
                out.append((str(lid), str(label)))
            kids = n.get("location")
            if kids:
                self._flatten_locations(kids if isinstance(kids, list) else [kids], out)

    async def _resolve_location_web(self, query: str) -> list[tuple[str, str]]:
        """Look up a place name on the website (used as backup)."""
        session = self._s
        if session is None:
            raise KleinanzeigenAPIError("HTTP session is closed.")
        try:
            r = await session.get(
                f"{WEB_HOST}/s-ort-empfehlungen.json",
                params={"query": query},
                headers={
                    "X-Requested-With": "XMLHttpRequest",
                    "Accept-Language": "de-DE",
                },
                timeout=self.timeout,
            )
        except Exception as exc:
            raise KleinanzeigenAPIError(f"Web location lookup failed for {query!r}: {exc}") from exc

        if r.status_code != 200:
            raise KleinanzeigenAPIError(
                f"Web location lookup returned HTTP {r.status_code}",
                status_code=r.status_code,
            )

        data = _parse_json(r, "/s-ort-empfehlungen.json")
        if not isinstance(data, dict):
            raise KleinanzeigenAPIError(
                f"Web location lookup returned unexpected payload type: {type(data).__name__}",
                status_code=r.status_code,
            )

        out: list[tuple[str, str]] = []
        for k, label in data.items():
            lid = str(k).lstrip("_")
            if lid != "0" and label:
                out.append((lid, str(label)))
        return out

    # -- parsing ------------------------------------------------------------ #
    @staticmethod
    def _parse_ad(ad: dict[str, Any]) -> Listing:
        """Build a Listing from one ad dict in the API response."""
        if not isinstance(ad, dict):
            raise KleinanzeigenAPIError(f"Unexpected ad payload type: {type(ad).__name__}")
        raw_addr = ad.get("ad-address")
        addr = raw_addr if isinstance(raw_addr, dict) else {}
        raw_price = ad.get("price")
        price = raw_price if isinstance(raw_price, dict) else {}

        attrs: dict[str, Any] = {}
        size: float | None = None
        rooms: float | None = None
        raw_attrs = ad.get("attributes")
        attr_list = raw_attrs.get("attribute") if isinstance(raw_attrs, dict) else None
        if isinstance(attr_list, dict):
            attr_list = [attr_list]
        if isinstance(attr_list, list):
            for at in attr_list:
                if not isinstance(at, dict):
                    continue
                raw_name = at.get("name")
                name = str(raw_name) if raw_name is not None else ""
                raw_label = at.get("localized-label")
                label = str(raw_label) if raw_label is not None else (name or None)
                value_list = at.get("value")
                if isinstance(value_list, dict):
                    value_list = [value_list]
                v: Any = None
                if isinstance(value_list, list) and value_list:
                    first = value_list[0]
                    v = first.get("value") if isinstance(first, dict) else first
                if label is not None:
                    attrs[label] = v
                if name.endswith(".qm"):
                    size = _num(v)
                elif name.endswith(".zimmer"):
                    rooms = _num(v)

        url = ""
        raw_links = ad.get("link")
        if isinstance(raw_links, dict):
            raw_links = [raw_links]
        if isinstance(raw_links, list):
            for ln in raw_links:
                if isinstance(ln, dict) and ln.get("rel") == "self-public-website":
                    url = str(ln.get("href") or "")

        images: list[str] = []
        raw_pics = ad.get("pictures")
        pic_list = raw_pics.get("picture") if isinstance(raw_pics, dict) else None
        if isinstance(pic_list, dict):
            pic_list = [pic_list]
        if isinstance(pic_list, list):
            for pic in pic_list:
                if not isinstance(pic, dict):
                    continue
                best: str | None = None
                pic_links = pic.get("link")
                if isinstance(pic_links, dict):
                    pic_links = [pic_links]
                if isinstance(pic_links, list):
                    for ln in pic_links:
                        if not isinstance(ln, dict):
                            continue
                        href = ln.get("href")
                        if not href:
                            continue
                        if ln.get("rel") in ("XXL", "large", "teaser") or best is None:
                            best = str(href)
                if best:
                    images.append(best)

        raw_dist = ad.get("search-distance")
        dist_obj = raw_dist if isinstance(raw_dist, dict) else {}
        raw_distance = _val(dist_obj.get("display-distance"))
        distance = str(raw_distance) if raw_distance is not None else None
        raw_amount = price.get("amount")

        return Listing(
            id=str(ad.get("id", "")),
            title=html.unescape(str(_val(ad.get("title")) or "")),
            description=html.unescape(str(_val(ad.get("description")) or "")),
            price=_num(_val(raw_amount)) if raw_amount is not None else None,
            price_type=str(_val(price.get("price-type")) or ""),
            url=url,
            city=str(_val(addr.get("state")) or ""),
            zip_code=str(_val(addr.get("zip-code")) or ""),
            latitude=_num(_val(addr.get("latitude"))),
            longitude=_num(_val(addr.get("longitude"))),
            size_m2=size,
            rooms=rooms,
            posted=str(_val(ad.get("start-date-time")) or ""),
            poster_type=str(_val(ad.get("poster-type")) or ""),
            images=images,
            attributes=attrs,
            distance=distance,
        )

    # -- search ------------------------------------------------------------- #
    async def search_page(
        self,
        *,
        category_id: int | str | None = None,
        location_id: int | str | None = None,
        distance_km: int | None = None,
        min_price: int | None = None,
        max_price: int | None = None,
        ad_type: str | None = "OFFERED",
        q: str | None = None,
        picture_required: bool = False,
        sort_type: str | None = None,
        page: int = 0,
        size: int = 25,
    ) -> tuple[int, list[Listing]]:
        """Fetch one page of results. Returns (total_found, list_of_Listing)."""
        params: dict[str, Any] = {"page": page, "size": size}
        if category_id:
            params["categoryId"] = category_id
        if location_id:
            params["locationId"] = location_id
        if distance_km is not None:
            params["distance"] = distance_km
        if min_price is not None:
            params["minPrice"] = min_price
        if max_price is not None:
            params["maxPrice"] = max_price
        if ad_type:
            params["adType"] = ad_type
        if q:
            params["q"] = q
        if picture_required:
            params["pictureRequired"] = "true"
        if sort_type:
            params["sortType"] = sort_type

        r = await self._get(f"{API_HOST}/api/ads.json", params=params)
        data = _parse_json(r, "/api/ads.json")
        if not isinstance(data, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected payload type from /api/ads.json: {type(data).__name__}",
                status_code=r.status_code,
            )
        ads_wrap = data.get(ADS_NS)
        if ads_wrap is None:
            return 0, []
        if not isinstance(ads_wrap, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected {ADS_NS} type from /api/ads.json: {type(ads_wrap).__name__}",
                status_code=r.status_code,
            )
        block = ads_wrap.get("value")
        if block is None:
            return 0, []
        if not isinstance(block, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected ads value type from /api/ads.json: {type(block).__name__}",
                status_code=r.status_code,
            )
        paging = block.get("paging")
        if paging is not None and not isinstance(paging, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected paging type from /api/ads.json: {type(paging).__name__}",
                status_code=r.status_code,
            )
        total = int(_num((paging or {}).get("numFound")) or 0)
        raw: Any = block.get("ad")
        if raw is None:
            raw = []
        elif isinstance(raw, dict):  # capi returns a single object when 1 result
            raw = [raw]
        elif not isinstance(raw, list):
            raise KleinanzeigenAPIError(
                f"Unexpected ad list type from /api/ads.json: {type(raw).__name__}",
                status_code=r.status_code,
            )
        listings: list[Listing] = []
        for item in raw:
            if not isinstance(item, dict):
                raise KleinanzeigenAPIError(
                    f"Unexpected ad item type from /api/ads.json: {type(item).__name__}",
                    status_code=r.status_code,
                )
            listings.append(self._parse_ad(item))
        return total, listings

    async def search(
        self,
        location: int | str | None = None,
        *,
        location_id: str | None = None,
        q: str | None = None,
        exclude: list[str] | str | None = None,
        category: str | None = None,
        category_id: int | str | None = None,
        distance_km: int | None = None,
        min_price: int | None = None,
        max_price: int | None = None,
        ad_type: str = "OFFERED",
        sort_type: str | None = None,
        pages: int = 1,
        size: int = 25,
        sort_by_price: bool = False,
        on_progress: Callable[[int, int, int], Any] | None = None,
    ) -> list[Listing]:
        """Search kleinanzeigen.de across one or more result pages."""
        if category is not None and category_id is not None:
            msg = "pass either `category` or `category_id`, not both"
            raise ValueError(msg)
        if location is not None and location_id is not None:
            msg = "pass either `location` or `location_id`, not both"
            raise ValueError(msg)

        resolved_category_id = _catalog.resolve_category(
            category if category is not None else category_id
        )
        if sort_by_price and not sort_type:
            sort_type = "PRICE_ASCENDING"
        exclude_terms = _as_terms(exclude)

        resolved_location_id: str | None = None
        if location_id is not None:
            loc_id_str = str(location_id).strip()
            resolved_location_id = loc_id_str or None
        elif location is not None and str(location).strip() != "":
            loc_str = str(location).strip()
            if loc_str.isdigit():
                locations = await self.resolve_location(loc_str)
                if locations:
                    resolved_location_id = locations[0][0]
                    logger.info(
                        "Resolved location %s to location_id in " "Kleinanzeigen API: %s (%s)",
                        location,
                        resolved_location_id,
                        locations[0][1],
                    )
                else:
                    logger.warning("Could not resolve location zip code %s", location)
                    resolved_location_id = loc_str  # fallback
            else:
                msg = "Invalid location zip code"
                raise ValueError(msg)

        results: list[Listing] = []
        seen: set[str] = set()
        for page in range(pages):
            total, listings = await self.search_page(
                category_id=resolved_category_id,
                location_id=resolved_location_id,
                distance_km=distance_km,
                min_price=min_price,
                max_price=max_price,
                ad_type=ad_type,
                q=q,
                sort_type=sort_type,
                page=page,
                size=size,
            )
            if not listings:
                break
            for listing in listings:
                if listing.id in seen:
                    continue
                if _excluded(listing, exclude_terms):
                    continue
                seen.add(listing.id)
                results.append(listing)
            if callable(on_progress):
                total_pages_approx = max(1, (total + size - 1) // size) if size > 0 else pages
                res = on_progress(page + 1, min(pages, total_pages_approx), len(results))
                if inspect.isawaitable(res):
                    await res
            if (page + 1) * size >= total:
                break

        return results

    async def search_rentals(
        self,
        location: int | str | None = None,
        *,
        category_id: int | str = 203,
        **kwargs: Any,
    ) -> list[Listing]:
        """Shortcut for search() limited to apartment rentals (default category id 203,
        "Mietwohnungen").
        """
        return await self.search(location=location, category_id=category_id, **kwargs)

    async def search_metadata(
        self,
        category: str | None = None,
        *,
        category_id: int | str | None = None,
    ) -> dict[str, dict[str, Any]]:
        """List the filters available for searching a category."""
        if category is not None and category_id is not None:
            msg = "pass either `category` or `category_id`, not both"
            raise ValueError(msg)
        cat = _catalog.resolve_category(category if category is not None else category_id)
        if cat is None:
            msg = "search_metadata needs a category (name or id)"
            raise ValueError(msg)

        r = await self._get(f"{API_HOST}/api/ads/search-metadata/{cat}.json")
        data = _parse_json(r, f"/api/ads/search-metadata/{cat}.json")
        if not isinstance(data, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected payload type from search-metadata: {type(data).__name__}",
                status_code=r.status_code,
            )
        meta_wrap = data.get(SEARCH_META_NS)
        if meta_wrap is None:
            return {}
        opts = _val(meta_wrap)
        if not isinstance(opts, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected search-metadata payload type: {type(opts).__name__}",
                status_code=r.status_code,
            )
        out: dict[str, dict[str, Any]] = {}
        for name, spec in opts.items():
            if not isinstance(spec, dict):
                raise KleinanzeigenAPIError(
                    f"Unexpected filter spec type for {name!r}: {type(spec).__name__}",
                    status_code=r.status_code,
                )
            entry: dict[str, Any] = {
                "label": spec.get("localized-label"),
                "type": spec.get("type"),
                "search_param": spec.get("search-param"),
            }
            sv = spec.get("supported-value")
            if sv is not None:
                if isinstance(sv, dict):
                    sv = [sv]
                elif not isinstance(sv, list):
                    raise KleinanzeigenAPIError(
                        f"Unexpected supported-value type for {name!r}: {type(sv).__name__}",
                        status_code=r.status_code,
                    )
                values: list[tuple[Any, Any]] = []
                for v in sv:
                    if not isinstance(v, dict):
                        raise KleinanzeigenAPIError(
                            f"Unexpected supported-value item type for {name!r}: {type(v).__name__}",
                            status_code=r.status_code,
                        )
                    values.append((v.get("value"), v.get("localized-label")))
                if values:
                    entry["values"] = values
            out[name] = entry
        return out

    async def get_ad(self, ad_id: str) -> Listing:
        """Fetch a single ad by id."""
        ad_id_clean = str(ad_id).strip()
        if not ad_id_clean:
            raise ValueError("ad_id must not be empty")
        r = await self._get(f"{API_HOST}/api/ads/{ad_id_clean}.json")
        data = _parse_json(r, f"/api/ads/{ad_id_clean}.json")
        if not isinstance(data, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected payload type for ad {ad_id_clean!r}: {type(data).__name__}",
                status_code=r.status_code,
            )
        ad_wrap = data.get(AD_NS, data)
        if not isinstance(ad_wrap, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected ad payload structure for ad {ad_id_clean!r}",
                status_code=r.status_code,
            )
        ad = ad_wrap.get("value", ad_wrap)
        if not isinstance(ad, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected ad payload structure for ad {ad_id_clean!r}",
                status_code=r.status_code,
            )
        return self._parse_ad(ad)

    # -- categories --------------------------------------------------------- #
    @staticmethod
    def categories() -> list[_catalog.Category]:
        """Return the cached category catalog as a list of Category objects."""
        return _catalog.all_categories()

    @staticmethod
    def find_categories(query: str, limit: int = 8) -> list[_catalog.Category]:
        """Search the cached catalog by name/path, best match first."""
        return _catalog.find_categories(query, limit=limit)

    @staticmethod
    def get_category(category_id: str | int | None) -> _catalog.Category | None:
        """Return the Category for this id, or None if not found."""
        return _catalog.get_category(category_id)

    @staticmethod
    def resolve_category(value: str | int | None) -> str | None:
        """Convert a category name or id to an id string (None means all categories)."""
        return _catalog.resolve_category(value)

    async def ensure_categories(self) -> None:
        """Ensure the category catalog is loaded, fetching it once if needed."""
        if _catalog.is_loaded():
            return
        async with _get_loop_lock(_CATEGORY_LOCKS):
            if not _catalog.is_loaded():
                await self.update_categories()

    async def update_categories(self) -> None:
        """Download the live category list and update the in-memory cache."""
        categories = await self.fetch_categories()
        _catalog.set_categories(categories)

    async def fetch_categories(self) -> list[_catalog.Category]:
        """Download the live category list and return it as Category objects."""
        r = await self._get(f"{API_HOST}/api/categories.json")
        data = _parse_json(r, "/api/categories.json")
        if not isinstance(data, dict):
            raise KleinanzeigenAPIError(
                f"Unexpected payload type from /api/categories.json: {type(data).__name__}",
                status_code=r.status_code,
            )
        try:
            flat = _catalog.flatten_api_categories(data)
        except (KeyError, TypeError, AttributeError, ValueError) as exc:
            raise KleinanzeigenAPIError(
                f"Unexpected category catalog payload: {exc}",
                status_code=r.status_code,
            ) from exc
        return [_catalog.Category(**c) for c in flat]


__all__ = [
    "ADS_NS",
    "AD_NS",
    "API_HOST",
    "LOCATIONS_NS",
    "SEARCH_META_NS",
    "WEB_HOST",
    "KleinanzeigenAPI",
    "KleinanzeigenAPIError",
    "Listing",
]
