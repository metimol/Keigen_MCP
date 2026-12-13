"""Runtime configuration loaded from environment variables and optional .env files."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ENV_VARS: tuple[str, ...] = (
    "APP_USER",
    "APP_PASSWORD",
    "APP_VERSION",
    "PUBLIC_BASE_URL",
    "MCP_BASE_URL",
    "MCP_AUTH_PASSWORD",
    "OAUTH_CLIENT_ID",
    "OAUTH_CLIENT_SECRET",
    "OAUTH_REDIRECT_URIS",
    "OAUTH_TOKEN_SECRET",
    "OAUTH_DATA_DIR",
    "OAUTH_ACCESS_TOKEN_TTL_SECONDS",
    "OAUTH_REFRESH_TOKEN_TTL_SECONDS",
    "MCP_HOST",
    "MCP_PORT",
    "MCP_STATELESS_HTTP",
    "MCP_JSON_RESPONSE",
    "KLEINANZEIGEN_RATE_LIMIT",
    "KLEINANZEIGEN_TIMEOUT",
    "KLEINANZEIGEN_MAX_RETRIES",
    "LOG_LEVEL",
)

_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_VALID_LOG_LEVELS = frozenset({"CRITICAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG"})


def _get_optional_str(name: str) -> str | None:
    raw = os.environ.get(name)
    if raw is None:
        return None
    stripped = raw.strip()
    return stripped or None


def _get_str_or_default(name: str, default: str) -> str:
    value = _get_optional_str(name)
    return default if value is None else value


def _parse_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise ValueError(
        f"Invalid boolean value for {name}: {raw!r}. "
        "Expected one of: true/false, 1/0, yes/no, on/off."
    )


def _parse_int(
    name: str,
    default: int,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid integer value for {name}: {raw!r}") from exc
    if min_value is not None and value < min_value:
        raise ValueError(f"Invalid value for {name}: {value} must be >= {min_value}.")
    if max_value is not None and value > max_value:
        raise ValueError(f"Invalid value for {name}: {value} must be <= {max_value}.")
    return value


def _parse_float(
    name: str,
    default: float,
    *,
    min_value: float | None = None,
) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid numeric value for {name}: {raw!r}") from exc
    if not math.isfinite(value):
        raise ValueError(f"Invalid numeric value for {name}: {raw!r} must be finite.")
    if min_value is not None and value < min_value:
        raise ValueError(f"Invalid value for {name}: {value} must be >= {min_value}.")
    return value


def _parse_redirect_uris(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def _parse_log_level(name: str, default: str) -> str:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    level = raw.strip().upper()
    if level not in _VALID_LOG_LEVELS:
        raise ValueError(
            f"Invalid log level for {name}: {raw!r}. "
            f"Expected one of: {', '.join(sorted(_VALID_LOG_LEVELS))}."
        )
    return level


@dataclass(frozen=True)
class Settings:
    """Application settings resolved from environment variables."""

    app_user: str | None = None
    app_password: str | None = None
    app_version: str = "2026.23.1"
    public_base_url: str | None = None
    mcp_auth_password: str = ""
    oauth_client_id: str | None = None
    oauth_client_secret: str | None = None
    oauth_redirect_uris: tuple[str, ...] = ()
    oauth_token_secret: str | None = None
    oauth_data_dir: Path = Path("./data")
    oauth_access_token_ttl_seconds: int = 3600
    oauth_refresh_token_ttl_seconds: int = 2592000
    mcp_host: str = "0.0.0.0"
    mcp_port: int = 8000
    mcp_stateless_http: bool = False
    mcp_json_response: bool = False
    kleinanzeigen_rate_limit: float = 1.0
    kleinanzeigen_timeout: int = 25
    kleinanzeigen_max_retries: int = 3
    log_level: str = "INFO"

    @property
    def auth_enabled(self) -> bool:
        """Return True when OAuth password protection is enabled."""
        return bool(self.mcp_auth_password)

    @classmethod
    def from_env(
        cls,
        *,
        load_env_file: bool = True,
        env_file: str | Path | None = None,
    ) -> Settings:
        """Construct Settings from environment variables (and optionally .env)."""
        if load_env_file:
            load_dotenv(dotenv_path=env_file, override=False)

        raw_base_url = _get_optional_str("PUBLIC_BASE_URL") or _get_optional_str("MCP_BASE_URL")
        public_base_url = raw_base_url.rstrip("/") if raw_base_url is not None else None
        if public_base_url == "":
            public_base_url = None

        auth_password = os.environ.get("MCP_AUTH_PASSWORD")
        mcp_auth_password = "" if auth_password is None else auth_password

        return cls(
            app_user=_get_optional_str("APP_USER"),
            app_password=_get_optional_str("APP_PASSWORD"),
            app_version=_get_str_or_default("APP_VERSION", "2026.23.1"),
            public_base_url=public_base_url,
            mcp_auth_password=mcp_auth_password,
            oauth_client_id=_get_optional_str("OAUTH_CLIENT_ID"),
            oauth_client_secret=_get_optional_str("OAUTH_CLIENT_SECRET"),
            oauth_redirect_uris=_parse_redirect_uris("OAUTH_REDIRECT_URIS"),
            oauth_token_secret=_get_optional_str("OAUTH_TOKEN_SECRET"),
            oauth_data_dir=Path(_get_str_or_default("OAUTH_DATA_DIR", "./data")),
            oauth_access_token_ttl_seconds=_parse_int(
                "OAUTH_ACCESS_TOKEN_TTL_SECONDS", 3600, min_value=1
            ),
            oauth_refresh_token_ttl_seconds=_parse_int(
                "OAUTH_REFRESH_TOKEN_TTL_SECONDS", 2592000, min_value=1
            ),
            mcp_host=_get_str_or_default("MCP_HOST", "0.0.0.0"),
            mcp_port=_parse_int("MCP_PORT", 8000, min_value=1, max_value=65535),
            mcp_stateless_http=_parse_bool("MCP_STATELESS_HTTP", False),
            mcp_json_response=_parse_bool("MCP_JSON_RESPONSE", False),
            kleinanzeigen_rate_limit=_parse_float("KLEINANZEIGEN_RATE_LIMIT", 1.0, min_value=0.0),
            kleinanzeigen_timeout=_parse_int("KLEINANZEIGEN_TIMEOUT", 25, min_value=1),
            kleinanzeigen_max_retries=_parse_int("KLEINANZEIGEN_MAX_RETRIES", 3, min_value=0),
            log_level=_parse_log_level("LOG_LEVEL", "INFO"),
        )


__all__ = ["ENV_VARS", "Settings"]
