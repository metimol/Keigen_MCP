from __future__ import annotations

import re
from pathlib import Path

import pytest

from keigen_mcp.config import ENV_VARS, Settings

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_defaults_when_env_empty(clean_env) -> None:
    settings = Settings.from_env(load_env_file=False)

    assert settings.app_user is None
    assert settings.app_password is None
    assert settings.app_version == "2026.23.1"
    assert settings.public_base_url is None
    assert settings.mcp_auth_password == ""
    assert settings.auth_enabled is False
    assert settings.oauth_client_id is None
    assert settings.oauth_client_secret is None
    assert not settings.oauth_redirect_uris
    assert settings.oauth_token_secret is None
    assert str(settings.oauth_data_dir).endswith("data")
    assert settings.oauth_access_token_ttl_seconds == 3600
    assert settings.oauth_refresh_token_ttl_seconds == 2592000
    assert settings.mcp_host == "0.0.0.0"
    assert settings.mcp_port == 8000
    assert settings.mcp_stateless_http is False
    assert settings.mcp_json_response is False
    assert settings.kleinanzeigen_rate_limit == 1.0
    assert settings.kleinanzeigen_timeout == 25
    assert settings.kleinanzeigen_max_retries == 3
    assert settings.log_level == "INFO"


def test_public_base_url_precedence_and_trailing_slash(
    clean_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MCP_BASE_URL", "https://fallback.example.com///")
    s1 = Settings.from_env(load_env_file=False)
    assert s1.public_base_url == "https://fallback.example.com"

    monkeypatch.setenv("PUBLIC_BASE_URL", "https://primary.example.com/")
    s2 = Settings.from_env(load_env_file=False)
    assert s2.public_base_url == "https://primary.example.com"

    monkeypatch.setenv("PUBLIC_BASE_URL", "   ")
    s3 = Settings.from_env(load_env_file=False)
    assert s3.public_base_url == "https://fallback.example.com"


@pytest.mark.parametrize(
    ("raw_password", "expected_enabled"),
    [
        (None, False),
        ("", False),
        ("super-secret-password", True),
    ],
)
def test_auth_enabled_toggle(
    clean_env,
    monkeypatch: pytest.MonkeyPatch,
    raw_password: str | None,
    expected_enabled: bool,
) -> None:
    if raw_password is not None:
        monkeypatch.setenv("MCP_AUTH_PASSWORD", raw_password)
    settings = Settings.from_env(load_env_file=False)
    assert settings.auth_enabled is expected_enabled


def test_manual_oauth_client_confidential_vs_public(
    clean_env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OAUTH_CLIENT_ID", "gemini-app")
    monkeypatch.setenv(
        "OAUTH_REDIRECT_URIS",
        "https://gemini.google.com/callback, http://127.0.0.1:9000/cb ",
    )

    public_settings = Settings.from_env(load_env_file=False)
    assert public_settings.oauth_client_id == "gemini-app"
    assert not public_settings.oauth_client_secret
    assert list(public_settings.oauth_redirect_uris) == [
        "https://gemini.google.com/callback",
        "http://127.0.0.1:9000/cb",
    ]

    monkeypatch.setenv("OAUTH_CLIENT_SECRET", "top-secret-value")
    conf_settings = Settings.from_env(load_env_file=False)
    assert conf_settings.oauth_client_id == "gemini-app"
    assert conf_settings.oauth_client_secret == "top-secret-value"


@pytest.mark.parametrize(
    ("raw_val", "expected"),
    [
        ("true", True),
        ("TRUE", True),
        ("1", True),
        ("yes", True),
        ("false", False),
        ("FALSE", False),
        ("0", False),
        ("no", False),
    ],
)
def test_boolean_parsing_valid(
    clean_env, monkeypatch: pytest.MonkeyPatch, raw_val: str, expected: bool
) -> None:
    monkeypatch.setenv("MCP_STATELESS_HTTP", raw_val)
    monkeypatch.setenv("MCP_JSON_RESPONSE", raw_val)
    settings = Settings.from_env(load_env_file=False)
    assert settings.mcp_stateless_http is expected
    assert settings.mcp_json_response is expected


@pytest.mark.parametrize(
    ("env_name", "bad_value"),
    [
        ("MCP_STATELESS_HTTP", "maybe"),
        ("MCP_JSON_RESPONSE", "invalid-bool"),
        ("MCP_PORT", "not-a-port"),
        ("MCP_PORT", "0"),
        ("OAUTH_ACCESS_TOKEN_TTL_SECONDS", "abc"),
        ("OAUTH_ACCESS_TOKEN_TTL_SECONDS", "-10"),
        ("OAUTH_REFRESH_TOKEN_TTL_SECONDS", "xyz"),
        ("OAUTH_REFRESH_TOKEN_TTL_SECONDS", "0"),
        ("KLEINANZEIGEN_RATE_LIMIT", "fast"),
        ("KLEINANZEIGEN_RATE_LIMIT", "-1.0"),
        ("KLEINANZEIGEN_TIMEOUT", "slow"),
        ("KLEINANZEIGEN_TIMEOUT", "0"),
        ("KLEINANZEIGEN_MAX_RETRIES", "many"),
        ("KLEINANZEIGEN_MAX_RETRIES", "-1"),
    ],
)
def test_numeric_and_boolean_validation_errors(
    clean_env, monkeypatch: pytest.MonkeyPatch, env_name: str, bad_value: str
) -> None:
    monkeypatch.setenv(env_name, bad_value)
    with pytest.raises(ValueError):
        Settings.from_env(load_env_file=False)


def test_env_example_documents_all_env_vars() -> None:
    env_example_path = PROJECT_ROOT / ".env.example"
    assert env_example_path.is_file(), ".env.example must exist at project root"

    content = env_example_path.read_text(encoding="utf-8")
    documented_keys = set(
        re.findall(r"^\s*#?\s*([A-Z][A-Z0-9_]+)\s*=", content, flags=re.MULTILINE)
    )

    expected_spec_vars = {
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
    }

    env_var_names = set(ENV_VARS)
    missing_from_env_vars = expected_spec_vars - env_var_names
    assert (
        not missing_from_env_vars
    ), f"ENV_VARS missing spec variables: {sorted(missing_from_env_vars)}"

    missing_from_example = env_var_names - documented_keys
    assert (
        not missing_from_example
    ), f".env.example missing variables from ENV_VARS: {sorted(missing_from_example)}"
