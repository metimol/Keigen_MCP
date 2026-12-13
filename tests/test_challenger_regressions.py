from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from keigen_mcp.config import Settings
from keigen_mcp.kleinanzeigen.client import ADS_NS, KleinanzeigenAPI, KleinanzeigenAPIError
from tests.conftest import (
    FakeResponse,
    FakeSession,
    app_lifespan,
    build_test_app,
    make_mock_api,
    make_pkce_pair,
    open_mcp_session,
    sample_ad_dict,
)


def test_parse_ad_handles_null_attribute_name() -> None:
    """Upstream attributes with `"name": null` must not raise AttributeError."""
    raw = sample_ad_dict(ad_id="1005")
    raw["attributes"] = {
        "attribute": [
            {
                "name": None,
                "localized-label": "Sonstiges",
                "value": [{"value": "Ja"}],
            }
        ]
    }
    listing = KleinanzeigenAPI._parse_ad(raw)
    assert listing.id == "1005"
    assert listing.attributes["Sonstiges"] == "Ja"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_payload",
    [
        {ADS_NS: "unexpected-string"},
        {ADS_NS: {"value": "unexpected-string"}},
        {ADS_NS: {"value": {"paging": "unexpected-string", "ad": []}}},
        {ADS_NS: {"value": {"paging": {"numFound": 1}, "ad": ["not-a-dict"]}}},
    ],
)
async def test_search_page_malformed_inner_payload_raises_api_error_and_tool_is_error(
    oauth_data_dir: Path,
    bad_payload: dict,
) -> None:
    """Malformed inner JSON shapes in /api/ads.json must raise KleinanzeigenAPIError
    and surface as MCP isError=True rather than leaking AttributeError/UnexpectedToolError.
    """
    session = FakeSession(lambda url, params, headers: FakeResponse(200, bad_payload))
    api = KleinanzeigenAPI(
        rate_limit=0.0,
        app_version="2026.23.1",
        basic_user="u",
        basic_pw="p",
        session=session,
    )

    with pytest.raises(KleinanzeigenAPIError):
        await api.search_page(q="rad")

    app = build_test_app(
        Settings(mcp_auth_password="", oauth_data_dir=oauth_data_dir),
        api_client=api,
    )
    async with app_lifespan(app), open_mcp_session(app) as mcp_session:
        result = await mcp_session.call_tool("search_listings", {"q": "rad"})
        assert result.is_error is True


@pytest.mark.asyncio
async def test_x_forwarded_host_cannot_bypass_audience_binding_when_public_base_url_set(
    oauth_data_dir: Path,
) -> None:
    """When PUBLIC_BASE_URL is configured, spoofing X-Forwarded-Host must not allow
    a token bound to a third-party `aud` resource to pass BearerAuthASGI.
    """
    api, _ = make_mock_api()
    settings = Settings(
        mcp_auth_password="pw",
        public_base_url="https://mcp.example.com",
        oauth_data_dir=oauth_data_dir,
    )
    app = build_test_app(settings, api_client=api)

    async with (
        app_lifespan(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http,
    ):
        dcr = (
            await http.post(
                "/register",
                json={"redirect_uris": ["https://client.example.com/cb"]},
            )
        ).json()
        verifier, challenge = make_pkce_pair()
        foreign_resource = "https://other-service.example.com/mcp"

        auth_resp = await http.post(
            "/authorize",
            data={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "password": "pw",
                "resource": foreign_resource,
            },
        )
        assert auth_resp.status_code == 302
        code = parse_qs(urlsplit(auth_resp.headers["location"]).query)["code"][0]

        tok_resp = await http.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier,
                "client_id": dcr["client_id"],
                "client_secret": dcr["client_secret"],
                "resource": foreign_resource,
            },
        )
        assert tok_resp.status_code == 200
        foreign_token = tok_resp.json()["access_token"]

        spoofed = await http.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {foreign_token}",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "other-service.example.com",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert spoofed.status_code == 401


@pytest.mark.asyncio
async def test_refresh_token_rejected_when_client_registered_without_refresh_grant(
    oauth_data_dir: Path,
) -> None:
    """A DCR client registered with grant_types=['authorization_code'] must not be
    allowed to use grant_type=refresh_token.
    """
    api, _ = make_mock_api()
    settings = Settings(mcp_auth_password="pw", oauth_data_dir=oauth_data_dir)
    app = build_test_app(settings, api_client=api)

    async with (
        app_lifespan(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http,
    ):
        reg = await http.post(
            "/register",
            json={
                "redirect_uris": ["https://client.example.com/cb"],
                "grant_types": ["authorization_code"],
            },
        )
        assert reg.status_code == 201
        dcr = reg.json()
        verifier, challenge = make_pkce_pair()

        auth_resp = await http.post(
            "/authorize",
            data={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "password": "pw",
            },
        )
        assert auth_resp.status_code == 302
        code = parse_qs(urlsplit(auth_resp.headers["location"]).query)["code"][0]

        tok_resp = await http.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": "https://client.example.com/cb",
                "code_verifier": verifier,
                "client_id": dcr["client_id"],
                "client_secret": dcr["client_secret"],
            },
        )
        assert tok_resp.status_code == 200
        tok_json = tok_resp.json()
        if "refresh_token" in tok_json:
            ref_resp = await http.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tok_json["refresh_token"],
                    "client_id": dcr["client_id"],
                    "client_secret": dcr["client_secret"],
                },
            )
            assert ref_resp.status_code == 400
