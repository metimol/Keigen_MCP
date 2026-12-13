from __future__ import annotations

import base64
import json
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest

from keigen_mcp.config import Settings
from tests.conftest import (
    app_lifespan,
    build_test_app,
    make_mock_api,
    make_pkce_pair,
    open_mcp_session,
)


async def _register_dcr_client(
    client: httpx.AsyncClient,
    *,
    redirect_uri: str = "https://client.example.com/callback?app=gemini",
    client_name: str = "Test MCP Client",
    token_endpoint_auth_method: str = "client_secret_post",
) -> dict:
    resp = await client.post(
        "/register",
        json={
            "client_name": client_name,
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": token_endpoint_auth_method,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


async def _authorize_and_get_code(
    client: httpx.AsyncClient,
    *,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    password: str,
    state: str = "state-123",
    resource: str | None = None,
    scope: str = "mcp:tools",
) -> str:
    form_data = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "state": state,
        "scope": scope,
        "password": password,
    }
    if resource is not None:
        form_data["resource"] = resource

    post_resp = await client.post("/authorize", data=form_data)
    assert post_resp.status_code == 302, post_resp.text
    location = str(post_resp.headers["location"])
    parsed = urlsplit(location)
    qs = parse_qs(parsed.query)
    assert qs.get("state") == [state]
    assert "code" in qs
    return str(qs["code"][0])


async def _exchange_code(
    client: httpx.AsyncClient,
    *,
    code: str,
    redirect_uri: str,
    code_verifier: str,
    client_id: str,
    client_secret: str | None = None,
    auth_method: str = "client_secret_post",
    resource: str | None = None,
) -> httpx.Response:
    data: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "code_verifier": code_verifier,
    }
    headers: dict[str, str] = {}
    if resource is not None:
        data["resource"] = resource

    if auth_method == "client_secret_basic" and client_secret is not None:
        creds = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        headers["Authorization"] = f"Basic {creds}"
    else:
        data["client_id"] = client_id
        if auth_method == "client_secret_post" and client_secret is not None:
            data["client_secret"] = client_secret

    return await client.post("/token", data=data, headers=headers)


async def _issue_dcr_tokens(
    client: httpx.AsyncClient,
    *,
    client_id: str,
    client_secret: str | None,
    redirect_uri: str,
    password: str = "pw",
    resource: str = "http://testserver/mcp",
) -> dict[str, Any]:
    verifier, challenge = make_pkce_pair()
    code = await _authorize_and_get_code(
        client,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=challenge,
        password=password,
        resource=resource,
    )
    tok_resp = await _exchange_code(
        client,
        code=code,
        redirect_uri=redirect_uri,
        code_verifier=verifier,
        client_id=client_id,
        client_secret=client_secret,
        resource=resource,
    )
    assert tok_resp.status_code == 200, tok_resp.text
    return tok_resp.json()


async def _refresh_and_assert(
    client: httpx.AsyncClient,
    *,
    refresh_token: str,
    client_id: str,
    client_secret: str,
) -> dict[str, Any]:
    resp = await client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["refresh_token"] == refresh_token
    return data


@pytest.mark.asyncio
async def test_unauthenticated_mode_allows_mcp_and_disables_oauth(
    oauth_data_dir: Path,
) -> None:
    api, _ = make_mock_api()
    settings = Settings(mcp_auth_password="", oauth_data_dir=oauth_data_dir)
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as http:
            health = await http.get("/health")
            assert health.status_code == 200
            assert health.json()["auth_enabled"] is False

            preflight = await http.options(
                "/mcp",
                headers={
                    "Origin": "https://gemini.google.com",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "Authorization, Content-Type, Mcp-Session-Id",
                },
            )
            assert preflight.status_code in (200, 204)
            assert preflight.headers.get("access-control-allow-origin") == "*"

            cors_get = await http.get(
                "/health",
                headers={"Origin": "https://gemini.google.com"},
            )
            assert cors_get.status_code == 200
            assert (
                "mcp-session-id"
                in cors_get.headers.get("access-control-expose-headers", "").lower()
            )

            for path, method in [
                ("/.well-known/oauth-authorization-server", "GET"),
                ("/.well-known/oauth-protected-resource", "GET"),
                ("/authorize", "GET"),
                ("/token", "POST"),
                ("/register", "POST"),
                ("/revoke", "POST"),
            ]:
                r = await http.request(method, path)
                assert r.status_code == 404, f"{method} {path} should be 404"

        async with open_mcp_session(app) as session:
            tools = await session.list_tools()
            assert len(tools.tools) == 6
            ad_res = await session.call_tool("get_ad", {"ad_id": "555"})
            assert not ad_res.is_error
            assert json.loads(ad_res.content[0].text)["id"] == "555"


@pytest.mark.asyncio
async def test_protected_mode_401_and_cors_preflight(oauth_data_dir: Path) -> None:
    api, _ = make_mock_api()
    settings = Settings(
        mcp_auth_password="correct-horse-battery-staple",
        oauth_data_dir=oauth_data_dir,
    )
    app = build_test_app(settings, api_client=api)

    async with (
        app_lifespan(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as http,
    ):
        health = await http.get("/health")
        assert health.status_code == 200
        assert health.json()["auth_enabled"] is True

        preflight = await http.options(
            "/mcp",
            headers={
                "Origin": "https://gemini.google.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization, Content-Type, Mcp-Session-Id",
            },
        )
        assert preflight.status_code in (200, 204)
        assert preflight.headers.get("access-control-allow-origin") == "*"

        unauthorized_resp = await http.post(
            "/mcp",
            headers={"Origin": "https://gemini.google.com"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert unauthorized_resp.status_code == 401
        assert (
            "mcp-session-id"
            in unauthorized_resp.headers.get("access-control-expose-headers", "").lower()
        )
        www_auth = unauthorized_resp.headers.get("www-authenticate", "")
        assert www_auth.startswith("Bearer")
        assert (
            'resource_metadata="http://testserver/.well-known/oauth-protected-resource"' in www_auth
        )


@pytest.mark.asyncio
async def test_public_base_url_well_known_metadata_and_forwarded_headers(
    oauth_data_dir: Path,
) -> None:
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
            base_url="http://internal-host:8000",
        ) as http,
    ):
        pr = await http.get("/.well-known/oauth-protected-resource")
        assert pr.status_code == 200
        pr_json = pr.json()
        assert pr_json["resource"] == "https://mcp.example.com/mcp"
        assert pr_json["authorization_servers"] == ["https://mcp.example.com"]

        pr_mcp = await http.get("/.well-known/oauth-protected-resource/mcp")
        assert pr_mcp.status_code == 200
        assert pr_mcp.json()["resource"] == "https://mcp.example.com/mcp"

        as_meta = await http.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200
        as_json = as_meta.json()
        assert as_json["issuer"] == "https://mcp.example.com"
        assert as_json["authorization_endpoint"] == "https://mcp.example.com/authorize"
        assert as_json["token_endpoint"] == "https://mcp.example.com/token"
        assert as_json["registration_endpoint"] == "https://mcp.example.com/register"
        assert as_json["revocation_endpoint"] == "https://mcp.example.com/revoke"
        assert as_json["code_challenge_methods_supported"] == ["S256"]
        assert "refresh_token" in as_json["grant_types_supported"]

        unauthorized_resp = await http.post("/mcp", json={})
        assert unauthorized_resp.status_code == 401
        assert (
            'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"'
            in unauthorized_resp.headers["www-authenticate"]
        )

    # Without PUBLIC_BASE_URL, X-Forwarded-* headers are honored
    settings_proxy = Settings(
        mcp_auth_password="pw",
        public_base_url=None,
        oauth_data_dir=oauth_data_dir,
    )
    app_proxy = build_test_app(settings_proxy, api_client=api)
    async with (
        app_lifespan(app_proxy),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_proxy),
            base_url="http://internal:8000",
        ) as http,
    ):
        meta = await http.get(
            "/.well-known/oauth-authorization-server",
            headers={
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "proxy.example.org",
            },
        )
        assert meta.status_code == 200
        assert meta.json()["issuer"] == "https://proxy.example.org"


@pytest.mark.asyncio
async def test_authorize_html_xss_escaping_wrong_password_and_query_preservation(
    oauth_data_dir: Path,
) -> None:
    api, _ = make_mock_api()
    settings = Settings(
        mcp_auth_password="real-password",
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
        redirect_uri = "https://client.example.com/cb?existing=1&mode=mcp"
        dcr = await _register_dcr_client(
            http,
            redirect_uri=redirect_uri,
            client_name='<script>alert("xss")</script>',
        )
        _, challenge = make_pkce_pair()
        xss_state = '"><script>alert(2)</script>'

        # Invalid client_id / redirect_uri -> 400 without redirect
        bad_client = await http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": "unknown-client",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert bad_client.status_code == 400

        bad_redirect = await http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": "https://evil.example.com/steal",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert bad_redirect.status_code == 400

        # GET /authorize serves escaped HTML with Cache-Control: no-store
        get_resp = await http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": xss_state,
            },
        )
        assert get_resp.status_code == 200
        assert "no-store" in get_resp.headers.get("cache-control", "").lower()
        assert "text/html" in get_resp.headers.get("content-type", "")
        assert "<script>" not in get_resp.text
        assert "&lt;script&gt;" in get_resp.text
        assert "https://client.example.com/cb" in get_resp.text

        # Wrong password -> 401 HTML with error
        wrong_pw = await http.post(
            "/authorize",
            data={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": xss_state,
                "password": "wrong-password",
            },
        )
        assert wrong_pw.status_code == 401
        assert "no-store" in wrong_pw.headers.get("cache-control", "").lower()
        assert "<script>" not in wrong_pw.text

        # Valid password -> 302 preserving existing query params + code + state
        ok_resp = await http.post(
            "/authorize",
            data={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": xss_state,
                "password": "real-password",
            },
        )
        assert ok_resp.status_code == 302
        loc = urlsplit(ok_resp.headers["location"])
        assert f"{loc.scheme}://{loc.netloc}{loc.path}" == "https://client.example.com/cb"
        qs = parse_qs(loc.query)
        assert qs["existing"] == ["1"]
        assert qs["mode"] == ["mcp"]
        assert qs["state"] == [xss_state]
        assert "code" in qs and len(qs["code"][0]) > 10


@pytest.mark.asyncio
async def test_dcr_pkce_resource_aud_binding_and_mcp_access(
    oauth_data_dir: Path,
) -> None:
    api, _ = make_mock_api()
    jwt_secret = "fixed-test-secret-for-jwt-inspection"
    settings = Settings(
        mcp_auth_password="pw",
        public_base_url="https://mcp.example.com",
        oauth_token_secret=jwt_secret,
        oauth_data_dir=oauth_data_dir,
    )
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http:
            redirect_uri = "https://client.example.com/cb"
            dcr = await _register_dcr_client(http, redirect_uri=redirect_uri)
            verifier, challenge = make_pkce_pair()
            resource = "https://mcp.example.com/mcp"

            bad_pkce_code = await _authorize_and_get_code(
                http,
                client_id=dcr["client_id"],
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                password="pw",
                resource=resource,
            )

            # Bad PKCE verifier must fail (and consume the single-use code)
            bad_pkce = await _exchange_code(
                http,
                code=bad_pkce_code,
                redirect_uri=redirect_uri,
                code_verifier="wrong-verifier-" + ("a" * 35),
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
                resource=resource,
            )
            assert bad_pkce.status_code == 400

            # Valid exchange with a fresh code succeeds and binds aud
            code = await _authorize_and_get_code(
                http,
                client_id=dcr["client_id"],
                redirect_uri=redirect_uri,
                code_challenge=challenge,
                password="pw",
                resource=resource,
            )
            tok_resp = await _exchange_code(
                http,
                code=code,
                redirect_uri=redirect_uri,
                code_verifier=verifier,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
                resource=resource,
            )
            assert tok_resp.status_code == 200, tok_resp.text
            assert "no-store" in tok_resp.headers.get("cache-control", "").lower()
            tokens = tok_resp.json()
            access_token = tokens["access_token"]
            claims = jwt.decode(
                access_token,
                jwt_secret,
                algorithms=["HS256"],
                options={"verify_aud": False},
            )
            assert claims["aud"] == resource
            assert claims["token_type"] == "access"

            # Replaying single-use auth code must fail
            replay = await _exchange_code(
                http,
                code=code,
                redirect_uri=redirect_uri,
                code_verifier=verifier,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
                resource=resource,
            )
            assert replay.status_code == 400

            # Wrong-audience token is rejected by /mcp
            v2, c2 = make_pkce_pair()
            wrong_aud_code = await _authorize_and_get_code(
                http,
                client_id=dcr["client_id"],
                redirect_uri=redirect_uri,
                code_challenge=c2,
                password="pw",
                resource="https://other-service.example.com/mcp",
            )
            wrong_aud_tok = await _exchange_code(
                http,
                code=wrong_aud_code,
                redirect_uri=redirect_uri,
                code_verifier=v2,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
                resource="https://other-service.example.com/mcp",
            )
            assert wrong_aud_tok.status_code == 200
            rejected = await http.post(
                "/mcp",
                headers={"Authorization": f"Bearer {wrong_aud_tok.json()['access_token']}"},
                json={},
            )
            assert rejected.status_code == 401

        # Valid token succeeds with Streamable HTTP ClientSession
        async with open_mcp_session(
            app,
            headers={"Authorization": f"Bearer {access_token}"},
        ) as session:
            tools = await session.list_tools()
            assert len(tools.tools) == 6
            res = await session.call_tool("resolve_location", {"query": "Berlin"})
            assert not res.is_error


@pytest.mark.asyncio
async def test_manual_oauth_client_confidential_and_public(
    oauth_data_dir: Path,
) -> None:
    api, _ = make_mock_api()
    redirect_uri = "https://gemini.google.com/oauth/callback"

    # 1. Confidential manual client (Basic & POST)
    conf_dir = oauth_data_dir / "conf"
    conf_dir.mkdir()
    conf_settings = Settings(
        mcp_auth_password="pw",
        oauth_client_id="gemini-manual",
        oauth_client_secret="manual-secret-123",
        oauth_redirect_uris=(redirect_uri,),
        oauth_data_dir=conf_dir,
    )
    conf_app = build_test_app(conf_settings, api_client=api)
    async with app_lifespan(conf_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=conf_app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http:
            v1, c1 = make_pkce_pair()
            code1 = await _authorize_and_get_code(
                http,
                client_id="gemini-manual",
                redirect_uri=redirect_uri,
                code_challenge=c1,
                password="pw",
                resource="http://testserver/mcp",
            )
            # Both Basic and POST credentials at once must be rejected
            creds = base64.b64encode(b"gemini-manual:manual-secret-123").decode()
            both_resp = await http.post(
                "/token",
                headers={"Authorization": f"Basic {creds}"},
                data={
                    "grant_type": "authorization_code",
                    "code": code1,
                    "redirect_uri": redirect_uri,
                    "code_verifier": v1,
                    "client_id": "gemini-manual",
                    "client_secret": "manual-secret-123",
                },
            )
            assert both_resp.status_code == 401

            # Wrong secret -> 401
            wrong_secret = await _exchange_code(
                http,
                code=code1,
                redirect_uri=redirect_uri,
                code_verifier=v1,
                client_id="gemini-manual",
                client_secret="wrong",
                auth_method="client_secret_basic",
            )
            assert wrong_secret.status_code == 401

            # Valid client_secret_basic succeeds
            basic_ok = await _exchange_code(
                http,
                code=code1,
                redirect_uri=redirect_uri,
                code_verifier=v1,
                client_id="gemini-manual",
                client_secret="manual-secret-123",
                auth_method="client_secret_basic",
                resource="http://testserver/mcp",
            )
            assert basic_ok.status_code == 200, basic_ok.text
            tok_basic = basic_ok.json()["access_token"]

        async with open_mcp_session(
            conf_app, headers={"Authorization": f"Bearer {tok_basic}"}
        ) as session:
            assert len((await session.list_tools()).tools) == 6

    # 2. Public manual client (OAUTH_CLIENT_SECRET unset)
    pub_dir = oauth_data_dir / "pub"
    pub_dir.mkdir()
    pub_settings = Settings(
        mcp_auth_password="pw",
        oauth_client_id="gemini-public",
        oauth_client_secret=None,
        oauth_data_dir=pub_dir,
    )
    pub_app = build_test_app(pub_settings, api_client=api)
    async with app_lifespan(pub_app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=pub_app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http:
            v2, c2 = make_pkce_pair()
            code2 = await _authorize_and_get_code(
                http,
                client_id="gemini-public",
                redirect_uri=redirect_uri,
                code_challenge=c2,
                password="pw",
                resource="http://testserver/mcp",
            )
            pub_ok = await _exchange_code(
                http,
                code=code2,
                redirect_uri=redirect_uri,
                code_verifier=v2,
                client_id="gemini-public",
                client_secret=None,
                auth_method="none",
                resource="http://testserver/mcp",
            )
            assert pub_ok.status_code == 200, pub_ok.text
            tok_pub = pub_ok.json()["access_token"]

        async with open_mcp_session(
            pub_app, headers={"Authorization": f"Bearer {tok_pub}"}
        ) as session:
            res = await session.call_tool("find_categories", {"query": "Mietwohnungen"})
            assert not res.is_error


@pytest.mark.asyncio
async def test_non_rotating_refresh_token_extends_expiry_and_revoke_invalidates(
    oauth_data_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = [time.time() - 120.0]
    monkeypatch.setattr(time, "time", lambda: now[0])

    api, _ = make_mock_api()
    settings = Settings(
        mcp_auth_password="pw",
        oauth_data_dir=oauth_data_dir,
        oauth_access_token_ttl_seconds=180,
        oauth_refresh_token_ttl_seconds=100,
    )
    app = build_test_app(settings, api_client=api)

    async with app_lifespan(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http:
            redirect_uri = "https://client.example.com/cb"
            dcr = await _register_dcr_client(http, redirect_uri=redirect_uri)
            tok1 = await _issue_dcr_tokens(
                http,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
                redirect_uri=redirect_uri,
            )

            original_refresh = tok1["refresh_token"]
            db_path = oauth_data_dir / "oauth.db"
            with sqlite3.connect(db_path) as conn:
                initial_exp = conn.execute("SELECT expires_at FROM refresh_tokens").fetchone()[0]

            # Advance 60s and refresh -> exact same refresh_token and extended expiry
            now[0] += 60
            ref1_json = await _refresh_and_assert(
                http,
                refresh_token=original_refresh,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
            )
            access_after_ref1 = ref1_json["access_token"]

            with sqlite3.connect(db_path) as conn:
                extended_exp_1 = conn.execute("SELECT expires_at FROM refresh_tokens").fetchone()[0]
            assert extended_exp_1 > initial_exp

            # Advance another 60s (past original 100s TTL!) -> still valid because extended
            now[0] += 60
            ref2_json = await _refresh_and_assert(
                http,
                refresh_token=original_refresh,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
            )
            access_after_ref2 = ref2_json["access_token"]

        # Both unexpired access tokens work on /mcp before revocation
        async with open_mcp_session(
            app, headers={"Authorization": f"Bearer {access_after_ref1}"}
        ) as session:
            assert len((await session.list_tools()).tools) == 6

        async with open_mcp_session(
            app, headers={"Authorization": f"Bearer {access_after_ref2}"}
        ) as session:
            assert len((await session.list_tools()).tools) == 6

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as http:
            # Revoking unexpired access_after_ref1 rejects that access token on /mcp
            rev_access = await http.post(
                "/revoke",
                data={
                    "token": access_after_ref1,
                    "client_id": dcr["client_id"],
                    "client_secret": dcr["client_secret"],
                },
            )
            assert rev_access.status_code == 200
            r_rev_access = await http.post(
                "/mcp",
                headers={"Authorization": f"Bearer {access_after_ref1}"},
                json={},
            )
            assert r_rev_access.status_code == 401

            # Revoking refresh_token invalidates refresh AND linked access_after_ref2
            rev_refresh = await http.post(
                "/revoke",
                data={
                    "token": original_refresh,
                    "token_type_hint": "refresh_token",
                    "client_id": dcr["client_id"],
                    "client_secret": dcr["client_secret"],
                },
            )
            assert rev_refresh.status_code == 200

            ref_after_revoke = await http.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": original_refresh,
                    "client_id": dcr["client_id"],
                    "client_secret": dcr["client_secret"],
                },
            )
            assert ref_after_revoke.status_code == 400

            r_linked = await http.post(
                "/mcp",
                headers={"Authorization": f"Bearer {access_after_ref2}"},
                json={},
            )
            assert r_linked.status_code == 401


@pytest.mark.asyncio
async def test_persistence_across_server_restarts(oauth_data_dir: Path) -> None:
    api, _ = make_mock_api()
    redirect_uri = "https://client.example.com/cb"

    # Server instance #1 (oauth_token_secret=None tests persisted auto-generated key)
    settings_1 = Settings(
        mcp_auth_password="pw",
        oauth_token_secret=None,
        oauth_data_dir=oauth_data_dir,
    )
    app_1 = build_test_app(settings_1, api_client=api)

    async with (
        app_lifespan(app_1),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_1),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http,
    ):
        dcr = await _register_dcr_client(http, redirect_uri=redirect_uri)

        # Active session #1
        tok1 = await _issue_dcr_tokens(
            http,
            client_id=dcr["client_id"],
            client_secret=dcr["client_secret"],
            redirect_uri=redirect_uri,
        )

        # Revoked session #2
        tok2 = await _issue_dcr_tokens(
            http,
            client_id=dcr["client_id"],
            client_secret=dcr["client_secret"],
            redirect_uri=redirect_uri,
        )
        await http.post(
            "/revoke",
            data={
                "token": tok2["refresh_token"],
                "client_id": dcr["client_id"],
                "client_secret": dcr["client_secret"],
            },
        )

    # Server instance #2 pointing at same oauth_data_dir
    settings_2 = Settings(
        mcp_auth_password="pw",
        oauth_token_secret=None,
        oauth_data_dir=oauth_data_dir,
    )
    app_2 = build_test_app(settings_2, api_client=api)

    async with app_lifespan(app_2):
        # Active access token from instance #1 still works on instance #2
        async with open_mcp_session(
            app_2, headers={"Authorization": f"Bearer {tok1['access_token']}"}
        ) as session:
            assert len((await session.list_tools()).tools) == 6

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_2),
            base_url="http://testserver",
            follow_redirects=False,
        ) as http:
            # Refresh token from instance #1 still works on instance #2
            await _refresh_and_assert(
                http,
                refresh_token=tok1["refresh_token"],
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
            )

            # DCR client still exists on instance #2 for a new auth code flow
            tok3 = await _issue_dcr_tokens(
                http,
                client_id=dcr["client_id"],
                client_secret=dcr["client_secret"],
                redirect_uri=redirect_uri,
            )
            assert "access_token" in tok3

            # Revoked tokens from instance #1 remain revoked on instance #2
            rev_access_check = await http.post(
                "/mcp",
                headers={"Authorization": f"Bearer {tok2['access_token']}"},
                json={},
            )
            assert rev_access_check.status_code == 401

            rev_refresh_check = await http.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": tok2["refresh_token"],
                    "client_id": dcr["client_id"],
                    "client_secret": dcr["client_secret"],
                },
            )
            assert rev_refresh_check.status_code == 400


@pytest.mark.asyncio
async def test_revoke_auth_errors_and_uri_validation_edge_cases(
    oauth_data_dir: Path,
) -> None:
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
        for loopback_uri in (
            "http://127.0.0.1:8080/cb",
            "http://localhost/cb",
            "http://[::1]:8080/cb",
        ):
            ok_reg = await http.post("/register", json={"redirect_uris": [loopback_uri]})
            assert ok_reg.status_code == 201, loopback_uri

        non_loopback_http = "http" + "://client.example.com/cb"
        for bad_uri in (
            non_loopback_http,
            "https://client.example.com/cb#frag",
            "https://client.example.com/cb with-space",
            "ftp://client.example.com/cb",
            "",
        ):
            bad_reg = await http.post("/register", json={"redirect_uris": [bad_uri]})
            assert bad_reg.status_code == 400, bad_uri
            assert bad_reg.json()["error"] == "invalid_redirect_uri"

        dcr = await _register_dcr_client(http, redirect_uri="https://client.example.com/cb")
        _, challenge = make_pkce_pair()

        for bad_resource in (
            "https://mcp.example.com/mcp#frag",
            "ftp://mcp.example.com/mcp",
        ):
            bad_auth = await http.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": dcr["client_id"],
                    "redirect_uri": "https://client.example.com/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": bad_resource,
                },
            )
            assert bad_auth.status_code == 400, bad_resource

        http_resource = "http" + "://internal.example.com:8080/mcp"
        ok_auth = await http.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": dcr["client_id"],
                "redirect_uri": "https://client.example.com/cb",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": http_resource,
            },
        )
        assert ok_auth.status_code == 200

        bad_creds = base64.b64encode(f"{dcr['client_id']}:wrong-secret".encode()).decode()
        rev_basic = await http.post(
            "/revoke",
            headers={"Authorization": f"Basic {bad_creds}"},
            data={"token": "some-token"},
        )
        assert rev_basic.status_code == 401
        assert rev_basic.json()["error"] == "invalid_client"
        assert rev_basic.headers.get("www-authenticate") == "Basic"

        rev_post = await http.post(
            "/revoke",
            data={
                "token": "some-token",
                "client_id": dcr["client_id"],
                "client_secret": "wrong-secret",
            },
        )
        assert rev_post.status_code == 401
        assert rev_post.json()["error"] == "invalid_client"
