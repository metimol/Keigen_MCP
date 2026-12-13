"""OAuth 2.1 + PKCE routes and BearerAuthASGI middleware."""

from __future__ import annotations

import hmac
import json
import secrets
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import jwt
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from keigen_mcp.config import Settings
from keigen_mcp.oauth.store import OAuthClient, OAuthStore
from keigen_mcp.oauth.templates import render_authorize_page, render_oauth_error_page
from keigen_mcp.oauth.tokens import (
    ClientAuthError,
    TokenValidationError,
    decode_access_token,
    extract_and_authenticate_client,
    hash_secret,
    is_supported_auth_method,
    is_valid_redirect_uri,
    is_valid_resource_uri,
    mint_access_token,
    resolve_base_url,
    resolve_client,
    resolve_signing_key,
    verify_bearer_access_token,
    verify_pkce_s256,
)

_NO_STORE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}
_WELL_KNOWN_HEADERS = {
    "Access-Control-Allow-Origin": "*",
}


def _clean_optional(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _oauth_error_json(
    error: str,
    description: str,
    *,
    status_code: int = 400,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    headers = dict(_NO_STORE_HEADERS)
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers=headers,
    )


def _authorize_error_response(error: str, description: str, status_code: int = 400) -> HTMLResponse:
    return HTMLResponse(
        render_oauth_error_page(error=error, description=description),
        status_code=status_code,
        headers=_NO_STORE_HEADERS,
    )


class BearerAuthASGI:
    """ASGI wrapper enforcing OAuth 2.1 Bearer JWT authentication on /mcp."""

    def __init__(self, app: ASGIApp, settings: Settings, store: OAuthStore) -> None:
        self.app = app
        self.settings = settings
        self.store = store

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = str(scope.get("method", "GET")).upper()
        if method == "OPTIONS" or not (path == "/mcp" or path.startswith("/mcp/")):
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        base_url = resolve_base_url(request, self.settings)

        auth_header = request.headers.get("authorization", "")
        scheme, _, raw_token = auth_header.partition(" ")
        token = raw_token.strip()
        if scheme.lower() != "bearer" or not token:
            response = self._unauthorized_response(
                base_url,
                "Missing or malformed Bearer authorization header.",
            )
            await response(scope, receive, send)
            return

        signing_key = resolve_signing_key(self.settings, self.store)
        allowed_audiences = {
            base_url,
            f"{base_url}/mcp",
        }
        try:
            verify_bearer_access_token(
                token,
                signing_key=signing_key,
                store=self.store,
                allowed_audiences=allowed_audiences,
            )
        except TokenValidationError as exc:
            response = self._unauthorized_response(base_url, str(exc))
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)

    @staticmethod
    def _unauthorized_response(base_url: str, description: str) -> JSONResponse:
        return JSONResponse(
            {"error": "invalid_token", "error_description": description},
            status_code=401,
            headers={
                "WWW-Authenticate": (
                    'Bearer error="invalid_token", '
                    f'resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
                ),
                **_NO_STORE_HEADERS,
            },
        )


def build_oauth_routes(settings: Settings, store: OAuthStore | None) -> list[Route]:
    """Build Starlette routes for RFC 9728/8414/7591/7009 and OAuth 2.1 + PKCE."""

    def _require_store() -> OAuthStore:
        if store is None:
            raise RuntimeError("OAuthStore is required when OAuth authentication is enabled.")
        return store

    def _disabled_response() -> JSONResponse:
        return JSONResponse(
            {"error": "not_found", "error_description": "OAuth authentication is disabled."},
            status_code=404,
        )

    async def _authenticate_form_request(
        request: Request,
    ) -> tuple[OAuthStore, Mapping[str, Any], OAuthClient] | Response:
        if not settings.auth_enabled:
            return _disabled_response()

        active_store = _require_store()
        try:
            form = await request.form()
        except (HTTPException, MultiPartException, ValueError, UnicodeDecodeError):
            return _oauth_error_json("invalid_request", "Malformed form body.")
        try:
            client = extract_and_authenticate_client(request, form, settings, active_store)
        except ClientAuthError as exc:
            extra_headers = {"WWW-Authenticate": "Basic"} if exc.used_basic else None
            return _oauth_error_json(
                "invalid_client",
                str(exc),
                status_code=401,
                extra_headers=extra_headers,
            )
        return active_store, form, client

    async def protected_resource_metadata(request: Request) -> Response:
        if not settings.auth_enabled:
            return _disabled_response()
        base_url = resolve_base_url(request, settings)
        return JSONResponse(
            {
                "resource": f"{base_url}/mcp",
                "authorization_servers": [base_url],
                "scopes_supported": ["mcp:tools"],
                "bearer_methods_supported": ["header"],
            },
            headers=_WELL_KNOWN_HEADERS,
        )

    async def authorization_server_metadata(request: Request) -> Response:
        if not settings.auth_enabled:
            return _disabled_response()
        base_url = resolve_base_url(request, settings)
        return JSONResponse(
            {
                "issuer": base_url,
                "authorization_endpoint": f"{base_url}/authorize",
                "token_endpoint": f"{base_url}/token",
                "registration_endpoint": f"{base_url}/register",
                "revocation_endpoint": f"{base_url}/revoke",
                "scopes_supported": ["mcp:tools"],
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": [
                    "none",
                    "client_secret_post",
                    "client_secret_basic",
                ],
                "revocation_endpoint_auth_methods_supported": [
                    "none",
                    "client_secret_post",
                    "client_secret_basic",
                ],
                "code_challenge_methods_supported": ["S256"],
            },
            headers=_WELL_KNOWN_HEADERS,
        )

    async def register_client(request: Request) -> Response:
        if not settings.auth_enabled:
            return _disabled_response()
        try:
            body = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            return _oauth_error_json(
                "invalid_client_metadata",
                "Request body must be valid JSON.",
            )
        if not isinstance(body, dict):
            return _oauth_error_json(
                "invalid_client_metadata",
                "Request body must be a JSON object.",
            )

        raw_redirect_uris = body.get("redirect_uris")
        if (
            not isinstance(raw_redirect_uris, list)
            or not raw_redirect_uris
            or not all(
                isinstance(uri, str) and is_valid_redirect_uri(uri) for uri in raw_redirect_uris
            )
        ):
            return _oauth_error_json(
                "invalid_redirect_uri",
                "redirect_uris must be a non-empty list of valid https:// or loopback http:// URIs without fragments.",
            )

        client_name = body.get("client_name")
        if client_name is not None and not isinstance(client_name, str):
            return _oauth_error_json(
                "invalid_client_metadata",
                "client_name must be a string.",
            )

        auth_method = body.get("token_endpoint_auth_method", "client_secret_post")
        if not isinstance(auth_method, str) or not is_supported_auth_method(auth_method):
            return _oauth_error_json(
                "invalid_client_metadata",
                "Unsupported token_endpoint_auth_method.",
            )

        grant_types = body.get("grant_types", ["authorization_code", "refresh_token"])
        if (
            not isinstance(grant_types, list)
            or not grant_types
            or not all(isinstance(item, str) for item in grant_types)
            or not set(grant_types).issubset({"authorization_code", "refresh_token"})
            or "authorization_code" not in grant_types
        ):
            return _oauth_error_json(
                "invalid_client_metadata",
                "grant_types must include authorization_code and only supported grant types.",
            )

        response_types = body.get("response_types", ["code"])
        if (
            not isinstance(response_types, list)
            or not response_types
            or not all(isinstance(item, str) for item in response_types)
            or not set(response_types).issubset({"code"})
        ):
            return _oauth_error_json(
                "invalid_client_metadata",
                "response_types must only contain 'code'.",
            )

        scope = body.get("scope", "mcp:tools")
        if not isinstance(scope, str) or not scope.strip():
            return _oauth_error_json(
                "invalid_client_metadata",
                "scope must be a non-empty string.",
            )

        client_id = f"dcr_{secrets.token_urlsafe(16)}"
        client_secret: str | None = None
        secret_hash: str | None = None
        if auth_method != "none":
            generated_secret = secrets.token_urlsafe(32)
            client_secret = generated_secret
            secret_hash = hash_secret(generated_secret)

        active_store = _require_store()
        client = active_store.create_client(
            client_id=client_id,
            client_secret_hash=secret_hash,
            client_name=client_name,
            redirect_uris=raw_redirect_uris,
            token_endpoint_auth_method=auth_method,
            grant_types=grant_types,
            response_types=response_types,
            scope=scope.strip(),
        )

        response_payload: dict[str, Any] = {
            "client_id": client.client_id,
            "client_id_issued_at": client.client_id_issued_at,
            "redirect_uris": list(client.redirect_uris),
            "token_endpoint_auth_method": client.token_endpoint_auth_method,
            "grant_types": list(client.grant_types),
            "response_types": list(client.response_types),
            "scope": client.scope,
        }
        if client.client_name is not None:
            response_payload["client_name"] = client.client_name
        if client_secret is not None:
            response_payload["client_secret"] = client_secret
            response_payload["client_secret_expires_at"] = 0

        return JSONResponse(
            response_payload,
            status_code=201,
            headers=_NO_STORE_HEADERS,
        )

    def _validate_authorize_params(
        params: dict[str, str | None],
    ) -> tuple[dict[str, Any] | None, HTMLResponse | None]:
        client_id = _clean_optional(params.get("client_id"))
        if not client_id:
            return None, _authorize_error_response("invalid_request", "Missing client_id.")

        active_store = _require_store()
        client = resolve_client(client_id, settings, active_store)
        if client is None:
            return None, _authorize_error_response("unauthorized_client", "Unknown client_id.")

        redirect_uri = _clean_optional(params.get("redirect_uri"))
        if not redirect_uri or not is_valid_redirect_uri(redirect_uri):
            return None, _authorize_error_response(
                "invalid_request",
                "Invalid or missing redirect_uri.",
            )
        if client.redirect_uris and redirect_uri not in client.redirect_uris:
            return None, _authorize_error_response(
                "invalid_request",
                "redirect_uri is not registered for this client.",
            )

        response_type = _clean_optional(params.get("response_type"))
        if response_type != "code":
            return None, _authorize_error_response(
                "unsupported_response_type",
                "Only response_type=code is supported.",
            )

        code_challenge = _clean_optional(params.get("code_challenge"))
        if not code_challenge:
            return None, _authorize_error_response(
                "invalid_request",
                "PKCE code_challenge is required.",
            )

        code_challenge_method = _clean_optional(params.get("code_challenge_method"))
        if code_challenge_method != "S256":
            return None, _authorize_error_response(
                "invalid_request",
                "Only code_challenge_method=S256 is supported.",
            )

        resource = _clean_optional(params.get("resource"))
        if resource is not None and not is_valid_resource_uri(resource):
            return None, _authorize_error_response(
                "invalid_target",
                "Invalid resource URI.",
            )

        scope = _clean_optional(params.get("scope")) or "mcp:tools"
        state = _clean_optional(params.get("state"))

        return {
            "client": client,
            "redirect_uri": redirect_uri,
            "response_type": response_type,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "resource": resource,
            "scope": scope,
            "state": state,
        }, None

    async def authorize(request: Request) -> Response:
        if not settings.auth_enabled:
            return _disabled_response()

        param_keys = (
            "response_type",
            "client_id",
            "redirect_uri",
            "code_challenge",
            "code_challenge_method",
            "state",
            "scope",
            "resource",
        )

        if request.method == "GET":
            params = {key: request.query_params.get(key) for key in param_keys}
            parsed, error_resp = _validate_authorize_params(params)
            if error_resp is not None or parsed is None:
                return error_resp  # type: ignore[return-value]
            client = parsed["client"]
            html_body = render_authorize_page(
                client_id=client.client_id,
                client_name=client.client_name,
                redirect_uri=parsed["redirect_uri"],
                response_type=parsed["response_type"],
                code_challenge=parsed["code_challenge"],
                code_challenge_method=parsed["code_challenge_method"],
                scope=parsed["scope"],
                state=parsed["state"],
                resource=parsed["resource"],
            )
            return HTMLResponse(
                html_body,
                status_code=200,
                headers=_NO_STORE_HEADERS,
            )

        try:
            form = await request.form()
        except (HTTPException, MultiPartException, ValueError, UnicodeDecodeError):
            return _authorize_error_response("invalid_request", "Malformed form body.")
        params = {}
        for key in param_keys:
            form_val = form.get(key)
            if isinstance(form_val, str):
                params[key] = form_val
            else:
                params[key] = request.query_params.get(key)

        parsed, error_resp = _validate_authorize_params(params)
        if error_resp is not None or parsed is None:
            return error_resp  # type: ignore[return-value]

        client = parsed["client"]
        submitted_password = form.get("password")
        password_ok = (
            isinstance(submitted_password, str)
            and len(submitted_password) > 0
            and hmac.compare_digest(
                submitted_password.encode("utf-8"),
                settings.mcp_auth_password.encode("utf-8"),
            )
        )
        if not password_ok:
            html_body = render_authorize_page(
                client_id=client.client_id,
                client_name=client.client_name,
                redirect_uri=parsed["redirect_uri"],
                response_type=parsed["response_type"],
                code_challenge=parsed["code_challenge"],
                code_challenge_method=parsed["code_challenge_method"],
                scope=parsed["scope"],
                state=parsed["state"],
                resource=parsed["resource"],
                error="Invalid password. Please try again.",
            )
            return HTMLResponse(
                html_body,
                status_code=401,
                headers=_NO_STORE_HEADERS,
            )

        now = time.time()
        code = secrets.token_urlsafe(32)
        active_store = _require_store()
        active_store.create_auth_code(
            code=code,
            client_id=client.client_id,
            redirect_uri=parsed["redirect_uri"],
            code_challenge=parsed["code_challenge"],
            code_challenge_method=parsed["code_challenge_method"],
            scope=parsed["scope"],
            resource=parsed["resource"],
            expires_at=now + 300,
            now=now,
        )

        uri_parts = urlsplit(parsed["redirect_uri"])
        query_items = parse_qsl(uri_parts.query, keep_blank_values=True)
        query_items.append(("code", code))
        if parsed["state"] is not None:
            query_items.append(("state", parsed["state"]))
        location = urlunsplit(
            (
                uri_parts.scheme,
                uri_parts.netloc,
                uri_parts.path,
                urlencode(query_items),
                "",
            )
        )
        return RedirectResponse(
            url=location,
            status_code=302,
            headers=_NO_STORE_HEADERS,
        )

    async def token_endpoint(request: Request) -> Response:
        auth_result = await _authenticate_form_request(request)
        if isinstance(auth_result, Response):
            return auth_result
        active_store, form, client = auth_result

        grant_type = _clean_optional(form.get("grant_type"))
        base_url = resolve_base_url(request, settings)
        signing_key = resolve_signing_key(settings, active_store)
        now = time.time()

        if grant_type == "authorization_code":
            if "authorization_code" not in client.grant_types:
                return _oauth_error_json(
                    "unauthorized_client",
                    "Client is not authorized for grant_type=authorization_code.",
                )
            code = _clean_optional(form.get("code"))
            redirect_uri = _clean_optional(form.get("redirect_uri"))
            code_verifier = _clean_optional(form.get("code_verifier"))
            if not code or not redirect_uri or not code_verifier:
                return _oauth_error_json(
                    "invalid_request",
                    "code, redirect_uri, and code_verifier are required.",
                )

            auth_code = active_store.consume_auth_code(
                code=code,
                client_id=client.client_id,
                now=now,
            )
            if auth_code is None:
                return _oauth_error_json(
                    "invalid_grant",
                    "Invalid, expired, or already used authorization code.",
                )

            if redirect_uri != auth_code.redirect_uri:
                return _oauth_error_json(
                    "invalid_grant",
                    "redirect_uri does not match authorization request.",
                )

            if not verify_pkce_s256(code_verifier, auth_code.code_challenge):
                return _oauth_error_json(
                    "invalid_grant",
                    "PKCE code_verifier verification failed.",
                )

            token_resource = _clean_optional(form.get("resource"))
            if token_resource is not None and not is_valid_resource_uri(token_resource):
                return _oauth_error_json("invalid_target", "Invalid resource URI.")
            if (
                auth_code.resource is not None
                and token_resource is not None
                and token_resource != auth_code.resource
            ):
                return _oauth_error_json(
                    "invalid_target",
                    "resource does not match authorization request.",
                )

            effective_resource = token_resource or auth_code.resource or f"{base_url}/mcp"
            refresh_token: str | None = None
            refresh_token_hash: str | None = None
            if "refresh_token" in client.grant_types:
                issued_refresh_token = secrets.token_urlsafe(48)
                issued_refresh_hash = hash_secret(issued_refresh_token)
                refresh_expires_at = now + settings.oauth_refresh_token_ttl_seconds

                active_store.create_refresh_token(
                    token_hash=issued_refresh_hash,
                    client_id=client.client_id,
                    scope=auth_code.scope,
                    resource=effective_resource,
                    expires_at=refresh_expires_at,
                    now=now,
                )
                refresh_token = issued_refresh_token
                refresh_token_hash = issued_refresh_hash

            access_token, jti, access_expires_at = mint_access_token(
                signing_key=signing_key,
                issuer=base_url,
                audience=effective_resource,
                client_id=client.client_id,
                scope=auth_code.scope,
                ttl_seconds=settings.oauth_access_token_ttl_seconds,
                now=now,
            )
            active_store.create_access_token(
                jti=jti,
                client_id=client.client_id,
                refresh_token_hash=refresh_token_hash,
                scope=auth_code.scope,
                resource=effective_resource,
                expires_at=access_expires_at,
                now=now,
            )

            token_payload: dict[str, Any] = {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": settings.oauth_access_token_ttl_seconds,
                "scope": auth_code.scope,
            }
            if refresh_token is not None:
                token_payload["refresh_token"] = refresh_token

            return JSONResponse(
                token_payload,
                status_code=200,
                headers=_NO_STORE_HEADERS,
            )

        if grant_type == "refresh_token":
            if "refresh_token" not in client.grant_types:
                return _oauth_error_json(
                    "unauthorized_client",
                    "Client is not authorized for grant_type=refresh_token.",
                )
            raw_refresh = _clean_optional(form.get("refresh_token"))
            if not raw_refresh:
                return _oauth_error_json(
                    "invalid_request",
                    "refresh_token is required.",
                )

            token_hash = hash_secret(raw_refresh)
            record = active_store.get_refresh_token(token_hash)
            if (
                record is None
                or record.client_id != client.client_id
                or record.revoked_at is not None
                or record.expires_at <= now
            ):
                return _oauth_error_json(
                    "invalid_grant",
                    "Invalid, expired, or revoked refresh_token.",
                )

            req_scope = _clean_optional(form.get("scope"))
            if req_scope is not None:
                granted_scopes = set(record.scope.split())
                requested_scopes = req_scope.split()
                if not requested_scopes or not set(requested_scopes).issubset(granted_scopes):
                    return _oauth_error_json(
                        "invalid_scope",
                        "Requested scope exceeds originally granted scope.",
                    )
                effective_scope = " ".join(requested_scopes)
            else:
                effective_scope = record.scope

            req_resource = _clean_optional(form.get("resource"))
            if req_resource is not None:
                if not is_valid_resource_uri(req_resource):
                    return _oauth_error_json("invalid_target", "Invalid resource URI.")
                if record.resource is not None and req_resource != record.resource:
                    return _oauth_error_json(
                        "invalid_target",
                        "resource does not match originally granted resource.",
                    )

            effective_resource = record.resource or req_resource or f"{base_url}/mcp"
            new_refresh_expires_at = now + settings.oauth_refresh_token_ttl_seconds
            updated = active_store.extend_refresh_token(
                token_hash=token_hash,
                client_id=client.client_id,
                new_expires_at=new_refresh_expires_at,
                now=now,
            )
            if updated is None:
                return _oauth_error_json(
                    "invalid_grant",
                    "Refresh token could not be refreshed.",
                )

            access_token, jti, access_expires_at = mint_access_token(
                signing_key=signing_key,
                issuer=base_url,
                audience=effective_resource,
                client_id=client.client_id,
                scope=effective_scope,
                ttl_seconds=settings.oauth_access_token_ttl_seconds,
                now=now,
            )
            active_store.create_access_token(
                jti=jti,
                client_id=client.client_id,
                refresh_token_hash=token_hash,
                scope=effective_scope,
                resource=effective_resource,
                expires_at=access_expires_at,
                now=now,
            )

            # Non-rotating refresh token: return the exact same refresh_token string.
            return JSONResponse(
                {
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": settings.oauth_access_token_ttl_seconds,
                    "refresh_token": raw_refresh,
                    "scope": effective_scope,
                },
                status_code=200,
                headers=_NO_STORE_HEADERS,
            )

        return _oauth_error_json(
            "unsupported_grant_type",
            "Supported grant types are authorization_code and refresh_token.",
        )

    async def revoke_endpoint(request: Request) -> Response:
        auth_result = await _authenticate_form_request(request)
        if isinstance(auth_result, Response):
            return auth_result
        active_store, form, client = auth_result

        token = _clean_optional(form.get("token"))
        if not token:
            return _oauth_error_json("invalid_request", "Missing token parameter.")

        now = time.time()
        signing_key = resolve_signing_key(settings, active_store)

        # Revoke as refresh token (and linked access tokens) if matching.
        active_store.revoke_refresh_token(
            token_hash=hash_secret(token),
            client_id=client.client_id,
            now=now,
        )

        # Also check if token is a validly signed access token JWT and revoke its jti.
        try:
            payload = decode_access_token(token, signing_key, verify_exp=False)
        except (jwt.PyJWTError, ValueError, TypeError):
            payload = None
        if isinstance(payload, dict) and payload.get("jti"):
            active_store.revoke_access_token(
                jti=str(payload["jti"]),
                client_id=client.client_id,
                now=now,
            )

        return JSONResponse({}, status_code=200, headers=_NO_STORE_HEADERS)

    return [
        Route(
            "/.well-known/oauth-protected-resource",
            protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-protected-resource/mcp",
            protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-authorization-server",
            authorization_server_metadata,
            methods=["GET"],
        ),
        Route("/register", register_client, methods=["POST"]),
        Route("/authorize", authorize, methods=["GET", "POST"]),
        Route("/token", token_endpoint, methods=["POST"]),
        Route("/revoke", revoke_endpoint, methods=["POST"]),
    ]
