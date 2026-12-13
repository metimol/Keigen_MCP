"""OAuth 2.1 JWT, PKCE S256, URI validation, and client authentication helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote_plus, urlsplit

import jwt
from starlette.requests import Request

from keigen_mcp.config import Settings
from keigen_mcp.oauth.store import OAuthClient, OAuthStore

PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_SUPPORTED_AUTH_METHODS = frozenset({"none", "client_secret_post", "client_secret_basic"})


class TokenValidationError(Exception):
    """Raised when a Bearer access token is invalid, expired, revoked, or wrong-audience."""


class ClientAuthError(Exception):
    """Raised when OAuth client authentication fails (maps to 401 invalid_client)."""

    def __init__(self, message: str, *, used_basic: bool = False) -> None:
        super().__init__(message)
        self.used_basic = used_basic


def hash_secret(value: str) -> str:
    """Return the lowercase hex SHA-256 digest of a UTF-8 secret or token."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def resolve_request_base_url(request: Request) -> str:
    """Derive base URL from forwarded headers or the incoming request URL."""
    forwarded_proto = request.headers.get("x-forwarded-proto")
    proto = (
        forwarded_proto.split(",")[0].strip()
        if forwarded_proto and forwarded_proto.split(",")[0].strip()
        else request.url.scheme
    )
    forwarded_host = request.headers.get("x-forwarded-host")
    host = (
        forwarded_host.split(",")[0].strip()
        if forwarded_host and forwarded_host.split(",")[0].strip()
        else (request.headers.get("host") or request.url.netloc)
    )
    return f"{proto}://{host}".rstrip("/")


def resolve_base_url(request: Request, settings: Settings) -> str:
    """Resolve external base URL, honoring PUBLIC_BASE_URL / MCP_BASE_URL when set."""
    if settings.public_base_url:
        return settings.public_base_url.rstrip("/")
    return resolve_request_base_url(request)


def resolve_signing_key(settings: Settings, store: OAuthStore) -> str:
    """Return configured JWT signing key or persisted auto-generated key."""
    if settings.oauth_token_secret:
        return settings.oauth_token_secret
    return store.get_or_create_signing_key()


def resolve_client(
    client_id: str,
    settings: Settings,
    store: OAuthStore,
) -> OAuthClient | None:
    """Resolve either the configured manual client or a persisted DCR client."""
    if settings.oauth_client_id and client_id == settings.oauth_client_id:
        if settings.oauth_client_secret:
            auth_method = "client_secret_post"
            secret_hash: str | None = hash_secret(settings.oauth_client_secret)
        else:
            auth_method = "none"
            secret_hash = None
        return OAuthClient(
            client_id=settings.oauth_client_id,
            client_secret_hash=secret_hash,
            client_name=f"Configured Client ({settings.oauth_client_id})",
            redirect_uris=settings.oauth_redirect_uris,
            token_endpoint_auth_method=auth_method,
            grant_types=("authorization_code", "refresh_token"),
            response_types=("code",),
            scope="mcp:tools",
            client_id_issued_at=0,
            client_secret_expires_at=0,
            is_manual=True,
        )
    return store.get_client(client_id)


def is_valid_redirect_uri(uri: str) -> bool:
    """Validate OAuth redirect URI: https:// or loopback http://, with no #fragment."""
    if not isinstance(uri, str) or not uri or any(ch.isspace() for ch in uri):
        return False
    if "#" in uri:
        return False
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return False
    if parsed.fragment:
        return False
    if not parsed.netloc or not parsed.hostname:
        return False
    scheme = parsed.scheme.lower()
    if scheme == "https":
        return True
    if scheme == "http":
        return parsed.hostname.lower() in _LOOPBACK_HOSTS
    return False


def is_valid_resource_uri(uri: str) -> bool:
    """Validate RFC 8707 resource parameter: http/https URI without #fragment."""
    if not isinstance(uri, str) or not uri or any(ch.isspace() for ch in uri):
        return False
    if "#" in uri:
        return False
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return False
    if parsed.fragment:
        return False
    return (
        parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc) and bool(parsed.hostname)
    )


def is_supported_auth_method(method: str) -> bool:
    """Return True if token_endpoint_auth_method is supported."""
    return method in _SUPPORTED_AUTH_METHODS


def is_valid_pkce_verifier(verifier: str) -> bool:
    """Validate RFC 7636 §4.1 code_verifier format."""
    return isinstance(verifier, str) and bool(PKCE_VERIFIER_RE.fullmatch(verifier))


def verify_pkce_s256(verifier: str, code_challenge: str) -> bool:
    """Verify PKCE S256 code_verifier against stored code_challenge in constant time."""
    if not is_valid_pkce_verifier(verifier) or not code_challenge:
        return False
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(computed, code_challenge)


def mint_access_token(
    *,
    signing_key: str,
    issuer: str,
    audience: str,
    client_id: str,
    scope: str,
    ttl_seconds: int,
    now: float | None = None,
) -> tuple[str, str, float]:
    """Mint an HS256 JWT access token bound to audience (`aud`)."""
    current = time.time() if now is None else now
    jti = secrets.token_urlsafe(24)
    expires_at = current + ttl_seconds
    payload = {
        "iss": issuer,
        "sub": "owner",
        "aud": audience,
        "client_id": client_id,
        "scope": scope,
        "jti": jti,
        "iat": int(current),
        "exp": expires_at,
        "token_type": "access",
    }
    token = jwt.encode(payload, signing_key, algorithm="HS256")
    return token, jti, expires_at


def decode_access_token(
    token: str,
    signing_key: str,
    *,
    verify_exp: bool = True,
) -> dict[str, Any]:
    """Decode an HS256 JWT access token."""
    return jwt.decode(
        token,
        signing_key,
        algorithms=["HS256"],
        options={
            "verify_aud": False,
            "verify_exp": verify_exp,
            "require": ["jti", "aud", "token_type", "exp", "iat"],
        },
    )


def verify_bearer_access_token(
    token: str,
    *,
    signing_key: str,
    store: OAuthStore,
    allowed_audiences: set[str],
    now: float | None = None,
) -> dict[str, Any]:
    """Validate Bearer JWT signature, expiry, token_type, aud, and SQLite revocation."""
    current = time.time() if now is None else now
    try:
        payload = decode_access_token(token, signing_key, verify_exp=True)
    except jwt.PyJWTError as exc:
        raise TokenValidationError(f"Invalid or expired access token: {exc}") from exc

    if payload.get("token_type") != "access":
        raise TokenValidationError("Token is not an access token.")

    aud = payload.get("aud")
    normalized_allowed = {item.rstrip("/") for item in allowed_audiences}
    if isinstance(aud, str):
        aud_matches = aud.rstrip("/") in normalized_allowed
    elif isinstance(aud, list):
        aud_matches = any(
            isinstance(item, str) and item.rstrip("/") in normalized_allowed for item in aud
        )
    else:
        aud_matches = False

    if not aud_matches:
        raise TokenValidationError("Access token audience does not match this resource server.")

    if float(payload["exp"]) <= current:
        raise TokenValidationError("Access token has expired.")

    jti = str(payload["jti"])
    if not store.is_access_token_active(jti, now=current):
        raise TokenValidationError("Access token is unknown or has been revoked.")

    return payload


def extract_and_authenticate_client(
    request: Request,
    form_data: Mapping[str, Any],
    settings: Settings,
    store: OAuthStore,
) -> OAuthClient:
    """Authenticate an OAuth client via client_secret_basic, client_secret_post, or none."""
    auth_header = request.headers.get("authorization")
    form_client_id_raw = form_data.get("client_id")
    form_client_secret_raw = form_data.get("client_secret")
    form_client_id = form_client_id_raw if isinstance(form_client_id_raw, str) else ""
    form_client_secret = form_client_secret_raw if isinstance(form_client_secret_raw, str) else ""

    used_basic = False
    client_id = ""
    client_secret: str | None = None

    if auth_header:
        scheme, _, param = auth_header.partition(" ")
        if scheme.lower() != "basic" or not param.strip():
            raise ClientAuthError("Unsupported Authorization header scheme.")
        used_basic = True
        try:
            decoded_bytes = base64.b64decode(param.strip(), validate=True)
            decoded_str = decoded_bytes.decode("utf-8")
        except Exception as exc:
            raise ClientAuthError(
                "Malformed Basic authentication header.",
                used_basic=True,
            ) from exc
        if ":" not in decoded_str:
            raise ClientAuthError(
                "Malformed Basic credentials.",
                used_basic=True,
            )
        raw_id, raw_secret = decoded_str.split(":", 1)
        client_id = unquote_plus(raw_id)
        client_secret = unquote_plus(raw_secret)

        if form_client_secret:
            raise ClientAuthError(
                "Client credentials provided in both Authorization header and form body.",
                used_basic=True,
            )
        if form_client_id and form_client_id != client_id:
            raise ClientAuthError(
                "Conflicting client_id in Authorization header and form body.",
                used_basic=True,
            )
    else:
        client_id = form_client_id
        client_secret = form_client_secret if form_client_secret else None

    if not client_id:
        raise ClientAuthError("Missing client_id.", used_basic=used_basic)

    client = resolve_client(client_id, settings, store)
    if client is None:
        raise ClientAuthError("Unknown client_id.", used_basic=used_basic)

    if client.token_endpoint_auth_method == "none":
        if client_secret:
            raise ClientAuthError(
                "Public client must not present a client_secret.",
                used_basic=used_basic,
            )
        return client

    if not client_secret or not client.client_secret_hash:
        raise ClientAuthError("Missing client_secret.", used_basic=used_basic)

    presented_hash = hash_secret(client_secret)
    if not hmac.compare_digest(presented_hash, client.client_secret_hash):
        raise ClientAuthError("Invalid client_secret.", used_basic=used_basic)

    return client
