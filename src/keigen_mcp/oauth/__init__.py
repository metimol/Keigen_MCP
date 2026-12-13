"""OAuth 2.1 + PKCE support for Keigen MCP."""

from keigen_mcp.oauth.routes import BearerAuthASGI, build_oauth_routes
from keigen_mcp.oauth.store import AuthCodeRecord, OAuthClient, OAuthStore, RefreshTokenRecord
from keigen_mcp.oauth.tokens import (
    ClientAuthError,
    TokenValidationError,
    mint_access_token,
    resolve_base_url,
    resolve_signing_key,
    verify_bearer_access_token,
    verify_pkce_s256,
)

__all__ = [
    "AuthCodeRecord",
    "BearerAuthASGI",
    "ClientAuthError",
    "OAuthClient",
    "OAuthStore",
    "RefreshTokenRecord",
    "TokenValidationError",
    "build_oauth_routes",
    "mint_access_token",
    "resolve_base_url",
    "resolve_signing_key",
    "verify_bearer_access_token",
    "verify_pkce_s256",
]
