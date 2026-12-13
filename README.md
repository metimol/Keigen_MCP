# Keigen MCP Server

A standalone, self-hosted Python [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for querying the Kleinanzeigen mobile API over **Streamable HTTP**, with optional **OAuth 2.1 + PKCE (`S256`)** protection.

## Features

- **Six read-only MCP tools** (`readOnlyHint: true`):
  - `search_listings`: Search Kleinanzeigen classifieds by query, postal code (`location`) or `location_id`, category name or `category_id`, price range, radius, ad type (`OFFERED`/`WANTED`), sort order, and exclusion terms.
  - `search_rentals`: Search apartment rentals (`category_id=203` by default) with all listing search filters.
  - `get_ad`: Fetch full details for a single Kleinanzeigen ad ID.
  - `resolve_location`: Resolve a German place name or postal code (PLZ) to Kleinanzeigen internal location IDs.
  - `find_categories`: Browse or search Kleinanzeigen categories by name/path or exact ID.
  - `get_category_filters`: Retrieve available search filter metadata and allowed values for a category.
- **Streamable HTTP transport (`/mcp`)**: Session-aware or stateless MCP over HTTP via `mcp>=2.3.0`.
- **Dual authentication modes**:
  - **Unauthenticated mode**: Leave `MCP_AUTH_PASSWORD` unset or empty (`""`) for local/private network use.
  - **OAuth 2.1 + PKCE (`S256`) mode**: Set `MCP_AUTH_PASSWORD` to protect `/mcp` with Bearer JWT tokens, HTML password login/consent at `/authorize`, Dynamic Client Registration (`/register`), optional manual Client ID/Secret (`OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET`), RFC 8707 `resource` -> `aud` token binding, non-rotating `refresh_token` extension, RFC 7009 `/revoke`, RFC 9728 / RFC 8414 `.well-known` metadata, and SQLite persistence across restarts.

## Quick Start (Python Virtual Environment)

Requires Python **3.11+**.

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .\.venv\Scripts\Activate.ps1

pip install -e .
cp .env.example .env
# Edit .env with your APP_USER / APP_PASSWORD (and optional MCP_AUTH_PASSWORD)
keigen-mcp
```

You can also run the server with `python -m keigen_mcp`.

The MCP endpoint is served at `http://localhost:8000/mcp` and health checks at `GET /health`.

### Running Tests

```bash
pip install -e ".[dev]"
pytest -v
```

## Quick Start (Docker Compose)

```bash
cp .env.example .env
# Edit .env as needed
docker compose up -d --build
```

The provided `docker-compose.yml` mounts a persistent volume (`keigen_mcp_data:/data`) with `OAUTH_DATA_DIR=/data` so OAuth client registrations, signing keys, and active/revoked token sessions survive container restarts.

## Reverse Proxy & Gemini Connected Apps Setup

When deploying behind a reverse proxy (Caddy, Nginx, Traefik, Cloudflare Tunnel, etc.):

1. Set `PUBLIC_BASE_URL` (or `MCP_BASE_URL`) to your external HTTPS origin, for example:
   ```env
   PUBLIC_BASE_URL=https://mcp.example.com
   ```
   This ensures `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server` advertise your public HTTPS URLs rather than the internal container address.
2. Enable OAuth protection by setting a strong `MCP_AUTH_PASSWORD`:
   ```env
   MCP_AUTH_PASSWORD=your-strong-password
   ```
3. **Client configuration**:
   - **Dynamic Client Registration (DCR)**: Clients that support RFC 7591 automatically register via `POST /register`.
   - **Manual Client ID / Secret (e.g., Gemini Connected Apps)**: Set `OAUTH_CLIENT_ID` (and optionally `OAUTH_CLIENT_SECRET` and `OAUTH_REDIRECT_URIS`).
     - If `OAUTH_CLIENT_SECRET` is set, the client authenticates via `client_secret_post` or `client_secret_basic`.
     - If `OAUTH_CLIENT_SECRET` is unset/empty, the manual client is registered as a public PKCE client (`token_endpoint_auth_method="none"`).
4. During connection, open `/authorize` in your browser, verify the client details and `redirect_uri`, enter `MCP_AUTH_PASSWORD`, and approve to complete the PKCE flow.

## Environment Variables

| Variable                          | Required     | Default     | Description                                                                           |
| :-------------------------------- | :----------- | :---------- | :------------------------------------------------------------------------------------ |
| `APP_USER`                        | For live API | `None`      | Kleinanzeigen mobile Basic-Auth username (e.g. `android`).                            |
| `APP_PASSWORD`                    | For live API | `None`      | Kleinanzeigen mobile Basic-Auth password.                                             |
| `APP_VERSION`                     | For live API | `2026.23.1` | Kleinanzeigen Android app version header.                                             |
| `PUBLIC_BASE_URL`                 | No           | `None`      | External HTTPS base URL for reverse-proxy deployments (trailing `/` stripped).        |
| `MCP_BASE_URL`                    | No           | `None`      | Alias for `PUBLIC_BASE_URL` (`PUBLIC_BASE_URL` takes precedence).                     |
| `MCP_AUTH_PASSWORD`               | No           | `""`        | Password for `/authorize`. Unset/empty enables unauthenticated mode.                  |
| `OAUTH_CLIENT_ID`                 | No           | `None`      | Pre-configured manual OAuth client ID (e.g. Gemini Connected Apps).                   |
| `OAUTH_CLIENT_SECRET`             | No           | `None`      | Pre-configured manual OAuth client secret (optional for public PKCE clients).         |
| `OAUTH_REDIRECT_URIS`             | No           | `None`      | Comma-separated allowed `redirect_uri` values for the manual client.                  |
| `OAUTH_TOKEN_SECRET`              | No           | `None`      | HS256 JWT signing secret (auto-generated and persisted in `OAUTH_DATA_DIR` if unset). |
| `OAUTH_DATA_DIR`                  | No           | `./data`    | Directory for persistent SQLite database `oauth.db` (`/data` in Docker).              |
| `OAUTH_ACCESS_TOKEN_TTL_SECONDS`  | No           | `3600`      | Access token lifetime in seconds.                                                     |
| `OAUTH_REFRESH_TOKEN_TTL_SECONDS` | No           | `2592000`   | Refresh token lifetime in seconds (extended on each refresh).                         |
| `MCP_HOST`                        | No           | `0.0.0.0`   | Uvicorn bind host.                                                                    |
| `MCP_PORT`                        | No           | `8000`      | Uvicorn bind port.                                                                    |
| `MCP_STATELESS_HTTP`              | No           | `false`     | Run Streamable HTTP session manager in stateless mode.                                |
| `MCP_JSON_RESPONSE`               | No           | `false`     | Return JSON instead of SSE streams on `POST /mcp`.                                    |
| `KLEINANZEIGEN_RATE_LIMIT`        | No           | `1.0`       | Minimum seconds between upstream Kleinanzeigen API requests.                          |
| `KLEINANZEIGEN_TIMEOUT`           | No           | `25`        | Upstream HTTP request timeout in seconds.                                             |
| `KLEINANZEIGEN_MAX_RETRIES`       | No           | `3`         | Retry count on 429/5xx/transient upstream errors.                                     |
| `LOG_LEVEL`                       | No           | `INFO`      | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`).                      |
